#!/usr/bin/env python3
"""Isolated single-AMF NG Setup retirement / cancellable-stop acceptance.

Runs the candidate ``nr-gnb`` against a synthetic SCTP AMF fixture (``nr-integration-peer`` in a lifecycle mode) inside
a fresh private network namespace. Two control-plane scenarios:

  * silent-recover: the fixture decodes this attempt's genuine NG Setup Request and stays silent; the gNB must retire
    the silent attempt on its own Setup deadline, open exactly one retry, and only become ready after the fixture
    answers the retry with a decoded NG Setup Response (generation 2).
  * waiting-stop:   the fixture decodes the request and stays silent; the harness stops the gNB while WAITING and
    verifies a bounded exit, association teardown, and no second retry.

Nothing here touches a real core; only loopback inside the private namespace is used.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

GNB = """mcc: '999'
mnc: '70'
nci: '0x000000010'
idLength: 32
tac: 1
linkIp: 127.0.0.2
ngapIp: 127.0.0.2
gtpIp: 127.0.0.2
amfConfigs:
  - address: 127.0.0.3
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: false
"""


def _text(path):
    return path.read_text(errors="replace") if path.exists() else ""


def wait_for(proc, path, marker, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if marker in _text(path):
            return
        if proc.poll() is not None and marker not in _text(path):
            raise RuntimeError(f"process exited before marker {marker!r}\n--- log ---\n{_text(path)}")
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {marker!r}\n--- log ---\n{_text(path)}")


def wait_for_count(proc, path, marker, count, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _text(path).count(marker) >= count:
            return
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {count}x {marker!r}\n--- log ---\n{_text(path)}")


def run_one(build, output, mode):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    runtime = Path(tempfile.mkdtemp(prefix="ranweave-ngsetup-run-"))
    (runtime / "logs").mkdir()
    (runtime / "gnb.yaml").write_text(GNB)

    peer_env = os.environ.copy()
    peer_env["RANWEAVE_NR_NGSETUP_LIFECYCLE"] = mode
    peer_log = output / "peer.log"
    gnb_log = output / "gnb.log"

    peer = subprocess.Popen([str(build / "nr-integration-peer")], cwd=runtime,
                            stdout=peer_log.open("w"), stderr=subprocess.STDOUT, stdin=subprocess.PIPE, env=peer_env)
    gnb = None
    try:
        wait_for(peer, peer_log, "NR-CORE-PEER-READY", 5)
        gnb = subprocess.Popen([str(build / "nr-gnb"), "-l", "-c", "gnb.yaml"], cwd=runtime,
                               stdout=gnb_log.open("w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               env=os.environ.copy())
        wait_for(peer, peer_log, "NG-SETUP-SILENT", 10)  # a genuine per-attempt request was decoded, peer silent

        if mode == "waiting-stop":
            start = time.time()
            gnb.send_signal(signal.SIGTERM)
            rc = gnb.wait(timeout=10)
            elapsed = time.time() - start
            wait_for(peer, peer_log, "NG-SETUP-ASSOC-CLOSED", 10)
            glog = _text(gnb_log)
            setups = glog.count("Sending NG Setup Request")
            reconnects = glog.count("reconnect attempt")
            assert rc == 0, f"gNB stop exit code {rc}"
            assert elapsed < 3.0, f"gNB stop not bounded ({elapsed:.2f}s)"
            assert setups == 1, f"expected exactly one NG Setup send, saw {setups}"
            assert reconnects == 0, f"unexpected retry after stop ({reconnects})"
            (output / "result.json").write_text(json.dumps(
                {"mode": mode, "exit": rc, "elapsed_s": round(elapsed, 3), "setup_sends": setups,
                 "reconnects": reconnects}) + "\n")
            print(f"NG-SETUP-WAITING-STOP-OK exit={rc} elapsed={elapsed:.3f}s setups={setups} reconnects={reconnects}",
                  flush=True)
            return

        # silent-recover
        wait_for(peer, peer_log, "NG-SETUP-RETRY-DECODED", 15)
        wait_for_count(gnb, gnb_log, "NG Setup procedure is successful", 1, 15)
        wait_for(peer, peer_log, "NG-SETUP-RECOVERED", 15)
        glog = _text(gnb_log)
        plog = _text(peer_log)
        assert "(generation 2)" in glog, "gNB did not report generation 2 ready"
        assert "NG-SETUP-RETIRED gen=1" in plog, "old silent association was not retired"
        assert glog.count("NG Setup procedure is successful") == 1, "unexpected multiple Setup successes"
        peer.stdin.write(b"q")
        peer.stdin.flush()
        assert peer.wait(timeout=5) == 0, "peer cleanup failed"
        (output / "result.json").write_text(json.dumps(
            {"mode": mode, "generation": 2, "retired_old": True, "retry_decoded": True,
             "gnb_ready_generation": 2}) + "\n")
        print("NG-SETUP-SILENT-RECOVER-OK generation=2 retired_old=1 retry_decoded=1", flush=True)
    finally:
        for child in (gnb, peer):
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("silent-recover", "waiting-stop"), default="silent-recover")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    args = parser.parse_args()

    build = args.build.resolve()
    output = args.output.resolve()

    if args.isolated_from:
        run_one(build, output, args.mode)
        return

    for name in ("nr-gnb", "nr-integration-peer"):
        binary = build / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"required binary unavailable: {binary}")

    output.mkdir(parents=True, exist_ok=False)
    with (output / "binaries.sha256").open("w") as evidence:
        for name in ("nr-gnb", "nr-integration-peer"):
            evidence.write(f"{hashlib.sha256((build / name).read_bytes()).hexdigest()}  {name}\n")

    for i in range(1, args.repeat + 1):
        run = output / f"run-{i}"
        run.mkdir()
        print(f"NR NG-Setup lifecycle {args.mode} {i}/{args.repeat}", flush=True)
        command = ["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                   sys.executable, str(Path(__file__).resolve()), str(build), str(run), "--mode", args.mode,
                   "--isolated-from", os.readlink("/proc/self/ns/net")]
        subprocess.run(command, check=True, timeout=120)


if __name__ == "__main__":
    main()
