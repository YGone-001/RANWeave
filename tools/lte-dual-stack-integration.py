#!/usr/bin/env python3
"""Run the production LTE UE and eNB with an isolated SCTP MME and UDP gateway."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from dual_stack_fixture import Tunnel, process_sample, rate_window, record_wire, require, soak_windows, tun_for, udp_packet, verify_rate_window


# Linux SO_TIMESTAMPNS_NEW sends two signed 64-bit fields on all architectures.
SO_TIMESTAMPNS_NEW = 64
TIMESPEC = struct.Struct("=qq")


def wait_marker(proc, path, expected, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and expected in path.read_text(errors="replace"):
            return
        require(proc.poll() is None, f"{path.name} exited before {expected}")
        time.sleep(.04)
    raise TimeoutError(f"{path.name} did not reach {expected}")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@contextlib.contextmanager
def capture_drb(output, rates=False):
    events = []
    failure = []
    stop_capture = threading.Event()

    def receive(sock):
        try:
            while True:
                try:
                    packet, control, flags, address = sock.recvmsg(4096, socket.CMSG_SPACE(TIMESPEC.size))
                except TimeoutError:
                    if stop_capture.is_set():
                        return
                    continue
                if address[2] == socket.PACKET_OUTGOING or len(packet) < 46 or packet[9] != 17:
                    continue
                ihl = (packet[0] & 15) * 4
                if ihl != 20 or {int.from_bytes(packet[i:i + 2], "big") for i in (20, 22)} != {4996, 4997}:
                    continue
                frame = packet[ihl + 8:]
                drbs = (6, 7) if rates else (6,)
                if (frame[:4] != b"UU\x01\x00" or frame[9] != 3 or frame[12] != 1 or frame[13] not in drbs):
                    continue
                if int.from_bytes(frame[10:12], "big") != len(frame) - 12:
                    raise RuntimeError("unexpected LTE Uu frame extent")
                amd = frame[14:]
                if not amd[0] & 0x80 or amd[0] & 0x5c:
                    continue  # STATUS or a segmented/concatenated AMD PDU
                pdcp = int.from_bytes(amd[2:4], "big")
                require(pdcp & 0xf000 == 0x8000, "unexpected LTE DRB12 PDCP header")
                require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "truncated LTE Uu capture")
                timestamps = [data for level, kind, data in control
                              if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS_NEW]
                require(len(timestamps) == 1, "missing LTE Uu kernel receive timestamp")
                seconds, nanoseconds = TIMESPEC.unpack(timestamps[0])
                events.append({
                    "timestamp_ns": seconds * 1_000_000_000 + nanoseconds, "direction": frame[8], "drb": frame[13],
                    "am_sn": int.from_bytes(amd[:2], "big") & 1023, "pdcp_sn": pdcp & 4095, "wire": frame.hex(),
                })
                require(len(events) < (2600 if rates else 512), "LTE modification exceeded its bounded DRB capture")
        except Exception as error:
            failure.append(error)

    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS_NEW, 1)
        sock.bind(("lo", 0x0800))
        sock.settimeout(.05)
        worker = threading.Thread(target=receive, args=(sock,))
        worker.start()
        try:
            yield events
        finally:
            stop_capture.set()
            worker.join(timeout=2)
            require(not worker.is_alive(), "LTE Uu capture did not drain")
            (output / "dedicated-uu-wire.json").write_text(json.dumps(events, indent=2) + "\n")
            if failure:
                raise failure[0]


def run_isolated(build, output, scenario, parent_netns, modify=False, rates=False):
    require(os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != parent_netns
            and socket.if_nameindex() == [(1, "lo")], "a fresh private network namespace is required")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=4)
    print(f"RANWEAVE-LTE-DUAL-STACK-EXECUTED {scenario} {os.readlink('/proc/self/ns/net')}", flush=True)
    with contextlib.ExitStack() as owned, tempfile.TemporaryDirectory(prefix="ranweave-dual-lte-") as tmp:
        runtime = Path(tmp)
        logs = {}
        capture = owned.enter_context(capture_drb(output, rates)) if modify else None

        def start(binary, log, *args):
            path = output / log
            with path.open("x") as f:
                child = subprocess.Popen([build / binary, *args], cwd=runtime, stdout=f, stderr=subprocess.STDOUT)
            owned.callback(stop, child)
            logs[binary] = path
            return child

        mmelog = output / "mme-result.txt"
        maps = output / "s1u-map.txt"
        ready = output / "mme-ready.txt"
        stop_file = runtime / "stop"
        enb_config, ue_config = runtime / "enb.yaml", runtime / "ue.yaml"
        enb_config.write_text("""mcc: '460'
mnc: '02'
enbId: 1
tac: 1
s1apIp: 127.0.0.2
mme: {address: 127.0.0.1, port: 36412}
pagingDrx: 128
uu: {address: 127.0.0.2, port: 4997}
ueLink: {address: 127.0.0.2, port: 4998}
s1u: {address: 127.0.0.2, port: 2152, allowLoopback: true}
""")
        ue_config.write_text(f"""imsi: '460020000000400'
mcc: '460'
mnc: '02'
ueId: 46001
k: '00112233445566778899aabbccddeeff'
opc: '00112233445566778899aabbccddeeff'
amf: '8000'
initialSqn: '000000000001'
pdnType: { {'ipv4':'IPv4', 'ipv6':'IPv6', 'ipv4v6':'IPv4v6'}[scenario] }
enbLink: {{localAddress: 127.0.0.1, localPort: 4999, address: 127.0.0.2, port: 4998, tac: 1, timeoutMs: 15000}}
uu: {{localAddress: 127.0.0.1, localPort: 4996, address: 127.0.0.2, port: 4997}}
tun: {{required: true, namePrefix: iptest, mtu: 1400, routes: [10.70.1.9/32, 10.70.1.10/32, 10.70.1.11/32]}}
lifecycle: {{scenario: detach, triggerAfterMs: {max(23000 if rates else 15000 if modify else 6500, int(os.environ.get("RANWEAVE_SOAK_SECONDS", "0")) * 1000 + 12000)}, procedureTimeoutMs: 5000}}
""")
        sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(("127.0.0.3", 2152))
        commands = output / "bearer-commands"
        if modify:
            commands.mkdir()
        mme = start("lte-uu-user-plane-peer", "mme.log", "--mme-port", "36412", "--uu-port", "4997",
                    "--s1u-address", "127.0.0.2", "--sgw-address", "127.0.0.3",
                    "--ue-ip", "10.70.1.2", "--pdn-type", scenario, "--detach",
                    "--map-file", maps, "--ready-file", ready, "--result-file", mmelog, "--stop-file", stop_file,
                    *(("--bearer-commands", commands) if modify else ()),
                    *(("--rates",) if rates else ()))
        wait_marker(mme, ready, "ready", 3)
        enb = start("lte-enb", "enb.log", "-c", enb_config)
        wait_marker(enb, logs["lte-enb"], "S1 Setup accepted")
        ue = start("lte-ue", "ue.log", "-c", ue_config)
        wait_marker(mme, mmelog, "registered=1")
        wait_marker(enb, logs["lte-enb"], "DRB user plane ready for LTE UE")
        wait_marker(enb, logs["lte-enb"], "selected integrity=2 ciphering=2 up-ciphering=2")
        mapping = dict(line.split("=", 1) for line in maps.read_text().splitlines())
        require(mapping["ebi"] == "5", "unexpected negotiated EPS bearer identity")
        tunnel = Tunnel(sock, ("127.0.0.2", 2152), int(mapping["sgw_teid"]), int(mapping["enb_teid"]))
        local, assigned = "fe80::1234", "2001:db8:400:1::1234"
        if scenario == "ipv4":
            device = tun_for("10.70.1.2")
        else:
            device = tunnel.discover(local, assigned, "2001:db8:400:1::/64", output / "ipv6-tun.json", negative=True)
        if rates:
            sequence_windows = run_rates(commands, enb, logs, mme, scenario, device, tunnel, output)
        elif modify:
            sequence_windows = run_modification(owned, commands, enb, logs, mme, scenario, device, tunnel, output)
        else:
            flows = [(assigned, "2001:db8:400:1::9", "production-lte-ipv6")]
            if scenario == "ipv4v6":
                require(tun_for("10.70.1.2") == device, "LTE dual-stack addresses belong to different TUNs")
                flows.append(("10.70.1.2", "10.70.1.9", "production-lte-ipv4"))
            else:
                tun_for("10.70.1.2", present=False)
            tunnel.probe_flows(device, flows)
            record_wire(output, tunnel)
            soak = int(os.environ.get("RANWEAVE_SOAK_SECONDS", "0"))
            if soak:
                samples = []
                for _ in soak_windows(soak, int(os.environ.get("RANWEAVE_SOAK_INTERVAL", "20"))):
                    tunnel.probe_flows(device, flows)
                    samples.append({"timestamp_ns": time.monotonic_ns(),
                                    "enb": process_sample(enb.pid), "ue": process_sample(ue.pid),
                                    "interfaces": [name for _, name in socket.if_nameindex()]})
                (output / "lte-soak.json").write_text(json.dumps(samples, indent=2) + "\n")
        require(ue.wait(timeout=(26 if rates else 60) + int(os.environ.get("RANWEAVE_SOAK_SECONDS", "0")) + 20) == 0, "production UE did not complete EPS detach")
        wait_marker(mme, mmelog, "release_complete=1")
        wait_marker(ue, logs["lte-ue"], "EPS Detach accepted")
        tun_for(assigned, present=False)
        tun_for(local, present=False)
        require(socket.if_nameindex() == [(1, "lo")], "an LTE TUN survived the detach")
        retired = (udp_packet("10.70.1.9", "10.70.1.2", 42009, 49152, b"post-release") if scenario == "ipv4" else
                   udp_packet("2001:db8:400:1::9", assigned, 42009, 49152, b"post-release"))
        tunnel.send(retired, evidence=False)
        wait_marker(enb, logs["lte-enb"], f"Dropped S1-U T-PDU for retired TEID 0x{tunnel.dl:08X}")
        radio = re.search(r"RLC state for LTE UE .* ebi=5 .* vrr=([0-9]+) .* txnew=([0-9]+)",
                          logs["lte-enb"].read_text(errors="replace"))
        minimum = 2 if modify else len(flows) + 1
        require(radio is not None and all(int(value) >= minimum for value in radio.groups()),
                "production LTE RLC did not record both directions for the probe traffic")
        stop_file.touch(exist_ok=False)
        require(mme.wait(timeout=5) == 0 and "result=COMPLETE" in mmelog.read_text(), "fixture MME failed")
        stop(enb)
        require(enb.returncode == 0 and "Released the SRB1 access and DRB user plane of LTE UE" in logs["lte-enb"].read_text(errors="replace"),
                "production eNB did not cleanly retire its access")
        if rates:
            for owner, log, directions in (("ue", "lte-enb", ("ul", "dl")),
                                           ("mbr", "lte-enb", ("ul", "dl")), ("apn", "lte-ue", ("ul",))):
                for direction in directions:
                    data = logs[log].read_text(errors="replace")
                    rejected = re.findall(rf"LTE rate owner={owner} [^\n]* {direction} [^\n]*rate-rejected=[0-9]+/([0-9]+)", data)
                    require(any(map(int, rejected)), f"{owner} {direction} had no rate rejection in the production log")
    if modify:
        verify_sequence_continuity(capture, sequence_windows, 7 if rates else 6)
    sentinel = ("RANWEAVE-LTE-RATE-COMPLETE" if rates else
                "RANWEAVE-LTE-MODIFICATION-COMPLETE" if modify else "RANWEAVE-LTE-DUAL-STACK-COMPLETE")
    print(f"{sentinel} {scenario}", flush=True)


def run_modification(owned, commands, enb, logs, mme, scenario, device, default, output):
    windows = {}

    def step(name):
        windows[name] = time.time_ns()
        (commands / (name + ".request")).touch(exist_ok=False)
        status = commands / (name + ".complete")
        wait_marker(mme, status, "last_nas_ul_count=", 3)
        mapping = dict(line.split("=") for line in status.read_text().splitlines())
        require(mapping["ebi"] == "6" and mapping["linked_ebi"] == "5", "unexpected dedicated PDN ownership")
        return int(mapping["sgw_teid"]), int(mapping["enb_teid"])

    def probe(tunnel, host, tag, wrong=None):
        flows = [("10.70.1.2", f"10.70.1.{host}", "lte-" + tag + "-v4")]
        if scenario == "ipv4v6":
            flows.append(("2001:db8:400:1::1234", f"2001:db8:400:1::{host:x}", "lte-" + tag + "-v6"))
        tunnel.probe_flows(device, flows, wrong_tunnel=wrong)
        require(socket.if_nametoindex(device) == original, "bearer modification recreated the owning TUN")

    original = socket.if_nametoindex(device)
    probe(default, 9, "initial-default")
    uplink_teid, downlink_teid = step("setup")
    wait_marker(enb, logs["lte-enb"], "DRB user plane ready for LTE UE 46001 EBI=6")
    dedicated = Tunnel(default.sock, default.peer, uplink_teid, downlink_teid)
    probe(dedicated, 9, "initial-dedicated")
    require(step("replace") == (uplink_teid, downlink_teid), "TFT replacement changed tunnel identity")
    probe(default, 9, "old-tft")
    probe(dedicated, 10, "replacement")
    require(step("invalid") == (uplink_teid, downlink_teid), "invalid TFT modified a tunnel")
    probe(dedicated, 10, "rejected-update")
    step("add")
    probe(dedicated, 11, "added-filter")
    step("delete")
    probe(default, 11, "deleted-filter")

    new_sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    new_sock.bind(("127.0.0.6", 2152))
    new_ul, new_dl = step("transport")
    require(new_dl == downlink_teid and new_ul != uplink_teid, "S1-U replacement changed the eNB address binding")
    moved = Tunnel(new_sock, default.peer, new_ul, new_dl)
    probe(moved, 10, "updated-peer", wrong=dedicated)
    probe(default, 9, "default-sibling")
    step("release")
    moved.send(udp_packet("10.70.1.10", "10.70.1.2", 42009, 49152, b"dedicated-released"), evidence=False)
    wait_marker(enb, logs["lte-enb"], f"Dropped S1-U T-PDU for retired TEID 0x{new_dl:08X}")
    probe(default, 10, "released-dedicated")
    record_wire(output, default, dedicated, moved)
    groups = [("setup", "replace"), ("replace", "invalid"), ("invalid", "add"),
              ("add", "delete"), ("transport", "release")]
    return [(windows[first], windows[last]) for first, last in groups]


def run_rates(commands, enb, logs, mme, scenario, device, default, output):
    original = socket.if_nametoindex(device)
    epochs = {}

    def step(name):
        epochs[name] = time.time_ns()
        (commands / (name + ".request")).touch(exist_ok=False)
        status = commands / (name + ".complete")
        wait_marker(mme, status, "last_nas_ul_count=", 3)
        return dict(line.split("=") for line in status.read_text().splitlines())

    def setup(name, ebi):
        mapping = step(name)
        require((int(mapping["ebi"]), int(mapping["linked_ebi"])) == (ebi, 5), "dedicated EBI/PDN differs")
        wait_marker(enb, logs["lte-enb"], f"DRB user plane ready for LTE UE 46001 EBI={ebi}")
        return Tunnel(default.sock, default.peer, int(mapping["sgw_teid"]), int(mapping["enb_teid"]))

    non_gbr = setup("setup", 6)
    gbr = setup("gbr", 7)
    default_flow = (default, device, "10.70.1.2", "10.70.1.10")
    dedicated_flow = (non_gbr, device, "2001:db8:400:1::1234", "2001:db8:400:1::9") if scenario == "ipv4v6" else (
        non_gbr, device, "10.70.1.2", "10.70.1.9")
    gbr_flow = (gbr, device, "10.70.1.2", "10.70.1.11")
    non_gbr_flows = [default_flow, dedicated_flow]
    windows = []

    def run(name, flows, rounds=65, interval=.025, peer_dl=None):
        window = rate_window(name, flows, rounds=rounds, interval=interval, peer_dl=peer_dl)
        windows.append(window)
        require(socket.if_nametoindex(device) == original, "rate modification recreated the LTE TUN")
        return window

    control = run("lte-control", non_gbr_flows + [gbr_flow], rounds=6, interval=.12)
    verify_rate_window(control, [0, 1, 2], 64000, limited=False)
    aggregate = run("lte-aggregate", non_gbr_flows, rounds=75)
    verify_rate_window(aggregate, [0, 1], 128000, limited=True)

    step("apn-low")
    step("apn-invalid")
    apn = run("lte-apn", non_gbr_flows, peer_dl=([0, 1], 64000))
    verify_rate_window(apn, [0, 1], 64000, limited=True)
    require(sum(flow.get("peer_rejected_dl", 0) for flow in apn["flows"]) > 0,
            "isolated PGW did not exercise its APN-AMBR downlink cap")
    require(all(flow["sent_gtpu_dl"] == flow["delivered_dl"] for flow in apn["flows"]),
            "the isolated PGW admitted data which the application did not receive")

    step("apn-high")
    before = run("lte-mbr-before", [gbr_flow, default_flow])
    verify_rate_window(before, [0], 64000, limited=True)
    verify_rate_window(before, [1], 256000, limited=False)
    same = step("mbr-up")
    require((int(same["sgw_teid"]), int(same["enb_teid"])) == (gbr.ul, gbr.dl), "MBR update changed TEIDs")
    raised = run("lte-mbr-raised", [gbr_flow, default_flow], rounds=55, interval=.034)
    verify_rate_window(raised, [0, 1], 256000, limited=False)
    step("mbr-down")
    reduced = run("lte-mbr-reduced", [gbr_flow, default_flow])
    verify_rate_window(reduced, [0], 64000, limited=True)
    verify_rate_window(reduced, [1], 256000, limited=False)

    step("release")
    (output / "rate-windows.json").write_text(json.dumps(windows, indent=2) + "\n")
    return [(epochs[first], epochs[last])
            for first, last in (("apn-high", "mbr-up"), ("mbr-up", "mbr-down"), ("mbr-down", "release"))]


def verify_sequence_continuity(capture, windows, drb):
    for direction in (0, 1):
        events = [event for event in capture if event["drb"] == drb and event["direction"] == direction]
        groups = [[event for event in events if first <= event["timestamp_ns"] < last] for first, last in windows]
        require(all(groups), f"missing LTE Uu data in DRB {drb} direction {direction} during modification")
        require(all(
            max(a["pdcp_sn"] for a in earlier) < min(b["pdcp_sn"] for b in later) and
            max(a["am_sn"] for a in earlier) < min(b["am_sn"] for b in later) for earlier, later in zip(groups, groups[1:])),
            f"LTE PDCP/RLC sequences overlapped across modification of DRB {drb} direction {direction}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=lambda path: Path(path).resolve())
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    parser.add_argument("--scenario", choices=("ipv4", "ipv6", "ipv4v6"), required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--modify", action="store_true")
    mode.add_argument("--rates", action="store_true")
    parser.add_argument("--repeat", type=int, choices=tuple(range(1, 21)), default=3)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    parser.add_argument("--soak-seconds", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--soak-interval", type=int, default=20, help=argparse.SUPPRESS)
    args = parser.parse_args()
    modify = args.modify or args.rates
    if (modify and args.scenario == "ipv6") or (not modify and args.scenario == "ipv4"):
        parser.error("use IPv4 or IPv4v6 for --modify, or IPv6/IPv4v6 for the dual-stack regression")
    os.environ["RANWEAVE_SOAK_SECONDS"] = str(args.soak_seconds)
    os.environ["RANWEAVE_SOAK_INTERVAL"] = str(args.soak_interval)
    if args.isolated_from:
        run_isolated(args.build, args.output, args.scenario, args.isolated_from, modify, args.rates)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    for i in range(args.repeat):
        out = args.output / f"run-{i+1}"
        out.mkdir()
        subprocess.run(["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                        sys.executable, Path(__file__).resolve(), args.build, out,
                        "--scenario", args.scenario, "--isolated-from", os.readlink("/proc/self/ns/net"),
                        "--soak-seconds", str(args.soak_seconds), "--soak-interval", str(args.soak_interval),
                        *(("--rates",) if args.rates else ("--modify",) if args.modify else ())],
                       check=True, timeout=40 + args.soak_seconds + 60)


if __name__ == "__main__":
    main()
