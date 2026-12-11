#!/usr/bin/env python3
"""R1C bounded capture around one paced level.

Captures the Uu socket, the S1-U veth on both sides, the echo-side TUN and a
set of representative UE TUNs. The captures are metadata: the sender/echo
sequence traces remain the authoritative packet accounting.
"""
import argparse
import json
import os
import shutil
import subprocess
import time


def run(command):
    return subprocess.run(command, capture_output=True, text=True)


def nsrun(namespace, command):
    return run(["ip", "netns", "exec", namespace] + command)


def tun_for(namespace, ip):
    for line in nsrun(namespace, ["ip", "-br", "addr"]).stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2].split("/")[0] == ip:
            return parts[0]
    return None


def read_ip(log_dir, index):
    try:
        text = open(os.path.join(log_dir, f"ue{index}.log"), errors="ignore").read()
    except OSError:
        return None
    marker = text.find("IPv4=")
    if marker < 0:
        return None
    digits = []
    for ch in text[marker + 5:]:
        if ch.isdigit() or ch == ".":
            digits.append(ch)
        else:
            break
    return "".join(digits) or None


def interface_exists(namespace, iface):
    return test_iface(namespace, iface)


def test_iface(namespace, iface):
    return nsrun(namespace, ["ip", "link", "show", iface]).returncode == 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ue-ns", default="d10ue")
    parser.add_argument("--epc-ns", default="d10epc")
    parser.add_argument("--ue-log-dir", required=True)
    parser.add_argument("--indices", default="1,2,16")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--seconds", type=float, default=75.0)
    parser.add_argument("--tcpdump", default="tcpdump")
    args = parser.parse_args()
    if shutil.which(args.tcpdump) is None:
        print(json.dumps({"error": "tcpdump missing"}))
        return 1
    os.makedirs(args.out_dir, exist_ok=True)
    captures = []
    processes = []

    def start(namespace, iface, name, extra):
        path = os.path.join(args.out_dir, name)
        command = ["ip", "netns", "exec", namespace, args.tcpdump, "-i", iface, "-n", "-s", "256", "-w", path] + extra
        processes.append((name, path, subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)))
        captures.append({"ns": namespace, "iface": iface, "file": path, "filter": " ".join(extra)})

    start(args.ue_ns, "lo", "uu.pcap", ["udp", "port", "47100"])
    if test_iface(args.ue_ns, "d10e1"):
        start(args.ue_ns, "d10e1", "s1u-ue.pcap", ["udp", "port", "2152"])
    if test_iface(args.epc_ns, "d10e0"):
        start(args.epc_ns, "d10e0", "s1u-epc.pcap", ["udp", "port", "2152"])
    if test_iface(args.epc_ns, "d10tun"):
        start(args.epc_ns, "d10tun", "echo-tun.pcap", ["udp"])
    for text in args.indices.split(","):
        try:
            index = int(text)
        except ValueError:
            continue
        ip = read_ip(args.ue_log_dir, index)
        if not ip:
            continue
        tun = tun_for(args.ue_ns, ip)
        if not tun:
            continue
        start(args.ue_ns, tun, f"ue{index}-tun.pcap", ["udp"])
    time.sleep(max(1.0, args.seconds))
    for _, _, process in processes:
        process.terminate()
    for _, _, process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
    summary = {"captures": captures, "files": {}}
    for name, path, _ in processes:
        try:
            counted = run([args.tcpdump, "-r", path, "-nn"]).stdout.count("\n")
        except OSError:
            counted = 0
        summary["files"][name] = {"path": path, "bytes": os.path.getsize(path) if os.path.exists(path) else 0,
                                  "packets": counted}
    with open(os.path.join(args.out_dir, "capture-summary.json"), "w") as handle:
        json.dump(summary, handle, indent=1)
    print(json.dumps(summary["files"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())