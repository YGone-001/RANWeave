#!/usr/bin/env python3
"""Read-only R1C sampler for the host, the UE namespace and the eNB sockets.

It samples the eNB Uu socket (47100) and S1-U socket (2152) by queue and drop
counter, the namespace UDP counters, PSI and the eNB process scheduling, once
per interval. It never changes any socket or process.
"""
import argparse
import os
import subprocess
import time


def run(command):
    return subprocess.run(command, capture_output=True, text=True)


def ns_cat(namespace, path):
    return run(["ip", "netns", "exec", namespace, "cat", path]).stdout


def meminfo():
    available = swap = 0
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            available = int(line.split()[1]) // 1024
        elif line.startswith("SwapTotal:"):
            total = int(line.split()[1])
        elif line.startswith("SwapFree:"):
            swap = (total - int(line.split()[1])) // 1024
    return available, swap


def pressure(kind):
    try:
        for line in open(f"/proc/pressure/{kind}"):
            if line.startswith("some"):
                return float(line.split()[1].split("=")[1])
    except OSError:
        pass
    return 0.0


def snmp_udp(namespace):
    values = {}
    lines = ns_cat(namespace, "/proc/net/snmp").splitlines()
    for index, line in enumerate(lines):
        if line.startswith("Udp:") and index + 1 < len(lines) and lines[index + 1].startswith("Udp:"):
            names = line.split()[1:]
            numbers = lines[index + 1].split()[1:]
            for name, number in zip(names, numbers):
                try:
                    values[name] = int(number)
                except ValueError:
                    pass
            break
    return values


def softnet(namespace):
    processed = dropped = 0
    for line in ns_cat(namespace, "/proc/net/softnet_stat").splitlines():
        fields = line.split()
        if len(fields) >= 3:
            try:
                processed += int(fields[0], 16)
                dropped += int(fields[1], 16)
            except ValueError:
                pass
    return processed, dropped


def udp_socket(namespace, port):
    for line in ns_cat(namespace, "/proc/net/udp").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 13:
            continue
        try:
            local_port = int(parts[1].split(":")[1], 16)
            tx_queue, rx_queue = (int(value, 16) for value in parts[4].split(":"))
            drops = int(parts[12])
        except (ValueError, IndexError):
            continue
        if local_port == port:
            return tx_queue, rx_queue, drops
    return 0, 0, 0


def enb_pid():
    output = run(["pgrep", "-x", "lte-enb"]).stdout.split()
    return int(output[0]) if output else None


def sched(pid):
    try:
        fields = open(f"/proc/{pid}/schedstat").read().split()
        return int(fields[0]) // 1_000_000, int(fields[1]) // 1_000_000
    except (OSError, IndexError, ValueError):
        return 0, 0


def cpu_ticks(pid):
    try:
        fields = open(f"/proc/{pid}/stat").read().split()
        return int(fields[13]) + int(fields[14])
    except (OSError, IndexError, ValueError):
        return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ue-ns", default="d10ue")
    parser.add_argument("--out", required=True)
    parser.add_argument("--stop", required=True)
    parser.add_argument("--interval-ms", type=int, default=1000)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as handle:
        handle.write(
            "ts,mem_avail_mb,swap_used_mb,psi_cpu_some,psi_mem_some,psi_io_some,"
            "udp_in,udp_inerr,udp_rcvbuf,udp_sndbuf,softnet_drop,"
            "uu_txq,uu_queue,uu_drops,s1u_txq,s1u_queue,s1u_drops,"
            "enb_pid,enb_cpu_ticks,enb_run_ms,enb_wait_ms\n"
        )
        while not os.path.exists(args.stop):
            available, swap = meminfo()
            udp = snmp_udp(args.ue_ns)
            _, dropped = softnet(args.ue_ns)
            uu_tx, uu_q, uu_drops = udp_socket(args.ue_ns, 47100)
            s1_tx, s1_q, s1_drops = udp_socket(args.ue_ns, 2152)
            pid = enb_pid()
            ticks = cpu_ticks(pid) if pid else 0
            run_ms, wait_ms = sched(pid) if pid else (0, 0)
            handle.write(
                f"{time.time():.3f},{available},{swap},{pressure('cpu'):.2f},{pressure('memory'):.2f},"
                f"{pressure('io'):.2f},{udp.get('InDatagrams', 0)},{udp.get('InErrors', 0)},"
                f"{udp.get('RcvbufErrors', 0)},{udp.get('SndbufErrors', 0)},{dropped},"
                f"{uu_tx},{uu_q},{uu_drops},{s1_tx},{s1_q},{s1_drops},"
                f"{pid or 0},{ticks},{run_ms},{wait_ms}\n"
            )
            handle.flush()
            time.sleep(max(0.1, args.interval_ms / 1000.0))


if __name__ == "__main__":
    main()