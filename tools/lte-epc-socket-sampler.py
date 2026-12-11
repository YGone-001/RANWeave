#!/usr/bin/env python3
"""Read-only R1C socket sampler for an isolated Open5GS namespace.

It never sends, binds or changes anything. Each tick it reads the namespace's
UDP socket table, maps every socket inode to the owning PID/FD/command, and
writes one JSON object per line. Global UDP counters are recorded with the
same tick so a socket-level drop can be separated from a kernel-global error.
"""
import argparse
import json
import os
import subprocess
import time


def run(command):
    return subprocess.run(command, capture_output=True, text=True)


def ns_cat(namespace, path):
    return run(["ip", "netns", "exec", namespace, "cat", path]).stdout


def udp_rows(text):
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            local = parts[1]
            remote = parts[2]
            tx_queue, rx_queue = (int(value, 16) for value in parts[4].split(":"))
            inode = int(parts[9])
            drops = int(parts[12]) if len(parts) >= 13 else 0
        except (ValueError, IndexError):
            continue
        rows.append(
            {
                "local": local,
                "remote": remote,
                "tx_queue": tx_queue,
                "rx_queue": rx_queue,
                "inode": inode,
                "drops": drops,
            }
        )
    return rows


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


def socket_owners(namespace):
    owners = {}
    pids = run(["ip", "netns", "pids", namespace]).stdout.split()
    for pid_text in pids:
        try:
            pid = int(pid_text)
            comm = open(f"/proc/{pid}/comm").read().strip()
        except (OSError, ValueError):
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd_text in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd_text}")
                fd = int(fd_text)
            except (OSError, ValueError):
                continue
            if link.startswith("socket:["):
                try:
                    inode = int(link[8:-1])
                except ValueError:
                    continue
                owners[inode] = {"pid": pid, "comm": comm, "fd": fd}
    return owners


def process_stats(pid):
    try:
        fields = open(f"/proc/{pid}/stat").read().split()
        return {
            "cpu_ticks": int(fields[13]) + int(fields[14]),
            "rss_kb": int(fields[23]) * os.sysconf("SC_PAGE_SIZE") // 1024,
        }
    except (OSError, IndexError, ValueError):
        return {}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ns", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--stop", required=True)
    parser.add_argument("--interval-ms", type=int, default=1000)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as handle:
        while not os.path.exists(args.stop):
            tick = time.time_ns()
            owners = socket_owners(args.ns)
            rows = udp_rows(ns_cat(args.ns, "/proc/net/udp"))
            sockets = []
            for row in rows:
                owner = owners.get(row["inode"], {})
                entry = dict(row)
                entry.update(owner)
                if owner:
                    entry.update(process_stats(owner["pid"]))
                sockets.append(entry)
            handle.write(
                json.dumps(
                    {
                        "ts_ns": tick,
                        "udp": snmp_udp(args.ns),
                        "sockets": sockets,
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )
            handle.flush()
            time.sleep(max(0.1, args.interval_ms / 1000.0))


if __name__ == "__main__":
    main()