#!/usr/bin/env python3
"""Read-only per-boundary sampler for the the performance rebaseline isolated diagnostic.

One tick records, with a wall and monotonic timestamp:
  * per-socket: local/peer endpoint, tx/rx queue, per-socket drops, inode,
    owner pid/fd/comm, and the ss skmem tuple (rb = receive budget, o = drops)
  * per-interface: rx/tx bytes, packets, errors, dropped (ip -s link)
  * per-pid: per-thread state, utime+stime, schedstat run/wait ns, VmRSS
  * host: MemAvailable, SwapUsed, PSI cpu/mem/io, load
  * TCP: RetransSegs/OutSegs/InSegs and TcpExtLostRetransmit

It never sends, binds, setsockopt's, writes a procfs file or signals a process.
The namespace `host` means the host network namespace; any other value is passed
to `ip netns exec`.
"""
import argparse
import json
import os
import subprocess
import time


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def ns_cat(ns, path):
    if ns in ("", "host", "-"):
        try:
            return open(path).read()
        except OSError:
            return ""
    return run(["ip", "netns", "exec", ns, "cat", path]).stdout


def ns_cmd(ns, cmd):
    if ns in ("", "host", "-"):
        return run(cmd)
    return run(["ip", "netns", "exec", ns] + cmd)


def parse_udp_table(text):
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            local_port = int(parts[1].split(":")[1], 16)
            txq, rxq = (int(v, 16) for v in parts[4].split(":"))
            inode = int(parts[9])
            drops = int(parts[12]) if len(parts) >= 13 else 0
        except (ValueError, IndexError):
            continue
        rows.append({"port": local_port, "local": parts[1], "remote": parts[2],
                     "txq": txq, "rxq": rxq, "inode": inode, "drops": drops})
    return rows


def parse_ss(ns):
    """inode -> skmem dict, from `ss -uanme` in the namespace."""
    out = {}
    res = ns_cmd(ns, ["ss", "-uanme"])
    inode = None
    for line in res.stdout.splitlines():
        if "ino:" in line:
            for token in line.split():
                if token.startswith("ino:"):
                    inode = int(token[4:])
        elif "skmem:" in line and inode is not None:
            body = line.split("skmem:(")[1].split(")")[0]
            kv = {}
            for item in body.split(","):
                item = item.strip()
                if not item:
                    continue
                key, _, value = item.partition(" ")
                # items look like 'r0' or 'rb212992'; split trailing digits
                name = key.rstrip("0123456789")
                number = key[len(name):]
                kv[name] = int(number) if number else 0
            out[inode] = kv
            inode = None
    return out


def socket_owners(pids):
    owners = {}
    for pid in pids:
        try:
            comm = open(f"/proc/{pid}/comm").read().strip()
        except OSError:
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                try:
                    owners[int(link[8:-1])] = {"pid": pid, "fd": int(fd), "comm": comm}
                except ValueError:
                    pass
    return owners


def ns_pids(ns):
    if ns in ("", "host", "-"):
        return [int(p) for p in os.listdir("/proc") if p.isdigit() and pid_exists(int(p))]
    return [int(p) for p in run(["ip", "netns", "pids", ns]).stdout.split()]


def pid_exists(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def iface_stats(ns, name):
    res = ns_cmd(ns, ["ip", "-s", "link", "show", "dev", name])
    lines = res.stdout.splitlines()
    stats = {"ns": ns, "iface": name}
    for index, line in enumerate(lines):
        fields = line.split()
        if fields[:1] == ["RX:"] and index + 1 < len(lines):
            nums = lines[index + 1].split()
            if len(nums) >= 6:
                stats.update(rx_bytes=int(nums[0]), rx_packets=int(nums[1]),
                             rx_errors=int(nums[2]), rx_dropped=int(nums[3]),
                             rx_missed=int(nums[4]))
        if fields[:1] == ["TX:"] and index + 1 < len(lines):
            nums = lines[index + 1].split()
            if len(nums) >= 4:
                stats.update(tx_bytes=int(nums[0]), tx_packets=int(nums[1]),
                             tx_errors=int(nums[2]), tx_dropped=int(nums[3]))
    stats["up"] = any("state UP" in line for line in lines)
    return stats


def pid_stats(pid):
    entry = {"pid": pid, "alive": os.path.exists(f"/proc/{pid}")}
    if not entry["alive"]:
        return entry
    try:
        entry["comm"] = open(f"/proc/{pid}/comm").read().strip()
        statm = open(f"/proc/{pid}/statm").read().split()
        entry["rss_pages"] = int(statm[1])
        status = open(f"/proc/{pid}/status").read()
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                entry["vmrss_kb"] = int(line.split()[1])
            if line.startswith("Threads:"):
                entry["thread_count"] = int(line.split()[1])
    except (OSError, IndexError, ValueError):
        return entry
    threads = {}
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            tdir = f"/proc/{pid}/task/{tid}"
            try:
                raw = open(f"{tdir}/stat").read()
                tail = raw[raw.rfind(")") + 1:].split()
                cpu_ticks = int(tail[11]) + int(tail[12])  # utime, stime
                state = tail[0]
                sched = open(f"{tdir}/schedstat").read().split()
                threads[tid] = {"state": state, "cpu_ticks": cpu_ticks,
                                "run_ns": int(sched[0]), "wait_ns": int(sched[1])}
            except (OSError, IndexError, ValueError):
                continue
    except OSError:
        pass
    entry["threads"] = threads
    return entry


def snmp_zip(ns, proto):
    lines = ns_cat(ns, "/proc/net/snmp").splitlines()
    for index, line in enumerate(lines):
        if line.startswith(proto + ":"):
            names = line.split()[1:]
            values = lines[index + 1].split()[1:]
            return {n: int(v) for n, v in zip(names, values) if v.isdigit()}
    return {}


def netstat_zip(ns, proto):
    lines = ns_cat(ns, "/proc/net/netstat").splitlines()
    for index, line in enumerate(lines):
        if line.startswith(proto + ":"):
            names = line.split()[1:]
            values = lines[index + 1].split()[1:]
            return {n: int(v) for n, v in zip(names, values) if v.isdigit()}
    return {}


def host_counters(ns):
    mem = {}
    for line in ns_cat(ns, "/proc/meminfo").splitlines():
        if line.startswith("MemAvailable:"):
            mem["mem_available_kb"] = int(line.split()[1])
        elif line.startswith("SwapTotal:"):
            mem["swap_total_kb"] = int(line.split()[1])
        elif line.startswith("SwapFree:"):
            mem["swap_free_kb"] = int(line.split()[1])
    psi = {}
    for kind in ("cpu", "memory", "io"):
        for line in ns_cat(ns, f"/proc/pressure/{kind}").splitlines():
            if line.startswith("some"):
                psi[kind] = float(line.split()[1].split("=")[1])
    load = open("/proc/loadavg").read().split()
    vstat = {}
    for line in open("/proc/vmstat").read().splitlines():
        if line.split()[0] in ("pswpin", "pswpout", "pgmajfault"):
            vstat[line.split()[0]] = int(line.split()[1])
    return {"mem": mem, "psi": psi, "load1": float(load[0]), "vmstat": vstat}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--stop", required=True)
    parser.add_argument("--interval-ms", type=int, default=1000)
    parser.add_argument("--sock", action="append", default=[], help="NS:PORT")
    parser.add_argument("--iface", action="append", default=[], help="NS:IFACE")
    parser.add_argument("--pid", action="append", default=[], help="PID")
    parser.add_argument("--tcp-ns", action="append", default=["host"])
    parser.add_argument("--host-ns", default="host")
    args = parser.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    socks = []
    for spec in args.sock:
        ns, _, port = spec.rpartition(":")
        socks.append((ns, int(port)))
    ifaces = []
    for spec in args.iface:
        ns, _, name = spec.rpartition(":")
        ifaces.append((ns, name))
    pids = [int(x) for x in args.pid]
    ns_cache = {}
    with open(args.out, "w") as handle:
        while not os.path.exists(args.stop):
            tick_wall = time.time_ns()
            tick_mono = time.monotonic_ns()
            record = {"wall_ns": tick_wall, "mono_ns": tick_mono,
                      "host": host_counters(args.host_ns), "socks": [], "ifaces": [],
                      "pids": [], "tcp": {}}
            by_ns = set()
            for ns, _ in socks:
                by_ns.add(ns)
            for ns, _ in ifaces:
                by_ns.add(ns)
            table_cache = {}
            ss_cache = {}
            owner_cache = {}
            for ns in by_ns:
                table_cache[ns] = parse_udp_table(ns_cat(ns, "/proc/net/udp"))
                ss_cache[ns] = parse_ss(ns)
                pids_here = set(ns_pids(ns))
                owner_cache[ns] = socket_owners(sorted(pids_here | set(pids)))
            for ns, port in socks:
                matches = [r for r in table_cache[ns] if r["port"] == port]
                if not matches:
                    record["socks"].append({"ns": ns, "port": port, "missing": True})
                    continue
                for row in matches:
                    entry = dict(row)
                    entry["ns"] = ns
                    entry["skmem"] = ss_cache[ns].get(row["inode"], {})
                    entry["owner"] = owner_cache[ns].get(row["inode"], {})
                    record["socks"].append(entry)
            for ns, name in ifaces:
                record["ifaces"].append(iface_stats(ns, name))
            for pid in pids:
                record["pids"].append(pid_stats(pid))
            for ns in args.tcp_ns:
                tcp = snmp_zip(ns, "Tcp")
                ext = netstat_zip(ns, "TcpExt")
                keys = ("RetransSegs", "OutSegs", "InSegs", "InErrs", "AttemptFails")
                record["tcp"][ns] = {k: tcp.get(k) for k in keys}
                record["tcp"][ns].update(
                    {"TCPLostRetransmit": ext.get("TCPLostRetransmit"),
                     "TCPTimeouts": ext.get("TCPTimeouts"),
                     "TCPRcvCoalesce": ext.get("TCPRcvCoalesce")})
            handle.write(json.dumps(record, separators=(",", ":")) + "\n")
            handle.flush()
            time.sleep(max(0.02, args.interval_ms / 1000.0))


if __name__ == "__main__":
    main()
