#!/usr/bin/env python3
"""the performance rebaseline analysis: align iperf3 JSON, boundary-sampler JSONL and per-hop
PCAP counts into one per-second table. Read-only; writes JSON + markdown.

Kernel socket drops stay in their own columns and are never subtracted from
packet or sequence counts.
"""
import argparse
import json
import subprocess

CLK_TCK = 100  # USER_HZ on x86_64 Linux


def load_jsonl(path):
    rows = []
    for line in open(path):
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def iperf_summary(path):
    data = json.load(open(path))
    start = data.get("start", {})
    test_start = start.get("test_start", {})
    intervals = []
    for item in data.get("intervals", []):
        streams = item.get("streams", [])
        recv = sum(s.get("sum", s).get("bits_per_second", 0) for s in streams)
        sent = sum(s.get("sum", s).get("bits_per_second", 0) for s in streams)
        intervals.append({
            "t": item.get("sum", {}).get("start"),
            "recv_bps": recv,
            "sent_bps": sent,
            "retransmits": sum(s.get("sum", s).get("retransmits", 0) or 0 for s in streams),
        })
    end = data.get("end", {})
    return {
        "test_start": test_start,
        "start_timestamp": start.get("timestamp", {}).get("timesecs"),
        "connections": [
            {"local": c.get("local_host"), "remote": c.get("remote_host"),
             "port": c.get("remote_port")} for c in start.get("connected", [])
        ],
        "intervals": intervals,
        "sum_received_bps": end.get("sum_received", {}).get("bits_per_second"),
        "sum_sent_bps": end.get("sum_sent", {}).get("bits_per_second"),
        "retransmits": end.get("sum_sent", {}).get("retransmits"),
        "bytes_received": end.get("sum_received", {}).get("bytes"),
        "seconds": end.get("sum_received", {}).get("seconds"),
        "cpu": end.get("cpu_utilization_percent"),
    }


def sampler_table(rows):
    """Per-tick socket/iface/pid summaries keyed by (ns,port)/(ns,iface)/pid."""
    out = []
    for r in rows:
        tick = {"wall": r["wall_ns"] / 1e9, "mono": r["mono_ns"] / 1e9,
                "mem_available_kb": r["host"]["mem"].get("mem_available_kb"),
                "psi_cpu": r["host"]["psi"].get("cpu"),
                "psi_mem": r["host"]["psi"].get("memory"),
                "socks": {}, "ifaces": {}, "pids": {}, "tcp": r.get("tcp", {})}
        for s in r["socks"]:
            if s.get("missing"):
                tick["socks"][f'{s["ns"]}:{s["port"]}:missing'] = True
                continue
            key = f'{s["ns"]}:{s["port"]}:{s["inode"]}'
            tick["socks"][key] = {
                "rxq": s["rxq"], "txq": s["txq"], "drops": s["drops"],
                "rb": s.get("skmem", {}).get("rb"),
                "sk_o": s.get("skmem", {}).get("o"),
                "comm": s.get("owner", {}).get("comm"),
            }
        for i in r["ifaces"]:
            tick["ifaces"][f'{i["ns"]}:{i["iface"]}'] = {
                "rx_packets": i.get("rx_packets"), "tx_packets": i.get("tx_packets"),
                "rx_bytes": i.get("rx_bytes"), "tx_bytes": i.get("tx_bytes"),
                "rx_dropped": i.get("rx_dropped"), "tx_dropped": i.get("tx_dropped"),
            }
        for p in r["pids"]:
            if not p.get("alive"):
                continue
            threads = {}
            for tid, st in p.get("threads", {}).items():
                threads[tid] = st
            tick["pids"][str(p["pid"])] = {"comm": p.get("comm"),
                                            "vmrss_kb": p.get("vmrss_kb"),
                                            "threads": threads}
        out.append(tick)
    return out


def deltas(table, field, sub):
    """Per-tick delta of a monotone counter under tick[field][key][sub]."""
    series = {}
    prev = {}
    for tick in table:
        for key, value in tick[field].items():
            if not isinstance(value, dict) or sub not in value:
                continue
            current = value[sub]
            if current is None:
                continue
            last = prev.get(key)
            prev[key] = current
            series.setdefault(key, []).append(None if last is None else current - last)
    return series


def pcap_counts(path):
    """Per-second frame counts from tshark io,stat (1 s buckets)."""
    result = subprocess.run(["tshark", "-r", path, "-q", "-z", "io,stat,1"],
                            capture_output=True, text=True)
    rows = []
    for line in result.stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 4 and "<>" in parts[1]:
            try:
                frames = int(parts[2])
            except ValueError:
                continue
            rows.append(frames)
    return {"file": path, "seconds": rows, "total": sum(rows)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iperf", required=True)
    parser.add_argument("--sampler", required=True)
    parser.add_argument("--pcap", action="append", default=[], help="label=path")
    parser.add_argument("--outdir", required=True)
    args = parser.parse_args()
    summary = iperf_summary(args.iperf)
    rows = sampler_table(load_jsonl(args.sampler))
    pcaps = {}
    for spec in args.pcap:
        label, _, path = spec.partition("=")
        pcaps[label] = pcap_counts(path)
    result = {
        "iperf": summary,
        "sampler_ticks": len(rows),
        "sampler_first_wall": rows[0]["wall"] if rows else None,
        "sampler_last_wall": rows[-1]["wall"] if rows else None,
        "iface_rx_packet_deltas": deltas(rows, "ifaces", "rx_packets"),
        "iface_tx_packet_deltas": deltas(rows, "ifaces", "tx_packets"),
        "socket_drop_deltas": deltas(rows, "socks", "drops"),
        "socket_rxq_max": {k: max((t["socks"][k]["rxq"] for t in rows if isinstance(t["socks"].get(k), dict)), default=None)
                           for k in (rows[0]["socks"] if rows else {})},
        "pcaps": pcaps,
    }
    json.dump(result, open(f"{args.outdir}/analysis.json", "w"), indent=1)

    def total(series):
        return {k: sum(v for v in vals if v is not None) for k, vals in series.items()}

    lines = ["# per-boundary totals", ""]
    lines.append(f"- sampler ticks: {len(rows)}")
    lines.append(f"- iperf sum_received: {summary['sum_received_bps'] and round(summary['sum_received_bps']/1e6, 2)} Mbit/s")
    lines.append(f"- iperf retransmits: {summary['retransmits']}")
    lines.append("")
    lines.append("| iface | rx packets (delta) | tx packets (delta) |")
    lines.append("|---|---:|---:|")
    for key, value in sorted(total(result["iface_rx_packet_deltas"]).items()):
        tx = total(result["iface_tx_packet_deltas"]).get(key, 0)
        lines.append(f"| {key} | {value} | {tx} |")
    lines.append("")
    lines.append("| socket | drops (delta) |")
    lines.append("|---|---:|")
    for key, value in sorted(total(result["socket_drop_deltas"]).items()):
        lines.append(f"| {key} | {value} |")
    lines.append("")
    lines.append("| pcap | frames |")
    lines.append("|---|---:|")
    for label, value in pcaps.items():
        lines.append(f"| {label} | {value['total']} ({value['file']}) |")
    open(f"{args.outdir}/analysis.md", "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
