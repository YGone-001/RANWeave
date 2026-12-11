#!/usr/bin/env python3
"""the TCP RTT attribution cross-boundary TCP correlator.

Matches the same inner TCP segments (by 5-tuple, seq, len, ack) across the UE
TUN, the eNB S1-U (inside GTP-U), the SGW-U/PGW-U internal hop and the PDN TUN
captures, then reports per-flow round-trip and per-hop delay distributions.

All captures are taken on one host, so their PCAP timestamps share
CLOCK_REALTIME and are directly comparable. RLC trace timestamps use
CLOCK_MONOTONIC; the realtime-monotonic offset is recorded separately.
"""
import argparse
import json
import statistics
import subprocess
import sys

FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
          "tcp.seq", "tcp.ack", "tcp.len", "tcp.flags.ack"]


def extract(path):
    cmd = ["tshark", "-r", path, "-Y", "tcp", "-T", "fields", "-E", "separator=|",
           "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        p = line.split("|")
        if len(p) < 9:
            continue
        try:
            t = float(p[0])
            src = p[1].split(",")[-1]
            dst = p[2].split(",")[-1]
            sport = int(p[3])
            dport = int(p[4])
            seq = int(p[5])
            ack = int(p[6]) if p[6] else 0
            ln = int(p[7]) if p[7] else 0
            ackflag = p[8] in ("1", "True")
        except (ValueError, IndexError):
            continue
        rows.append({"t": t, "src": src, "dst": dst, "sport": sport, "dport": dport,
                     "seq": seq, "ack": ack, "len": ln, "ackflag": ackflag})
    return rows


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    k = int(round((len(s) - 1) * q))
    return s[k]


def summarise(values):
    if not values:
        return {"n": 0}
    ms = [v * 1000.0 for v in values]
    return {"n": len(ms), "mean": round(statistics.mean(ms), 3),
            "p50": round(pct(ms, 0.5), 3), "p95": round(pct(ms, 0.95), 3),
            "min": round(min(ms), 3), "max": round(max(ms), 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tun", required=True)
    ap.add_argument("--s1u", required=True)
    ap.add_argument("--pdn", required=True)
    ap.add_argument("--internal", default="")
    ap.add_argument("--flow-src", default="", help="UE IPv4 to select uplink flows")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    tun = extract(args.tun)
    if not args.flow_src:
        # The UE is the busiest uplink source at its own TUN.
        volume = {}
        for r in tun:
            if r["len"] > 0:
                volume[r["src"]] = volume.get(r["src"], 0) + r["len"]
        if volume:
            args.flow_src = max(volume, key=volume.get)
    s1u = extract(args.s1u)
    pdn = extract(args.pdn)
    internal = extract(args.internal) if args.internal else []

    # Uplink data segments as seen at the UE TUN: src is the UE.
    flows = {}
    for r in tun:
        if args.flow_src and r["src"] != args.flow_src:
            continue
        if r["len"] <= 0:
            continue
        key = (r["sport"], r["dport"], r["dst"])
        flows.setdefault(key, {"data": [], "acks": []})["data"].append(r)
    for r in tun:
        if args.flow_src and r["dst"] != args.flow_src:
            continue
        if not r["ackflag"]:
            continue
        key = (r["dport"], r["sport"], r["src"])
        if key in flows:
            flows[key]["acks"].append(r)

    # Index S1-U and PDN by (sport, seq) for the same uplink data segment.
    def index(rows, sport_key, seq_key="seq"):
        out = {}
        for r in rows:
            if r["len"] <= 0:
                continue
            out.setdefault((r[sport_key], r[seq_key]), []).append(r["t"])
        return out

    s1u_data = index(s1u, "sport")
    pdn_data = index(pdn, "sport")
    int_data = index(internal, "sport") if internal else {}

    # ACK index by (dport, ack) at each boundary (ACKs travel towards the UE).
    def ack_index(rows, dport_key="dport"):
        out = {}
        for r in rows:
            if not r["ackflag"] or r["len"] > 0:
                continue
            out.setdefault((r[dport_key], r["ack"]), []).append(r["t"])
        return out

    s1u_ack = ack_index(s1u)
    pdn_ack = ack_index(pdn)
    int_ack = ack_index(internal) if internal else {}

    result = {"flows": {}, "totals": {}}
    all_client_rtt, all_ul_hop, all_epc_fwd, all_server, all_epc_ret, all_dl_hop = ([] for _ in range(6))
    for key, flow in sorted(flows.items()):
        data = sorted(flow["data"], key=lambda r: r["t"])
        acks = sorted(flow["acks"], key=lambda r: r["t"])
        rtts, ul_hops, epc_fwd, server, epc_ret, dl_hops = [], [], [], [], [], []
        for seg in data:
            end = seg["seq"] + seg["len"]
            # Sender RTT: first ACK at the UE TUN that covers this segment.
            match = None
            for a in acks:
                if a["t"] < seg["t"]:
                    continue
                if a["ack"] >= end:
                    match = a
                    break
            if match is not None:
                rtts.append(match["t"] - seg["t"])
                s1u_ack_times = s1u_ack.get((key[0], match["ack"]))
                if s1u_ack_times:
                    dl_hops.append(match["t"] - min(s1u_ack_times))
            ts1 = s1u_data.get((key[0], seg["seq"]))
            if ts1:
                ul_hops.append(min(ts1) - seg["t"])
                ack_times = s1u_ack.get((key[0], end))
                pdn_times = pdn_data.get((key[0], seg["seq"]))
                pdn_ack_times = pdn_ack.get((key[0], end))
                if ack_times:
                    server.append(min(ack_times) - min(ts1))
                if pdn_times:
                    epc_fwd.append(min(pdn_times) - min(ts1))
                if pdn_ack_times and ack_times:
                    epc_ret.append(min(ack_times) - min(pdn_ack_times))
        result["flows"][str(key)] = {
            "segments": len(data), "acks": len(acks),
            "client_rtt_ms": summarise(rtts),
            "ul_tun_to_s1u_ms": summarise(ul_hops),
            "epc_s1u_to_pdn_ms": summarise(epc_fwd),
            "server_turnaround_ms": summarise(server),
            "epc_pdn_ack_to_s1u_ms": summarise(epc_ret),
        }
        all_client_rtt += rtts
        all_dl_hop += dl_hops
        all_ul_hop += ul_hops
        all_epc_fwd += epc_fwd
        all_server += server
        all_epc_ret += epc_ret
    result["totals"] = {
        "client_rtt_ms": summarise(all_client_rtt),
        "ul_tun_to_s1u_ms": summarise(all_ul_hop),
        "epc_s1u_to_pdn_ms": summarise(all_epc_fwd),
        "server_turnaround_ms": summarise(all_server),
        "epc_pdn_ack_to_s1u_ms": summarise(all_epc_ret),
        "dl_s1u_to_tun_ms": summarise(all_dl_hop),
    }
    json.dump(result, open(args.out, "w"), indent=1)
    print(json.dumps(result["totals"], indent=1))


if __name__ == "__main__":
    sys.exit(main())
