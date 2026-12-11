#!/usr/bin/env python3
"""Split the uplink TUN->S1-U delay into UE-side and eNB-side parts.

Every uplink MSS-sized RLC data PDU carries exactly one inner IP packet, and
RLC delivers in order, so the k-th uplink data frame on the Uu corresponds to
the k-th uplink inner packet at the S1-U. Retransmitted RLC PDUs are
byte-identical and are removed by hash before alignment, so no packet is
counted twice. This is order alignment, not payload correlation: it is reported
as a per-packet interval, never as exact one-way latency for a named packet.
"""
import argparse
import hashlib
import json
import statistics
import subprocess


def fields(path, args):
    cmd = ["tshark", "-r", path, "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"] + args
    return subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()


def pct(values, q):
    s = sorted(values)
    return s[int(round((len(s) - 1) * q))] if s else None


def summ(values):
    ms = [v * 1000 for v in values]
    if not ms:
        return {"n": 0}
    return {"n": len(ms), "mean": round(statistics.mean(ms), 3), "p50": round(pct(ms, .5), 3),
            "p95": round(pct(ms, .95), 3), "min": round(min(ms), 3), "max": round(max(ms), 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tun", required=True)
    ap.add_argument("--uu", required=True)
    ap.add_argument("--s1u", required=True)
    ap.add_argument("--min-data-len", type=int, default=1000)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    # UE TUN uplink data, in order.
    tun = []
    for line in fields(a.tun, ["-Y", "tcp", "-e", "frame.time_epoch", "-e", "tcp.len", "-e", "ip.src"]):
        p = line.split("|")
        if len(p) >= 3 and p[1].isdigit() and int(p[1]) == 1348:
            tun.append(float(p[0]))
    # Uu uplink data frames (UE -> eNB), duplicates removed by payload hash.
    uu = []
    seen = set()
    for line in fields(a.uu, ["-Y", "udp", "-e", "frame.time_epoch", "-e", "udp.srcport",
                              "-e", "frame.len", "-e", "data.data"]):
        p = line.split("|")
        if len(p) < 4 or p[1] == "47100" or not p[2].isdigit():
            continue
        if int(p[2]) < a.min_data_len:
            continue
        digest = hashlib.sha1(p[3].encode()).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        uu.append(float(p[0]))
    # S1-U uplink inner packets (last ip.src is the inner source).
    s1u = []
    raw = subprocess.run(["tshark", "-r", a.s1u, "-Y", "udp.port==2152 && tcp",
                          "-T", "fields", "-E", "separator=|",
                          "-e", "frame.time_epoch", "-e", "tcp.len", "-e", "ip.src"],
                         capture_output=True, text=True).stdout
    for line in raw.splitlines():
        p = line.split("|")
        if len(p) < 3 or not p[1].isdigit() or int(p[1]) != 1348:
            continue
        srcs = p[2].split(",")
        if srcs[-1] == srcs[0]:
            continue  # downlink GTP-U (inner source is the server)
        s1u.append(float(p[0]))
    n = min(len(tun), len(uu), len(s1u))
    tun2uu, uu2s1u, tun2s1u = [], [], []
    for k in range(n):
        tun2uu.append(uu[k] - tun[k])
        uu2s1u.append(s1u[k] - uu[k])
        tun2s1u.append(s1u[k] - tun[k])
    result = {"aligned": n, "tun_packets": len(tun), "uu_frames": len(uu), "s1u_packets": len(s1u),
              "tun_to_uu_ms": summ(tun2uu), "uu_to_s1u_ms": summ(uu2s1u), "tun_to_s1u_ms": summ(tun2s1u)}
    json.dump(result, open(a.out, "w"), indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
