#!/usr/bin/env python3
"""Estimate the boundary lag between TUN, Uu (uplink data) and S1-U series.

The three boundaries carry the same uplink packets in order, so their
per-millisecond packet-count series are the same shape shifted by the delay at
each boundary. The lag with the highest Pearson correlation over a bounded
window is the boundary delay. This is an aggregate estimate (it assumes the
series is stationary over the analysed window), and it is drift-free because it
does not depend on per-packet ordinal alignment.
"""
import argparse
import hashlib
import math
import json
import subprocess


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()


def times_tun(path):
    out = []
    for line in run(["tshark", "-r", path, "-Y", "tcp && tcp.len>0", "-T", "fields",
                     "-E", "separator=|", "-e", "frame.time_epoch", "-e", "tcp.len"]):
        p = line.split("|")
        if len(p) == 2 and p[1] == "1348":
            out.append(float(p[0]))
    return out


def times_uu(path):
    out, seen = [], set()
    for line in run(["tshark", "-r", path, "-Y", "udp", "-T", "fields", "-E", "separator=|",
                     "-e", "frame.time_epoch", "-e", "udp.srcport", "-e", "frame.len", "-e", "data.data"]):
        p = line.split("|")
        if len(p) < 4 or p[1] == "47100" or not p[2].isdigit() or int(p[2]) < 1000:
            continue
        h = hashlib.sha1(p[3].encode()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        out.append(float(p[0]))
    return out


def times_s1u(path):
    out = []
    for line in run(["tshark", "-r", path, "-Y", "udp.port==2152 && tcp && tcp.len==1348",
                     "-T", "fields", "-E", "separator=|", "-e", "frame.time_epoch", "-e", "ip.src"]):
        p = line.split("|")
        if len(p) != 2:
            continue
        srcs = p[1].split(",")
        if len(srcs) == 2 and srcs[0] != srcs[1]:
            out.append(float(p[0]))
        elif len(srcs) == 1:
            out.append(float(p[0]))
    return out


def bins(times, lo, width=0.001, n=20000):
    import math
    series = [0.0] * n
    for t in times:
        i = int((t - lo) / width)
        if 0 <= i < n:
            series[i] += 1
    return series


def corr(a, b):
    n = len(a)
    ma, mb = sum(a) / n, sum(b) / n
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    da = math.sqrt(sum((x - ma) ** 2 for x in a))
    db = math.sqrt(sum((y - mb) ** 2 for y in b))
    return num / (da * db) if da and db else 0.0


def best_lag(reference, shifted, max_ms=60):
    lo = min(min(reference), min(shifted))
    ref = bins(reference, lo)
    best = (None, -2.0)
    for lag in range(0, max_ms + 1):
        sh = bins([t + lag / 1000.0 for t in shifted], lo)
        c = corr(ref, sh)
        if c > best[1]:
            best = (lag, c)
    return {"lag_ms": best[0], "pearson": round(best[1], 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tun", required=True)
    ap.add_argument("--uu", required=True)
    ap.add_argument("--s1u", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    tun, uu, s1u = times_tun(a.tun), times_uu(a.uu), times_s1u(a.s1u)
    n = min(len(tun), len(uu), len(s1u))
    tun, uu, s1u = tun[:n], uu[:n], s1u[:n]
    result = {"packets": n,
              "tun_to_uu": best_lag(uu, tun),
              "uu_to_s1u": best_lag(s1u, uu),
              "tun_to_s1u": best_lag(s1u, tun)}
    json.dump(result, open(a.out, "w"), indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
