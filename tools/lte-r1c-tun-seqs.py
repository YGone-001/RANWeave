#!/usr/bin/env python3
"""Extract probe sequence/tag pairs from a TUN UDP capture.

The TUN captures are taken before PDCP/ciphering, so the 12-byte probe header
(seq, hash, tag) is visible. Only those 12 bytes are needed; the rest of the
payload is ignored. The output is per-tag received sets and missing ranges, to
place the first loss exactly at the TUN boundary.
"""
import argparse
import json
import subprocess
import sys


def parse_packet(line):
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 6:
        return None
    epoch, src, dst, sport, dport, payload = parts[:6]
    payload = payload.replace(",", "")
    if len(payload) < 24:
        return None
    try:
        seq = int(payload[0:8], 16)
        tag = int(payload[16:24], 16)
        stamp = float(epoch)
    except ValueError:
        return None
    return stamp, src, dst, sport, dport, seq, tag


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--ue-prefix", default="10.80.")
    parser.add_argument("--expected-total", type=int, default=0)
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    command = [
        "tshark", "-r", args.pcap, "-Y", "udp", "-T", "fields",
        "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
        "-e", "udp.srcport", "-e", "udp.dstport", "-e", "udp.payload",
    ]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    streams = {"ul": {}, "dl": {}}
    first = {"ul": None, "dl": None}
    count = {"ul": 0, "dl": 0}
    assert process.stdout is not None
    for line in process.stdout:
        packet = parse_packet(line)
        if packet is None:
            continue
        stamp, src, dst, sport, dport, seq, tag = packet
        if src.startswith(args.ue_prefix):
            direction = "ul"
        elif dst.startswith(args.ue_prefix):
            direction = "dl"
        else:
            continue
        streams[direction].setdefault(tag, set()).add(seq)
        count[direction] += 1
        if first[direction] is None or stamp < first[direction][0]:
            first[direction] = (stamp, tag, seq)
    process.wait()
    rows = []
    for direction in ("ul", "dl"):
        tags = []
        for tag in sorted(streams[direction]):
            seen = streams[direction][tag]
            total = max(args.expected_total, (max(seen) + 1) if seen else 0)
            missing = [seq for seq in range(total) if seq not in seen]
            ranges = []
            for seq in missing:
                if ranges and ranges[-1][1] + 1 == seq:
                    ranges[-1][1] = seq
                else:
                    ranges.append([seq, seq])
            tags.append({"tag": tag, "received": len(seen), "max_seq": max(seen) if seen else -1,
                         "missing": ranges[:64], "missing_count": len(missing),
                         "missing_truncated": len(ranges) > 64})
        rows.append({"direction": direction, "packets": count[direction], "first": first[direction], "tags": tags})
    result = {"pcap": args.pcap, "ue_prefix": args.ue_prefix, "expected_total": args.expected_total,
              "streams": rows}
    print(json.dumps(result, indent=1))
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(result, handle, indent=1)
    return 0 if count["ul"] or count["dl"] else 1


if __name__ == "__main__":
    sys.exit(main())