#!/usr/bin/env python3
"""R1C first-loss direction classifier.

For one paced level, compare each sender's missing sequence set with the echo
server's received set. A sequence missing at the echo server was lost on the
uplink before the echo point; a sequence the echo server received but the
sender never saw was lost on the downlink after the echo point. Socket counters
recorded with the same run are attached, not subtracted from the packet counts.
"""
import argparse
import json
import os


def expand_ranges(ranges):
    values = set()
    for start, end in ranges:
        values.update(range(start, end + 1))
    return values


def load_json(path):
    try:
        return json.load(open(path))
    except (OSError, json.JSONDecodeError):
        return None


def classify(level_dir, level):
    summary = load_json(os.path.join(level_dir, f"summary-lossless-{level}.json"))
    if summary is None:
        return {"error": "summary missing", "level": level}
    seq_path = os.path.join(level_dir, f"echo-{level}.result.seqs.json")
    echo = load_json(seq_path)
    echo_tags = {}
    if echo is not None:
        for tag in echo.get("tags", []):
            echo_tags[tag["tag"]] = tag
    rows = []
    totals = {"measured": 0, "missing": 0, "ul": 0, "dl": 0, "unclassified": 0}
    for sender in summary.get("senders", []):
        if not sender:
            continue
        tag = sender.get("tag")
        warmup = int(sender.get("warmup_packets", 0))
        measured = int(sender.get("measured_packets", 0))
        expected_end = warmup + measured
        sender_missing = None
        if "missing" in sender:
            sender_missing = expand_ranges(sender["missing"].get("ranges", []))
            if sender["missing"].get("ranges_truncated"):
                sender_missing = None
        ul = dl = unclassified = 0
        first = None
        echo_tag = echo_tags.get(tag)
        if sender_missing is not None and echo_tag is not None:
            echo_missing = expand_ranges(echo_tag.get("missing", []))
            max_seq = int(echo_tag.get("max_seq", -1))
            for seq in sorted(sender_missing):
                if seq < warmup or seq >= expected_end:
                    continue
                if first is None:
                    first = seq
                echo_received = seq <= max_seq and seq not in echo_missing
                if echo_received:
                    dl += 1
                else:
                    ul += 1
        elif sender_missing is not None:
            unclassified = len([seq for seq in sender_missing if warmup <= seq < expected_end])
            first = min((seq for seq in sender_missing if warmup <= seq < expected_end), default=None)
        rows.append(
            {
                "tag": tag,
                "sent": sender.get("sent"),
                "received": sender.get("received"),
                "loss": sender.get("loss"),
                "ul_before_echo": ul,
                "dl_after_echo": dl,
                "unclassified": unclassified,
                "first_missing_seq": first,
                "first_scheduled_ns": sender.get("missing", {}).get("first_scheduled_ns"),
                "sender_sock": sender.get("sock"),
                "echo_received": (echo_tag or {}).get("received"),
                "echo_max_seq": (echo_tag or {}).get("max_seq"),
            }
        )
        totals["measured"] += measured
        totals["missing"] += int(sender.get("loss") or 0)
        totals["ul"] += ul
        totals["dl"] += dl
        totals["unclassified"] += unclassified
    return {
        "level": level,
        "echo_seq_trace": echo is not None,
        "totals": totals,
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--level-dir", required=True)
    parser.add_argument("--level", type=int, required=True)
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    result = classify(args.level_dir, args.level)
    print(json.dumps(result, indent=1))
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(result, handle, indent=1)


if __name__ == "__main__":
    main()