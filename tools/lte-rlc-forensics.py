#!/usr/bin/env python3
"""Summarize R1B per-UE RLC/Uu JSONL traces.

The trace files are written by the production UE and eNB only when
RANWEAVE_RLC_TRACE_DIR names a directory and RANWEAVE_RLC_TRACE_UES names
the UE. This tool correlates the two sides by SN and timestamp; it never
changes a trace and never reads a subscriber secret.
"""
import argparse
import json
import os
import sys


def load(path):
    events = []
    bad = 0
    seen = set()
    try:
        with open(path, errors="ignore") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    continue
                # A failure-ring flush in an older trace duplicated the tail of
                # the main stream verbatim. The event sequence is the identity;
                # the analyzer must not count those copies twice.
                sequence = event.get("seq")
                if sequence is not None:
                    if sequence in seen:
                        continue
                    seen.add(sequence)
                events.append(event)
    except OSError:
        pass
    events.sort(key=lambda event: event.get("ts_ns", 0))
    return events, bad


def of(events, role, event_type=None, direction=None):
    out = []
    for event in events:
        if role is not None and event.get("role") != role:
            continue
        if event_type is not None and event.get("event_type") != event_type:
            continue
        if direction is not None and event.get("direction") != direction:
            continue
        out.append(event)
    return out


def first(events):
    return events[0] if events else None


def summarize(trace_dir, ue_id, ebi):
    ue_path = os.path.join(trace_dir, f"ue-ue{ue_id}-ebi{ebi}.jsonl")
    enb_path = os.path.join(trace_dir, f"enb-ue{ue_id}-ebi{ebi}.jsonl")
    ue_events, ue_bad = load(ue_path)
    enb_events, enb_bad = load(enb_path)
    summary = {
        "ue": ue_id,
        "ebi": ebi,
        "files": {"ue": ue_path, "enb": enb_path},
        "malformed_lines": {"ue": ue_bad, "enb": enb_bad},
        "events": {
            "ue": {kind: len(of(ue_events, "ue", kind)) for kind in sorted({e.get("event_type") for e in ue_events})},
            "enb": {kind: len(of(enb_events, "enb", kind)) for kind in sorted({e.get("event_type") for e in enb_events})},
        },
    }

    ue_new = of(ue_events, "ue", "tx_new", "ul")
    ue_retx = of(ue_events, "ue", "tx_retx", "ul")
    enb_rx = of(enb_events, "enb", "rx_amd", "ul")
    enb_uu_rx = of(enb_events, "enb", "uu_rx", "ul")
    ue_status = of(ue_events, "ue", "rx_status", "dl")
    enb_status = of(enb_events, "enb", "status_sent", "dl")
    ue_status_sent = of(ue_events, "ue", "status_sent", "ul")
    enb_status_rx = of(enb_events, "enb", "rx_status", "ul")
    ue_oow = of(ue_events, "ue", "rx_oow", "dl")
    enb_oow = of(enb_events, "enb", "rx_oow", "ul")
    ue_failed = of(ue_events, "ue", "rlc_failed", "ul")
    enb_failed = of(enb_events, "enb", "rlc_failed", "dl")
    ue_send_fail = of(ue_events, "ue", "uu_tx_fail", "ul")
    enb_send_fail = of(enb_events, "enb", "uu_tx_fail", "dl")
    enb_bad = of(enb_events, "enb", "rx_bad", "ul") + of(enb_events, "enb", "rx_status_bad", "ul")

    received_sns = {}
    for event in enb_rx:
        received_sns.setdefault(event.get("sn"), event.get("ts_ns"))
    new_sns = []
    for event in ue_new:
        sn = event.get("sn")
        if sn not in new_sns:
            new_sns.append(sn)
    missing = [sn for sn in new_sns if sn not in received_sns]
    summary["uplink"] = {
        "new_pdus": len(new_sns),
        "enb_accepted_unique_sns": len(received_sns),
        "missing_sns": len(missing),
        "missing_first": missing[0] if missing else None,
        "missing_head": missing[:32],
        "retransmissions": len(ue_retx),
        "retx_reasons": {},
        "first_new": first(ue_new),
        "first_retx": first(ue_retx),
        "enb_status_sent": len(enb_status),
        "ue_status_received": len(ue_status),
        "enb_last_ack_sent": enb_status[-1].get("ack_sn") if enb_status else None,
        "ue_last_ack_received": ue_status[-1].get("ack_sn") if ue_status else None,
        "ue_status_sent": len(ue_status_sent),
        "enb_status_received": len(enb_status_rx),
        "enb_last_ack_received": enb_status_rx[-1].get("ack_sn") if enb_status_rx else None,
        "send_failures": len(ue_send_fail),
        "enb_out_of_window": len(enb_oow),
        "enb_oow_first": first(enb_oow),
        "enb_bad_frames": len(enb_bad),
    }
    for event in ue_retx:
        reason = event.get("reason") or "unknown"
        summary["uplink"]["retx_reasons"][reason] = summary["uplink"]["retx_reasons"].get(reason, 0) + 1

    down_new = of(enb_events, "enb", "tx_new", "dl")
    down_rx = of(ue_events, "ue", "rx_amd", "dl")
    down_received = {event.get("sn") for event in down_rx}
    down_sns = []
    for event in down_new:
        if event.get("sn") not in down_sns:
            down_sns.append(event.get("sn"))
    down_missing = [sn for sn in down_sns if sn not in down_received]
    summary["downlink"] = {
        "new_pdus": len(down_sns),
        "ue_accepted_unique_sns": len(down_received),
        "missing_sns": len(down_missing),
        "missing_head": down_missing[:32],
        "ue_out_of_window": len(ue_oow),
        "ue_oow_first": first(ue_oow),
        "enb_status_received": len(enb_status_rx),
        "ue_status_sent": len(ue_status_sent),
        "enb_send_failures": len(enb_send_fail),
    }

    # A status is matched by ACK_SN and direction, not by sequence number: the
    # two processes number their own events independently. The tolerance is
    # only for the report; it is not a protocol value.
    def missing_status(sender_events, receiver_events, tolerance_ns=250_000_000):
        receiver_by_ack = {}
        for event in receiver_events:
            receiver_by_ack.setdefault(event.get("ack_sn"), []).append(event.get("ts_ns"))
        missing = []
        for event in sender_events:
            ack = event.get("ack_sn")
            times = receiver_by_ack.get(ack, [])
            if not any(abs(ts - event.get("ts_ns", 0)) <= tolerance_ns for ts in times):
                missing.append({"ts_ns": event.get("ts_ns"), "ack_sn": ack,
                                "nack_count": event.get("nack_count")})
        return missing

    enb_to_ue_missing = missing_status(enb_status, ue_status)
    ue_to_enb_missing = missing_status(ue_status_sent, enb_status_rx)
    summary["status"] = {
        "enb_to_ue_missing": len(enb_to_ue_missing),
        "enb_to_ue_missing_head": enb_to_ue_missing[:16],
        "ue_to_enb_missing": len(ue_to_enb_missing),
        "ue_to_enb_missing_head": ue_to_enb_missing[:16],
    }

    candidates = []
    if missing:
        event = received_sns.get(missing[0])
        candidates.append({"kind": "uplink_sn_never_accepted", "ue_sn": missing[0],
                           "ue_ts_ns": next((e.get("ts_ns") for e in ue_new if e.get("sn") == missing[0]), None),
                           "enb_ts_ns": event})
    if ue_oow:
        candidates.append({"kind": "ue_out_of_window", "ts_ns": ue_oow[0].get("ts_ns"),
                           "sn": ue_oow[0].get("sn")})
    if enb_oow:
        candidates.append({"kind": "enb_out_of_window", "ts_ns": enb_oow[0].get("ts_ns"),
                           "sn": enb_oow[0].get("sn")})
    if enb_bad:
        candidates.append({"kind": "enb_bad_rlc_frame", "ts_ns": enb_bad[0].get("ts_ns"),
                           "event": enb_bad[0].get("event_type")})
    if ue_retx:
        candidates.append({"kind": "first_retransmission", "ts_ns": ue_retx[0].get("ts_ns"),
                           "sn": ue_retx[0].get("sn"), "reason": ue_retx[0].get("reason")})
    if enb_to_ue_missing:
        candidates.append({"kind": "enb_status_not_seen_by_ue", "ts_ns": enb_to_ue_missing[0]["ts_ns"],
                           "ack_sn": enb_to_ue_missing[0]["ack_sn"]})
    if ue_to_enb_missing:
        candidates.append({"kind": "ue_status_not_seen_by_enb", "ts_ns": ue_to_enb_missing[0]["ts_ns"],
                           "ack_sn": ue_to_enb_missing[0]["ack_sn"]})
    candidates = [c for c in candidates if c.get("ts_ns") is not None]
    candidates.sort(key=lambda item: item["ts_ns"])
    summary["first_divergence"] = candidates[0] if candidates else None
    summary["rlc_failed"] = {
        "ue": first(ue_failed),
        "enb": first(enb_failed),
        "ue_state_last": (of(ue_events, "ue", "status_sent") or ue_new or [None])[-1],
    }
    return summary


def print_summary(summary):
    up = summary["uplink"]
    down = summary["downlink"]
    print(f"UE {summary['ue']} EBI {summary['ebi']}")
    print(f"  UL new={up['new_pdus']} enb-accepted={up['enb_accepted_unique_sns']} "
          f"missing={up['missing_sns']} first-missing={up['missing_first']} retx={up['retransmissions']} "
          f"send-fail={up['send_failures']} enb-oow={up['enb_out_of_window']} "
          f"enb-bad={up['enb_bad_frames']}")
    print(f"  STATUS eNB->UE sent={up['enb_status_sent']} seen={up['ue_status_received']} "
          f"missing={summary['status']['enb_to_ue_missing']} last-ack-sent={up['enb_last_ack_sent']} "
          f"last-ack-seen={up['ue_last_ack_received']}")
    print(f"  STATUS UE->eNB sent={up['ue_status_sent']} seen={up['enb_status_received']} "
          f"missing={summary['status']['ue_to_enb_missing']} last-ack-seen={up['enb_last_ack_received']}")
    print(f"  DL new={down['new_pdus']} ue-accepted={down['ue_accepted_unique_sns']} "
          f"missing={down['missing_sns']} ue-oow={down['ue_out_of_window']} "
          f"enb-send-fail={down['enb_send_failures']}")
    if summary["first_divergence"]:
        print(f"  first divergence: {json.dumps(summary['first_divergence'], sort_keys=True)}")
    if summary["rlc_failed"]["ue"]:
        print(f"  ue RLC FAILED: {json.dumps(summary['rlc_failed']['ue'], sort_keys=True)}")
    if summary["rlc_failed"]["enb"]:
        print(f"  enb RLC FAILED: {json.dumps(summary['rlc_failed']['enb'], sort_keys=True)}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("analyze", nargs="?")
    parser.add_argument("--trace-dir", required=True)
    parser.add_argument("--ues", default="1")
    parser.add_argument("--ebi", type=int, default=5)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()
    ues = [int(value) for value in args.ues.split(",") if value.strip()]
    summaries = [summarize(args.trace_dir, ue, args.ebi) for ue in ues]
    for summary in summaries:
        print_summary(summary)
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(summaries, handle, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
