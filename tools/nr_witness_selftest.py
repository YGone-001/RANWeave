#!/usr/bin/env python3
"""Offline, network-free self-test for the fail-closed witness validator (schema v3).

Builds synthetic evidence packages (manifest + witness JSONL + peer log) that exercise the rejection classes WITHOUT a
real process. It first shows inputs the OLD v2 predicate wrongly accepted — cross-run/cross-ctx ACK, substituted setup
owner, ACK-before-acceptance, conflicting duplicate peer records, constant/wrong failed PSI, a truncated window — and
asserts the new validator rejects them, then checks the legal positive/negative paths. Exit 0 iff every case matches.
"""
import argparse
import json
import tempfile
from pathlib import Path

import nr_pending_release_witness as v

POS_RID = "pos-run-1"
NEG_RID = "neg-run-1"


def ev(event, rid, **kw):
    e = {"schema": v.SCHEMA, "run_id": rid, "event": event}
    e.update(kw)
    return e


def pos_events(rid=POS_RID, ctx=1, amf=301, token=5):
    return [
        ev("setup_anchored", rid, assoc=2, ran_id=1, amf_id=amf, ctx_id=ctx, data_token=token, data_epoch=1, psi=[1]),
        ev("release_accept", rid, assoc=2, ran_id=1, amf_id=amf, ctx_id=ctx, radio_epoch=1, release_token=1,
           pending={"exists": True, "data_token": token, "data_epoch": 1, "awaiting_gtp": False, "psi": [1]}),
        ev("rrc_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
    ]


def neg_events(rid=NEG_RID, ctx=1, amf=301):
    return [
        ev("setup_anchored", rid, assoc=2, ran_id=1, amf_id=amf, ctx_id=ctx, data_token=5, data_epoch=1, psi=[1]),
        ev("release_accept", rid, assoc=2, ran_id=1, amf_id=amf, ctx_id=ctx, radio_epoch=1, release_token=1,
           pending={"exists": False}),
        ev("rrc_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
    ]


def pos_peer(rid=POS_RID, window=602, end="quiet_full"):
    return (f"NR-PEER-RELEASE run_id={rid} ran=1 amf=301 stream=1 psi=1\n"
            f"NR-PENDING-AT-RELEASE observed=1\n"
            f"NR-PENDING-ACTIVITY-AUDIT complete=1 release-request=0 unexpected=0 window_ms={window} end={end}\n")


def neg_peer(rid=NEG_RID, failed=1, target=1, window=605, end="quiet_full", send=True):
    lines = [f"NR-SETUP-FAILED-BEFORE-RELEASE run_id={rid} failed_psi={failed} target_psi={target}"]
    if send:
        lines.append(f"NR-PEER-RELEASE run_id={rid} ran=1 amf=301 stream=1 psi=1")
    lines.append(f"NR-RELEASE-AFTER-FAILURE-AUDIT complete=1 release-request=1 unexpected=0 "
                 f"window_ms={window} end={end}")
    return "\n".join(lines) + "\n"


def run_case(mode, events, peer_text, manifest_extra=None):
    d = Path(tempfile.mkdtemp(prefix="wselftest3."))
    (d / "w.jsonl").write_text("\n".join(json.dumps(e) for e in events))
    (d / "peer.log").write_text(peer_text)
    rid = events[0]["run_id"] if events else POS_RID
    man = {"schema": v.SCHEMA, "case": "x", "mode": mode, "run_id": rid, "target_psi": 1, "target_amf_id": 301}
    if manifest_extra:
        man.update(manifest_extra)
    (d / "m.json").write_text(json.dumps(man))
    args = argparse.Namespace(mode=mode, manifest=str(d / "m.json"), witness=str(d / "w.jsonl"),
                              peer_log=str(d / "peer.log"))
    return v.run(args)


CASES = []


def case(name, result, expect):
    CASES.append((name, result.get("verdict"), result.get("reason"), expect))


def main():
    # ---- legal positives (C01): two ACK orders ----
    case("C01-pos-rrc-first", run_case("positive", pos_events(), pos_peer()), "PASS")
    gtp_first = pos_events()
    gtp_first[2], gtp_first[3] = gtp_first[3], gtp_first[2]
    case("C01-pos-gtp-first", run_case("positive", gtp_first, pos_peer()), "PASS")
    # ---- legal negative (C02) ----
    case("C02-neg-legal", run_case("negative", neg_events(), neg_peer()), "PASS")

    # ---- C03: a cross-ctx ACK copied onto the same token/epoch (old v2 accepted) ----
    ev_c3 = pos_events()
    ev_c3[2]["ctx_id"] = 99
    case("C03-cross-ctx-ack", run_case("positive", ev_c3, pos_peer()), "INVALID")
    # ---- C04: substituted setup owner on the anchor ----
    ev_c4 = pos_events()
    ev_c4[0]["amf_id"] = 999
    case("C04-anchor-owner-substituted", run_case("positive", ev_c4, pos_peer()), "INVALID")
    # ---- C05: anchor after acceptance; Complete before both ACKs ----
    ev_c5 = pos_events()
    ev_c5[0], ev_c5[1] = ev_c5[1], ev_c5[0]
    case("C05-anchor-after-accept", run_case("positive", ev_c5, pos_peer()), "INVALID")
    ev_c5b = pos_events()
    ev_c5b = [ev_c5b[0], ev_c5b[1], ev_c5b[4], ev_c5b[2], ev_c5b[3]]
    case("C05-complete-before-acks", run_case("positive", ev_c5b, pos_peer()), "INVALID")
    # ---- C06: conflicting duplicate peer audit ----
    bad_audit = pos_peer() + f"NR-PENDING-ACTIVITY-AUDIT complete=2 release-request=0 unexpected=0 window_ms=602 end=quiet_full\n"
    case("C06-duplicate-conflicting-audit", run_case("positive", pos_events(), bad_audit), "INVALID")
    # ---- C07: negative control without a real send record / wrong failed PSI / failed after send ----
    case("C07-neg-no-send-record", run_case("negative", neg_events(), neg_peer(send=False)), "INVALID")
    case("C07-neg-wrong-failed-psi", run_case("negative", neg_events(), neg_peer(failed=2)), "INVALID")
    swapped = (f"NR-PEER-RELEASE run_id={NEG_RID} ran=1 amf=301 stream=1 psi=1\n"
               f"NR-SETUP-FAILED-BEFORE-RELEASE run_id={NEG_RID} failed_psi=1 target_psi=1\n"
               f"NR-RELEASE-AFTER-FAILURE-AUDIT complete=1 release-request=1 unexpected=0 window_ms=605 end=quiet_full\n")
    case("C07-neg-failed-after-send", run_case("negative", neg_events(), swapped), "INVALID")
    # ---- C08: truncated / hard-deadline window ----
    case("C08-window-short", run_case("positive", pos_events(), pos_peer(window=300)), "INVALID")
    case("C08-hard-deadline", run_case("positive", pos_events(), pos_peer(window=400, end="hard_deadline")), "INVALID")
    # ---- C09: old schema / bad JSON / missing field ----
    v2_events = pos_events()
    for e in v2_events:
        e["schema"] = "ngap-release-witness/2"
    case("C09-old-v2-schema", run_case("positive", v2_events, pos_peer()), "INVALID")
    d = Path(tempfile.mkdtemp(prefix="wselftest3bad."))
    (d / "w.jsonl").write_text('{"schema":"ngap-release-witness/3", oops\n')
    (d / "peer.log").write_text(pos_peer())
    (d / "m.json").write_text(json.dumps({"schema": v.SCHEMA, "case": "x", "mode": "positive",
                                          "run_id": POS_RID, "target_psi": 1, "target_amf_id": 301}))
    res_bad = v.run(argparse.Namespace(mode="positive", manifest=str(d / "m.json"),
                                       witness=str(d / "w.jsonl"), peer_log=str(d / "peer.log")))
    case("C09-bad-json", res_bad, "INVALID")

    ok = True
    for name, verdict, reason, expect in CASES:
        good = verdict == expect
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} reason={reason} expect={expect}")
    print(f"\n{len(CASES)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
