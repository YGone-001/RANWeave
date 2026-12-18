#!/usr/bin/env python3
"""Offline, network-free self-test for the fail-closed witness validator (schema v4).

Synthetic evidence (manifest + witness JSONL + peer log) exercises the rejection classes without any real process,
including the §4 new gaps: wrong peer stream/UE receipt, receive-before-send ordering, a positive carrying a target
failed record, wrong scenario prefix, same-line duplicate audit, JSON duplicate key, bool-as-int, PSI element type, old
v3 schema, and truncated/over-budget windows. Exit 0 iff every case matches the task specification.
"""
import argparse
import json
import tempfile
from pathlib import Path

import nr_pending_release_witness as v

POS_RID = "release-during-pending-activity-1-run-1"
NEG_RID = "release-after-setup-failure-1-run-1"
WIN = "window_start_ns=1000000000 window_target_ns=1600000000 window_hard_ns=16000000000 window_end_ns=1600500000"


def ev(event, rid, **kw):
    e = {"schema": v.SCHEMA, "run_id": rid, "event": event}
    e.update(kw)
    return e


def owner(rid, **kw):
    base = dict(assoc=2, ran_id=1, amf_id=301, ctx_id=1)
    base.update(kw)
    base.update(run_id=rid)
    return base


def pos_events(rid=POS_RID, ctx=1, token=5):
    return [
        ev("setup_anchored", rid, psi=[1], data_token=token, data_epoch=1, **owner(rid, ctx_id=ctx)),
        ev("release_accept", rid, radio_epoch=1, release_token=1,
           pending={"exists": True, "data_token": token, "data_epoch": 1, "awaiting_gtp": False, "psi": [1]},
           **owner(rid, ctx_id=ctx)),
        ev("rrc_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
    ]


def neg_events(rid=NEG_RID, ctx=1):
    return [
        ev("setup_anchored", rid, psi=[1], data_token=5, data_epoch=1, **owner(rid, ctx_id=ctx)),
        ev("release_accept", rid, radio_epoch=1, release_token=1, pending={"exists": False},
           **owner(rid, ctx_id=ctx)),
        ev("rrc_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=ctx, release_token=1, radio_epoch=1),
    ]


def pos_peer(rid=POS_RID, win=WIN, end="quiet_full", recv_stream=1, recv_amf=301, recv_ran=1):
    return (f"NR-PEER-RELEASE run_id={rid} ran=1 amf=301 stream=1 psi=1\n"
            f"NR-PENDING-ACTIVITY-AUDIT complete=1 release-request=0 unexpected=0 {win} end={end} "
            f"recv_ran={recv_ran} recv_amf={recv_amf} recv_stream={recv_stream}\n")


def neg_peer(rid=NEG_RID, failed=1, target=1, win=WIN, end="quiet_full", reverse=False):
    failed_line = f"NR-SETUP-FAILED-BEFORE-RELEASE run_id={rid} failed_psi={failed} target_psi={target} ran=1 amf=301"
    sent = f"NR-PEER-RELEASE run_id={rid} ran=1 amf=301 stream=1 psi=1"
    audit = (f"NR-RELEASE-AFTER-FAILURE-AUDIT complete=1 release-request=1 unexpected=0 {win} end={end} "
             f"recv_ran=1 recv_amf=301 recv_stream=1")
    return "\n".join([sent, failed_line, audit]) + "\n" if reverse else "\n".join([failed_line, sent, audit]) + "\n"


def run_case(mode, events, peer_text, case=None, slot="run-1", manifest_extra=None, manifest_raw=None,
             witness_raw=None):
    d = Path(tempfile.mkdtemp(prefix="wst4."))
    (d / "w.jsonl").write_text(witness_raw if witness_raw is not None else "\n".join(json.dumps(e) for e in events))
    (d / "peer.log").write_text(peer_text)
    rid = events[0]["run_id"] if events else POS_RID
    if manifest_raw is not None:
        (d / "m.json").write_text(manifest_raw)
    else:
        man = {"schema": v.SCHEMA, "case": case or v.EXPECTED_CASE[mode], "mode": mode, "slot": slot,
               "run_id": rid, "target_psi": 1, "target_amf_id": 301}
        if manifest_extra is not None:
            man.update(manifest_extra)
        (d / "m.json").write_text(json.dumps(man))
    args = argparse.Namespace(mode=mode, manifest=str(d / "m.json"), witness=str(d / "w.jsonl"),
                              peer_log=str(d / "peer.log"))
    return v.run(args)


CASES = []


def case(name, res, expect):
    CASES.append((name, res.get("verdict"), res.get("reason"), expect))


def main():
    case("P01-pos-rrc-first", run_case("positive", pos_events(), pos_peer()), "PASS")
    g = pos_events()
    g[2], g[3] = g[3], g[2]
    case("P01-pos-gtp-first", run_case("positive", g, pos_peer()), "PASS")
    case("P02-neg-legal", run_case("negative", neg_events(), neg_peer()), "PASS")

    case("P03-wrong-recv-stream", run_case("positive", pos_events(), pos_peer(recv_stream=2)), "INVALID")
    case("P03b-wrong-recv-amf", run_case("positive", pos_events(), pos_peer(recv_amf=999)), "INVALID")
    case("P04-audit-before-sent", run_case("positive", pos_events(),
                                           f"NR-PENDING-ACTIVITY-AUDIT complete=1 release-request=0 unexpected=0 {WIN} end=quiet_full recv_ran=1 recv_amf=301 recv_stream=1\nNR-PEER-RELEASE run_id={POS_RID} ran=1 amf=301 stream=1 psi=1\n"),
         "INVALID")
    pos_failed = (f"NR-SETUP-FAILED-BEFORE-RELEASE run_id={POS_RID} failed_psi=1 target_psi=1 ran=1 amf=301\n"
                  + pos_peer())
    case("P05-pos-with-failed-record", run_case("positive", pos_events(), pos_failed), "INVALID")
    case("P05b-neg-wrong-failed-psi", run_case("negative", neg_events(), neg_peer(failed=2)), "INVALID")
    case("P05c-neg-failed-after-sent", run_case("negative", neg_events(), neg_peer(reverse=True)), "INVALID")
    case("P05d-wrong-case-prefix", run_case("positive", pos_events(), pos_peer(), case="some-other-case"), "INVALID")
    dup_line = pos_peer() + pos_peer()
    case("P05e-same-line-dup-audit", run_case("positive", pos_events(), dup_line), "INVALID")
    case("P05f-dup-json-key", run_case("positive", pos_events(), pos_peer(),
                                       witness_raw='{"schema":"ngap-release-witness/4","schema":"x","event":"setup_anchored"}\n'),
         "INVALID")
    bool_ctx = pos_events()
    bool_ctx[0]["ctx_id"] = True
    case("P08-bool-ctx", run_case("positive", bool_ctx, pos_peer()), "INVALID")
    bool_psi = pos_events()
    bool_psi[0]["psi"] = [True]
    case("P08-bool-psi-element", run_case("positive", bool_psi, pos_peer()), "INVALID")
    v3 = pos_events()
    for e in v3:
        e["schema"] = "ngap-release-witness/3"
    case("P08-old-v3-schema", run_case("positive", v3, pos_peer()), "INVALID")
    short = "window_start_ns=1000000000 window_target_ns=1600000000 window_hard_ns=16000000000 window_end_ns=1200000000"
    case("P06-window-short", run_case("positive", pos_events(), pos_peer(win=short)), "INVALID")
    over = "window_start_ns=1000000000 window_target_ns=1600000000 window_hard_ns=16000000000 window_end_ns=17000000000"
    case("P06-over-hard-budget", run_case("positive", pos_events(), pos_peer(win=over)), "INVALID")
    case("P06-hard-deadline", run_case("positive", pos_events(), pos_peer(end="hard_deadline")), "INVALID")
    case("P09-missing-slot", run_case("positive", pos_events(), pos_peer(), manifest_extra={"slot": None}), "INVALID")

    ok = True
    for name, verdict, reason, expect in CASES:
        good = verdict == expect
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} reason={reason} expect={expect}")
    print(f"\n{len(CASES)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()