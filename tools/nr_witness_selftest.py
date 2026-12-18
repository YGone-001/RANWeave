#!/usr/bin/env python3
"""Offline, network-free self-test for the shared witness validator (schema v2).

Builds synthetic evidence packages (manifest + witness JSONL + peer log) that exercise the validator's rejection
classes WITHOUT any real process. It first shows cases the OLD predicate (`pending.exists && data_epoch==radio_epoch`
only) would have wrongly accepted, and asserts the new validator rejects them, then checks the legal positive/negative
paths and the malformed/ambiguous/cross-run classes (T01-T11 essence). Exit 0 iff every case matches expectation.
"""
import argparse
import json
import tempfile
from pathlib import Path

import nr_pending_release_witness as v

RID = "run-positive-1"


def ev(event, rid=RID, **kw):
    e = {"schema": v.SCHEMA, "run_id": rid, "event": event}
    e.update(kw)
    return e


def clean_pos_events(rid=RID):
    return [
        ev("setup_anchored", rid, assoc=2, ran_id=1, amf_id=301, ctx_id=1, data_token=5, data_epoch=1, psi=[1]),
        ev("release_accept", rid, assoc=2, ran_id=1, amf_id=301, ctx_id=1, radio_epoch=1, release_token=1,
           pending={"exists": True, "data_token": 5, "data_epoch": 1, "awaiting_gtp": False, "psi": [1]}),
        ev("rrc_ack", rid, ctx_id=1, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=1, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=1, release_token=1, radio_epoch=1),
    ]


POS_PEER = "NR-PEER-RELEASE run_id={rid} ran=1 amf=301 stream=1 psi=1\nNR-PENDING-AT-RELEASE observed=1\n" \
           "NR-PENDING-ACTIVITY-AUDIT complete=1 release-request=0 unexpected=0\n"


def clean_neg_events(rid="run-negative-1"):
    return [
        ev("setup_anchored", rid, assoc=2, ran_id=1, amf_id=301, ctx_id=1, data_token=5, data_epoch=1, psi=[1]),
        ev("release_accept", rid, assoc=2, ran_id=1, amf_id=301, ctx_id=1, radio_epoch=1, release_token=1,
           pending={"exists": False}),
        ev("rrc_ack", rid, ctx_id=1, release_token=1, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=1, release_token=1, radio_epoch=1),
        ev("release_complete", rid, ctx_id=1, release_token=1, radio_epoch=1),
    ]


NEG_PEER = "NR-SETUP-FAILED-BEFORE-RELEASE run_id={rid} failed_psi=1 target_psi=1\n" \
           "NR-RELEASE-AFTER-FAILURE-AUDIT complete=1 release-request=1 unexpected=0\n"


def run_case(mode, events, peer_text, manifest_extra=None, manifest_override=None, bad_witness_text=None):
    d = Path(tempfile.mkdtemp(prefix="wselftest."))
    if bad_witness_text is not None:
        (d / "w.jsonl").write_text(bad_witness_text)
    else:
        (d / "w.jsonl").write_text("\n".join(json.dumps(e) for e in events))
    (d / "peer.log").write_text(peer_text)
    rid = events[0].get("run_id", RID) if events else RID
    man = {"schema": v.SCHEMA, "case": "release-during-pending-activity", "mode": mode, "run_id": rid,
           "target_psi": 1, "target_amf_id": 301}
    if manifest_extra:
        man.update(manifest_extra)
    if manifest_override:
        man.update(manifest_override)
    if manifest_override is None and manifest_extra is None:
        pass
    (d / "m.json").write_text(json.dumps(man))
    args = argparse.Namespace(mode=mode, manifest=str(d / "m.json"),
                              witness=str(d / "w.jsonl"), peer_log=str(d / "peer.log"))
    return v.run(args)


CASES = []


def case(name, result, expect_verdict):
    CASES.append((name, result.get("verdict"), result.get("reason"), expect_verdict))


def main():
    # --- legal T01 (RRC-first) and T01b (GTP-first) positive ---
    case("T01-positive-RRC-first", run_case("positive", clean_pos_events(), POS_PEER.format(rid=RID)), "PASS")
    gtp_first = clean_pos_events()
    gtp_first[2], gtp_first[3] = gtp_first[3], gtp_first[2]  # GTP ack before RRC ack
    case("T01-positive-GTP-first", run_case("positive", gtp_first, POS_PEER.format(rid=RID)), "PASS")
    # --- legal T02 negative (failed item PSI == target, classified release request) ---
    case("T02-negative-legal", run_case("negative", clean_neg_events(), NEG_PEER.format(rid="run-negative-1")), "PASS")

    # --- OLD-PREDICATE MISJUDGEMENTS (old: exists && epoch) that the new validator rejects ---
    wrong_psi = clean_pos_events()
    wrong_psi[1]["pending"]["psi"] = [2]  # same epoch, exists, but a DIFFERENT psi -> old would accept
    case("T03-old-accepts-wrong-psi", run_case("positive", wrong_psi, POS_PEER.format(rid=RID)), "FAIL")
    wrong_token = clean_pos_events()
    wrong_token[1]["pending"]["data_token"] = 9  # same epoch/exists, but not the anchored setup token
    case("T04-old-accepts-wrong-token", run_case("positive", wrong_token, POS_PEER.format(rid=RID)), "FAIL")

    # --- negative that still holds a pending (target not failed) must FAIL ---
    neg_pending = clean_neg_events()
    neg_pending[1]["pending"] = {"exists": True, "data_token": 5, "data_epoch": 1, "psi": [1]}
    case("T02-negative-with-pending-FAIL", run_case("negative", neg_pending, NEG_PEER.format(rid="run-negative-1")),
         "FAIL")
    # --- negative reporting a wrong failed PSI must be rejected ---
    bad_failed = NEG_PEER.format(rid="run-negative-1").replace("failed_psi=1", "failed_psi=2")
    case("T03-negative-wrong-failed-psi", run_case("negative", clean_neg_events(), bad_failed), "INVALID")

    # --- structural rejections: missing ACK, Complete-before-ack, duplicate accept, peer complete!=1, bad JSON ---
    missing_ack = [e for e in clean_pos_events() if e["event"] != "gtp_ack"]
    case("T07-missing-gtp-ack", run_case("positive", missing_ack, POS_PEER.format(rid=RID)), "INVALID")
    early = clean_pos_events()
    early[4]["_reorder"] = True
    early = [early[0], early[1], early[4], early[2], early[3]]  # Complete before ACKs
    case("T07-complete-before-acks", run_case("positive", early, POS_PEER.format(rid=RID)), "INVALID")
    dup_accept = clean_pos_events() + [clean_pos_events()[1]]
    case("T09-duplicate-accept", run_case("positive", dup_accept, POS_PEER.format(rid=RID)), "INVALID")
    two_complete = POS_PEER.format(rid=RID).replace("complete=1", "complete=2")
    case("T08-peer-two-complete", run_case("positive", clean_pos_events(), two_complete), "INVALID")
    case("T09-bad-json", run_case("positive", clean_pos_events(), POS_PEER.format(rid=RID),
                                  bad_witness_text='{"schema":"ngap-release-witness/2", oops\n'), "INVALID")
    # --- run_id mismatch (manifest vs witness/peer) ---
    case("T05-run-mismatch", run_case("positive", clean_pos_events(), POS_PEER.format(rid="other-run")), "INVALID")

    ok = True
    for name, verdict, reason, expect in CASES:
        good = (verdict == expect)
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} reason={reason} expect={expect}")
    print(f"\n{len(CASES)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
