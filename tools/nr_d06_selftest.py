#!/usr/bin/env python3
"""D06-D/E offline synthetic self-test for the D06 validator.

Legal A/B pass; removing enqueue(reached file)/produce(old_result_dropped)/cleanup(gtp_ack)/Complete/marker, wrong
owner/point/order, or a duplicate/deferred Complete all fail closed (non-zero). No real process or clock involved.
"""
import argparse
import json
import tempfile
from pathlib import Path

import nr_d06_validator as v

RID = "d06-a-1-run-1"


def ev(name, rid=RID, **kw):
    e = {"schema": v.SCHEMA, "run_id": rid, "event": name}
    e.update(kw)
    return e


def owner(rid=RID):
    return dict(assoc=2, ran_id=1, amf_id=301, ctx_id=1, run_id=rid)


def events(point="a", rid=RID):
    return [
        ev("setup_anchored", rid, psi=[1], data_token=7, data_epoch=1, **owner(rid)),
        ev("release_accept", rid, radio_epoch=1, release_token=9, pending={"exists": True}, **owner(rid)),
        ev("rrc_ack", rid, ctx_id=1, release_token=9, radio_epoch=1),
        ev("gtp_ack", rid, ctx_id=1, release_token=9, radio_epoch=1),
        ev("release_complete", rid, ctx_id=1, release_token=9, radio_epoch=1),
        ev("old_result_dropped", rid, ue_id=1, transaction=7, epoch=1),
    ]


def peer(point="a", rid=RID, audit_ok=True):
    return (f"NR-D06-REACHED point={point} run_id={rid}\n"
            f"NR-D06-RELEASE-SENT run_id={rid} point={point}\n"
            f"NR-D06-AUDIT complete={1 if audit_ok else 2} release-request=0 unexpected=0\n"
            f"NR-D06-COMPLETE run_id={rid} point={point}\n")


def run_case(mode, evs, peer_text, point="a", files=("reached", "release")):
    d = Path(tempfile.mkdtemp(prefix="d06st."))
    gate = d / "gate"
    gate.mkdir()
    for f in files:
        (gate / f"{f}-{point}").write_text("1")
    (d / "w.jsonl").write_text("\n".join(json.dumps(e) for e in evs) if evs else "")
    (d / "peer.log").write_text(peer_text)
    try:
        return v.validate(mode, str(gate), str(d / "w.jsonl"), peer_text)
    except v.Err as exc:
        return {"verdict": "INVALID", "reason": exc.reason}


CASES = []


def case(name, res, expect):
    CASES.append((name, res.get("verdict"), res.get("reason"), expect))


def main():
    case("LEGAL_A", run_case("a", events("a"), peer("a")), "PASS")
    case("LEGAL_B", run_case("b", events("b"), peer("b"), point="b"), "PASS")
    # D06-D: missing enqueue/produce/consume/cleanup/complete
    case("D06-D-no-reached-file", run_case("a", events("a"), peer("a"), files=("release",)), "INVALID")
    case("D06-D-no-old-result", run_case("a", [e for e in events("a") if e["event"] != "old_result_dropped"], peer("a")), "INVALID")
    case("D06-D-no-gtp-ack", run_case("a", [e for e in events("a") if e["event"] != "gtp_ack"], peer("a")), "INVALID")
    case("D06-D-no-complete", run_case("a", [e for e in events("a") if e["event"] != "release_complete"], peer("a")), "INVALID")
    # D06-E: wrong owner / wrong point / wrong order / duplicate complete
    bad_owner = events("a")
    bad_owner[1]["amf_id"] = 999
    case("D06-E-wrong-owner", run_case("a", bad_owner, peer("a")), "INVALID")
    case("D06-E-wrong-point", run_case("a", events("a"), peer("b")), "INVALID")
    early_drop = [e for e in events("a") if e["event"] != "old_result_dropped"]
    early_drop = early_drop[:1] + [ev("old_result_dropped", RID, ue_id=1, transaction=7, epoch=1)] + early_drop[1:]
    case("D06-E-old-before-accept", run_case("a", early_drop, peer("a")), "INVALID")
    dup_complete = events("a") + [ev("release_complete", RID, ctx_id=1, release_token=9, radio_epoch=1)]
    case("D06-E-duplicate-complete", run_case("a", dup_complete, peer("a")), "INVALID")
    case("D06-E-conflicting-audit", run_case("a", events("a"), peer("a", audit_ok=False)), "INVALID")

    ok = True
    for name, verdict, reason, expect in CASES:
        good = verdict == expect
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} reason={reason} expect={expect}")
    print(f"\n{len(CASES)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()