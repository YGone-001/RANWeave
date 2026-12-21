#!/usr/bin/env python3
"""D06 deterministic self-test for the causal validator (no real process / clock).

Legal A and B pass. Each negative mutates exactly one structured fact and must fail closed (non-zero):
  A already dequeued counts as reached; B already enqueued counts as reached; acceptance receipt missing or written
  after the gate release; gate / dropped-result transaction mismatch; ACK release-id mismatch; duplicate Complete;
  missing setup/produce/consume/cleanup/Complete; wrong owner; truncated quiet window; conflicting peer audit.
"""
import json
import tempfile
from pathlib import Path

import nr_d06_validator as v

TARGET = 7
EPOCH = 1
RELEASE = 9


def _owner(run_id):
    return {"assoc": 2, "ran_id": 1, "amf_id": 301, "ctx_id": 1, "run_id": run_id}


def _events(mode, run_id, omit=(), override=None, drop_transaction=TARGET):
    override = override or {}
    order = [
        ("setup_anchored", dict(psi=[1], data_token=TARGET, data_epoch=EPOCH)),
        ("release_accept", dict(radio_epoch=EPOCH, release_token=RELEASE,
                                pending={"exists": True, "data_token": TARGET, "awaiting_gtp": True, "psi": [1]})),
        ("release_accepted", dict(ctx_id=1, release_token=RELEASE, radio_epoch=EPOCH,
                                  cancelled_data_token=TARGET, cancelled_data_epoch=EPOCH)),
        ("gate_released", dict(point=mode, ue_id=1, transaction=TARGET, epoch=EPOCH,
                               observed_release_token=RELEASE)),
        ("old_result_dropped", dict(ue_id=1, transaction=drop_transaction, epoch=EPOCH)),
        ("rrc_ack", dict(ctx_id=1, release_token=RELEASE, radio_epoch=EPOCH)),
        ("gtp_ack", dict(ctx_id=1, release_token=RELEASE, radio_epoch=EPOCH)),
        ("release_complete", dict(ctx_id=1, release_token=RELEASE, radio_epoch=EPOCH)),
    ]
    out = []
    for name, fields in order:
        if name in omit:
            continue
        ev = {"schema": v.WITNESS_SCHEMA, "run_id": run_id, "event": name}
        ev.update(_owner(run_id))
        ev.update(fields)
        ev.update(override.get(name, {}))
        out.append(ev)
    return out


def _peer(mode, run_id, complete=1, unexpected=0, receipt_token=RELEASE, end="quiet_full",
          window_end=602_000_000, window_target=600_000_000):
    return (f"NR-D06-REACHED point={mode} run_id={run_id}\n"
            f"NR-D06-RELEASE-SENT run_id={run_id} point={mode}\n"
            f"NR-D06-ACCEPTED run_id={run_id} point={mode} receipt_token={receipt_token}\n"
            f"NR-D06-AUDIT complete={complete} release-request=0 unexpected={unexpected} "
            f"window_start_ns=0 window_target_ns={window_target} window_hard_ns=15000000000 "
            f"window_end_ns={window_end} end={end} recv_ran=1 recv_amf=301 recv_stream=1\n"
            f"NR-D06-COMPLETE run_id={run_id} point={mode}\n")


def _write(tmp, mode, *, reached_over=None, receipt_over=None, release_over=None, events=None,
           peer_text=None, omit_receipt=False, extra_events=()):
    run_id = f"d06-{mode}-1-run-1"
    d = Path(tmp)
    reached = {"schema": v.RECORD_SCHEMA, "run_id": run_id, "point": mode, "ue_id": 1,
               "transaction": TARGET, "epoch": EPOCH}
    if mode == "a":
        reached.update(in_fifo=True, dequeued=False)
    else:
        reached.update(produced=True, enqueued=False, accepted=True)
    reached.update(reached_over or {})
    receipt = {"schema": v.RECORD_SCHEMA, "run_id": run_id, "ctx_id": 1, "release_token": RELEASE,
               "radio_epoch": EPOCH, "cancelled_data_token": TARGET, "cancelled_data_epoch": EPOCH}
    receipt.update(receipt_over or {})
    release = {"schema": v.RECORD_SCHEMA, "run_id": run_id, "point": mode, "observed_release_token": RELEASE}
    release.update(release_over or {})
    (d / f"reached-{mode}").write_text(json.dumps(reached))
    if not omit_receipt:
        (d / "accept-receipt").write_text(json.dumps(receipt))
    (d / f"release-{mode}").write_text(json.dumps(release))
    evs = events if events is not None else _events(mode, run_id)
    evs = list(evs) + list(extra_events)
    (d / "ngap-witness.jsonl").write_text("\n".join(json.dumps(e) for e in evs))
    (d / "peer.log").write_text(peer_text if peer_text is not None else _peer(mode, run_id))
    return d


CASES = []


def run_case(name, mode, expect, **kwargs):
    with tempfile.TemporaryDirectory(prefix="d06st.") as tmp:
        d = _write(tmp, mode, **kwargs)
        try:
            res = v.validate(mode, str(d))
            verdict = res.get("verdict")
            reason = None
        except v.Err as exc:
            verdict, reason = "INVALID", exc.reason
    CASES.append((name, verdict, reason, expect))


def main():
    rid_a = "d06-a-1-run-1"
    rid_b = "d06-b-1-run-1"
    run_case("LEGAL_A", "a", "PASS")
    run_case("LEGAL_B", "b", "PASS")
    # §9 negative controls tied to the confirmed holes:
    run_case("A_ALREADY_DEQUEUED", "a", "INVALID", reached_over={"in_fifo": False, "dequeued": True})
    run_case("B_ALREADY_ENQUEUED", "b", "INVALID", reached_over={"enqueued": True})
    run_case("B_NOT_ACCEPTED_RESULT", "b", "INVALID", reached_over={"accepted": False})
    run_case("RECEIPT_MISSING", "a", "INVALID", omit_receipt=True)
    run_case("RELEASE_BEFORE_RECEIPT", "a", "INVALID", release_over={"observed_release_token": 999})
    run_case("GATE_TRANSACTION_MISMATCH", "a", "INVALID", reached_over={"transaction": 8})
    run_case("DROP_TRANSACTION_MISMATCH", "a", "INVALID", events=_events("a", rid_a, drop_transaction=8))
    run_case("ACK_RELEASE_MISMATCH", "a", "INVALID",
             events=_events("a", rid_a, override={"rrc_ack": {"release_token": 8}}))
    run_case("DUP_COMPLETE", "a", "INVALID",
             extra_events=[{"schema": v.WITNESS_SCHEMA, "run_id": rid_a, "event": "release_complete",
                            **_owner(rid_a), "ctx_id": 1, "release_token": RELEASE, "radio_epoch": EPOCH}])
    # D06-D style: missing enqueue/produce/consume/cleanup/complete
    run_case("NO_OLD_RESULT", "a", "INVALID", events=_events("a", rid_a, omit=("old_result_dropped",)))
    run_case("NO_GTP_ACK", "a", "INVALID", events=_events("a", rid_a, omit=("gtp_ack",)))
    run_case("NO_COMPLETE", "a", "INVALID", events=_events("a", rid_a, omit=("release_complete",)))
    run_case("NO_GATE_RELEASED", "a", "INVALID", events=_events("a", rid_a, omit=("gate_released",)))
    # wrong owner / order / window / peer audit
    run_case("WRONG_OWNER", "a", "INVALID",
             events=_events("a", rid_a, override={"release_accept": {"amf_id": 999}}))
    early = _events("a", rid_a)
    drop = [e for e in early if e["event"] == "old_result_dropped"][0]
    early.remove(drop)
    early.insert(3, drop)  # move old_result_dropped before gate_released
    run_case("OLD_RESULT_BEFORE_GATE", "a", "INVALID", events=early)
    run_case("PEER_AUDIT_CONFLICT", "a", "INVALID", peer_text=_peer("a", rid_a, complete=2))
    run_case("PEER_ACCEPTED_TOKEN_MISMATCH", "a", "INVALID", peer_text=_peer("a", rid_a, receipt_token=8))
    run_case("WINDOW_TRUNCATED", "a", "INVALID", peer_text=_peer("a", rid_a, window_end=300_000_000))

    ok = True
    for name, verdict, reason, expect in CASES:
        good = verdict == expect
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} expect={expect} reason={reason}")
    print(f"\n{len(CASES)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
