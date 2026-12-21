#!/usr/bin/env python3
"""Offline D06 causal validator (GTP configuration-transaction seam, D06A/D06B).

Recomputes from ONE run's raw structured records using only the candidate's own files, never a stdout PASS:
  <run>/reached-<point>   seam gate record: A must say in_fifo=true/dequeued=false;
                          B must say produced=true/enqueued=false/accepted=true
  <run>/accept-receipt    gNB acceptance receipt written AFTER erase: release_token + cancelled data token
  <run>/release-<point>   peer gate release record carrying the receipt's release token (proves acceptance->gate order)
  <run>/ngap-witness.jsonl gNB witness: setup_anchored, release_accept, release_accepted, gate_released, rrc_ack,
                          gtp_ack, release_complete, old_result_dropped (append order = intra-process causal order)
  <run>/peer.log          peer SENT/ACCEPTED/AUDIT/COMPLETE markers with the decoded receive window

It binds the SAME target transaction across setup anchor, FIFO/pre-enqueue gate, the cancelled pending at acceptance,
the gate release, and the consumed-and-dropped old result; binds every cleanup ACK to the ONE release token; and
requires exactly one peer-decoded Release Complete with a full 600ms quiet window. Any missing / inconsistent /
cross-round record is INVALID (non-zero). It cannot prove the seam code did not lie; a reviewer reads the frozen seam.
"""
import argparse
import json
import re
import sys
from pathlib import Path

WITNESS_SCHEMA = "ngap-release-witness/4"
RECORD_SCHEMA = "ngap-d06/1"
TARGET_PSI = 1
WINDOW_NS = 600_000_000
WINDOW_TOL_NS = 10_000_000

REACHED_RE = re.compile(r"NR-D06-REACHED point=([ab]) run_id=(\S+)")
SENT_RE = re.compile(r"NR-D06-RELEASE-SENT run_id=(\S+) point=([ab])")
ACCEPTED_RE = re.compile(r"NR-D06-ACCEPTED run_id=(\S+) point=([ab]) receipt_token=(\d+)")
COMPLETE_RE = re.compile(r"NR-D06-COMPLETE run_id=(\S+) point=([ab])")
AUDIT_RE = re.compile(r"NR-D06-AUDIT complete=(\d+) release-request=(\d+) unexpected=(\d+)(.*)")


class Err(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def req(cond, reason):
    if not cond:
        raise Err(reason)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def load_record(path):
    p = Path(path)
    req(p.is_file(), f"record missing: {p.name}")
    try:
        data = json.loads(p.read_text())
    except json.JSONDecodeError as exc:
        raise Err(f"{p.name}: bad JSON ({exc})") from exc
    req(isinstance(data, dict), f"{p.name}: not an object")
    req(data.get("schema") == RECORD_SCHEMA, f"{p.name}: unknown schema {data.get('schema')!r}")
    return data


def load_witness(path):
    p = Path(path)
    req(p.is_file(), "witness: missing file")
    out = []
    for i, line in enumerate(p.read_text().splitlines()):
        text = line.strip()
        if not text:
            continue
        try:
            ev = json.loads(text)
        except json.JSONDecodeError as exc:
            raise Err(f"witness line {i + 1}: bad JSON ({exc})") from exc
        req(isinstance(ev, dict), f"witness line {i + 1}: not an object")
        req(ev.get("schema") == WITNESS_SCHEMA, f"witness line {i + 1}: unknown schema")
        ev["_idx"] = i
        out.append(ev)
    return out


def one(events, name):
    hits = [e for e in events if e.get("event") == name]
    req(len(hits) == 1, f"{name} must be exactly one (found {len(hits)})")
    return hits[0]


def parse_audit_extras(tail):
    extras = {}
    for key in ("window_start_ns", "window_target_ns", "window_hard_ns", "window_end_ns", "end"):
        m = re.search(rf"{key}=(\S+)", tail)
        if m:
            extras[key] = m.group(1)
    return extras


def check_peer(peer_text, point, run_id, release_token):
    lines = peer_text.splitlines()
    reached, sent, accepted, audit, complete = [], [], [], [], []
    for i, line in enumerate(lines):
        for bucket, regex in ((reached, REACHED_RE), (sent, SENT_RE), (accepted, ACCEPTED_RE),
                              (complete, COMPLETE_RE), (audit, AUDIT_RE)):
            m = regex.search(line)
            if m:
                bucket.append((i, m))
    req(len(reached) == 1 and len(sent) == 1 and len(accepted) == 1 and len(audit) == 1 and len(complete) == 1,
        f"peer D06 records not unique (reached={len(reached)} sent={len(sent)} accepted={len(accepted)} "
        f"audit={len(audit)} complete={len(complete)})")
    ri, rm = reached[0]
    si, sm = sent[0]
    ai, am = accepted[0]
    ti, tm = audit[0]
    ci, cm = complete[0]
    req(rm.group(1) == point and sm.group(2) == point and am.group(2) == point and cm.group(2) == point,
        "peer point != mode")
    req(rm.group(2) == run_id and sm.group(1) == run_id and am.group(1) == run_id and cm.group(1) == run_id,
        "peer run_id mismatch")
    req(int(am.group(3)) == release_token, "peer ACCEPTED receipt_token != gNB release token")
    req(int(tm.group(1)) == 1, "peer audit is not a single Complete")
    req(int(tm.group(2)) == 0, "peer audit saw an interleaved Release Request")
    req(int(tm.group(3)) == 0, "peer audit saw an unexpected NGAP message")
    extras = parse_audit_extras(tm.group(4))
    req(extras.get("end") == "quiet_full", f"peer quiet window did not reach quiet_full ({extras.get('end')})")
    try:
        ws = int(extras["window_start_ns"])
        wt = int(extras["window_target_ns"])
        wh = int(extras["window_hard_ns"])
        we = int(extras["window_end_ns"])
    except (KeyError, ValueError) as exc:
        raise Err(f"peer audit window fields missing/invalid: {extras}") from exc
    req(we >= wt - WINDOW_TOL_NS, "peer truncated the 600ms quiet window early")
    req(we <= wh, "peer window end exceeded the hard deadline")
    req(we - ws >= WINDOW_NS - WINDOW_TOL_NS, "peer retained window shorter than the nominal 600ms")
    for key in ("recv_ran", "recv_amf", "recv_stream"):
        m = re.search(rf"{key}=(-?\d+)", tm.group(4))
        req(m is not None and int(m.group(1)) >= 0, f"peer audit missing/invalid received {key}")
    req(ri < si < ai < ci, "peer order reached<sent<accepted<complete violated")
    req(ai < ti < ci, "peer audit not between acceptance and completion")
    return {"reached": ri, "sent": si, "accepted": ai, "audit": ti, "complete": ci}


def validate(mode, run_dir):
    point = mode
    run_dir = Path(run_dir)
    reached = load_record(run_dir / f"reached-{point}")
    receipt = load_record(run_dir / "accept-receipt")
    release = load_record(run_dir / f"release-{point}")

    run_id = reached.get("run_id")
    req(isinstance(run_id, str) and run_id, "reached run_id missing")
    req(receipt.get("run_id") == run_id, "receipt run_id != reached run_id")
    req(release.get("run_id") == run_id, "release run_id != reached run_id")
    req(reached.get("point") == point, "reached point != mode")
    req(release.get("point") == point, "release point != mode")

    target = reached.get("transaction")
    epoch = reached.get("epoch")
    req(_is_int(target) and target > 0, "reached transaction invalid")
    req(_is_int(epoch) and epoch >= 0, "reached epoch invalid")

    if mode == "a":
        req(reached.get("in_fifo") is True, "A reached must prove the target is still in FIFO (in_fifo=true)")
        req(reached.get("dequeued") is False, "A reached must prove the target was NOT dequeued yet (dequeued=false)")
    else:
        req(reached.get("produced") is True, "B reached must prove the result is produced (produced=true)")
        req(reached.get("enqueued") is False, "B reached must prove the result was NOT enqueued (enqueued=false)")
        req(reached.get("accepted") is True, "B reached must carry the real accepted result (accepted=true)")

    req(receipt.get("cancelled_data_token") == target, "receipt cancelled_data_token != target transaction")
    req(receipt.get("cancelled_data_epoch") == epoch, "receipt cancelled_data_epoch != target epoch")
    req(receipt.get("radio_epoch") == epoch, "receipt radio_epoch != target epoch")
    release_token = receipt.get("release_token")
    req(_is_int(release_token) and release_token > 0, "receipt release_token invalid")
    req(release.get("observed_release_token") == release_token,
        "release observed token != receipt token (gate released before acceptance / receipt missing)")

    events = load_witness(run_dir / "ngap-witness.jsonl")
    anchor = one(events, "setup_anchored")
    accept = one(events, "release_accept")
    accepted_ev = one(events, "release_accepted")
    gate = one(events, "gate_released")
    rrc = one(events, "rrc_ack")
    gtp = one(events, "gtp_ack")
    comp = one(events, "release_complete")
    drop = one(events, "old_result_dropped")
    for name in ("release_complete", "release_accepted", "gate_released", "old_result_dropped"):
        req(len([e for e in events if e.get("event") == name]) == 1, f"must be exactly one {name}")
    for e in (anchor, accept, accepted_ev, gate, rrc, gtp, comp, drop):
        req(e.get("run_id") == run_id, f"{e.get('event')} run_id != run")

    req(anchor.get("data_token") == target, "setup anchor data_token != target transaction")
    req(anchor.get("data_epoch") == epoch, "setup anchor data_epoch != target epoch")
    req(isinstance(anchor.get("psi"), list) and TARGET_PSI in anchor["psi"], "setup anchor psi lacks the target PSI")
    for f in ("assoc", "ran_id", "amf_id", "ctx_id"):
        req(accept.get(f) == anchor.get(f), f"anchor/accept owner mismatch on {f}")

    pending = accept.get("pending") or {}
    req(pending.get("exists") is True, "release_accept pending.exists must be true")
    req(pending.get("awaiting_gtp") is True, "release_accept pending.awaiting_gtp must be true (batch still queued)")
    req(pending.get("data_token") == target, "release_accept pending.data_token != target transaction")

    req(accepted_ev.get("release_token") == release_token, "release_accepted token != receipt token")
    req(accepted_ev.get("cancelled_data_token") == target, "release_accepted cancelled token != target")
    req(gate.get("point") == point, "gate_released point != mode")
    req(gate.get("transaction") == target, "gate_released transaction != target")
    req(gate.get("epoch") == epoch, "gate_released epoch != target")
    req(gate.get("observed_release_token") == release_token, "gate_released observed token != receipt token")

    req(drop.get("transaction") == target, "old_result_dropped transaction != target (different result dropped)")
    req(drop.get("epoch") == epoch, "old_result_dropped epoch != target")
    for e in (rrc, gtp, comp):
        req(e.get("release_token") == release_token, f"{e.get('event')} release_token != receipt token")
        req(e.get("radio_epoch") == epoch, f"{e.get('event')} radio_epoch != target epoch")

    req(anchor["_idx"] < accept["_idx"], "setup anchor not before acceptance")
    req(accept["_idx"] < accepted_ev["_idx"], "acceptance snapshot not before receipt")
    req(accepted_ev["_idx"] < gate["_idx"], "acceptance receipt not before gate release")
    req(accept["_idx"] < rrc["_idx"] and accept["_idx"] < gtp["_idx"], "acceptance not before both cleanups")
    req(gate["_idx"] < drop["_idx"], "gate release not before old result consumption")
    req(comp["_idx"] > rrc["_idx"] and comp["_idx"] > gtp["_idx"], "Complete not after both cleanups")

    peer = check_peer((run_dir / "peer.log").read_text() if (run_dir / "peer.log").is_file() else "", point,
                      run_id, release_token)

    return {
        "schema": RECORD_SCHEMA, "mode": mode, "run_id": run_id, "evidence_valid": True, "verdict": "PASS",
        "target_transaction": target, "target_epoch": epoch, "release_token": release_token,
        "gate": {"reached": True, "accept_receipt": True, "release": True},
        "witness": {"setup_anchored": 1, "release_accept": 1, "release_accepted": 1, "gate_released": 1,
                    "rrc_ack": 1, "gtp_ack": 1, "release_complete": 1, "old_result_dropped": 1},
        "peer": peer,
    }


def main():
    ap = argparse.ArgumentParser(description="Offline D06 causal validator (D06A/D06B)")
    ap.add_argument("--mode", choices=["a", "b"], required=True)
    ap.add_argument("--run-dir", required=True)
    args = ap.parse_args()
    try:
        res = validate(args.mode, args.run_dir)
    except Err as exc:
        res = {"schema": RECORD_SCHEMA, "mode": args.mode, "evidence_valid": False, "verdict": "INVALID",
               "reason": exc.reason}
    print(json.dumps(res, indent=2))
    sys.exit(0 if res.get("verdict") == "PASS" else 1)


if __name__ == "__main__":
    main()
