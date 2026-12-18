#!/usr/bin/env python3
"""Offline witness validator for the NR NGAP UE Context Release acceptance point.

Joins the gNB read-only witness (ngap-witness.jsonl, one JSON line per event at the production ngap task's
single-threaded dispatch point) with the peer-decoded N2 evidence (peer.log) of ONE isolated run, keyed by a unique
run_id, and applies ONE pending predicate to both the positive scenario and the post-failure negative control. It
recomputes the ledger from raw evidence; it never trusts a success string. Exit 0 only when the mode's assertions hold.

Pending predicate (the single, shared judgement):
    pending at acceptance  <=>  the gNB, at the moment it accepted the Release Command, still held a pending data
                                transaction for that UE whose data epoch equals the release's radio epoch.
The positive scenario must satisfy it (True); the negative control must be rejected by it (False with an explicit
reason) while the release itself still runs to a normal terminal outcome (case_ok True). These are two distinct returns.
"""
import argparse
import json
import re
import sys
from pathlib import Path

AUDIT_RE = re.compile(
    r"NR-(?:PENDING-ACTIVITY|RELEASE-AFTER-FAILURE)-AUDIT "
    r"complete=(\d+) release-request=(\d+) unexpected=(\d+)")
RUNID_RE = re.compile(r"run_id=([^\s]+)")


def load_witness(path):
    events = []
    if path.is_file():
        for i, line in enumerate(path.read_text().splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev["_idx"] = i
            events.append(ev)
    return events


def peer_audit(text):
    m = AUDIT_RE.search(text)
    if not m:
        return None
    return {"complete": int(m.group(1)), "release_request": int(m.group(2)), "unexpected": int(m.group(3))}


def peer_run_id(text):
    m = RUNID_RE.search(text)
    return m.group(1) if m else None


def pending_at_acceptance(ev):
    """The single shared pending predicate and an explicit reason for the decision."""
    p = ev.get("pending") or {}
    if not p.get("exists"):
        return False, "no_pending_data_transaction"
    if p.get("data_epoch") != ev.get("radio_epoch"):
        return False, "data_epoch_mismatch"
    return True, "pending"


def validate(mode, witness_path, peer_text):
    events = load_witness(witness_path)
    rid = peer_run_id(peer_text)
    accepts = [e for e in events if e.get("event") == "release_accept"]
    if rid:
        accepts = [e for e in accepts if e.get("run_id") == rid]
    result = {"mode": mode, "run_id": rid, "accept_count": len(accepts), "pass": False}
    if len(accepts) != 1:
        result["error"] = "expected exactly one release_accept witness for this run_id"
        return result
    accept = accepts[0]
    pred, reason = pending_at_acceptance(accept)
    rt = accept.get("release_token")
    epoch = accept.get("radio_epoch")

    def matching(kind):
        return [e for e in events if e.get("event") == kind and e.get("release_token") == rt
                and e.get("radio_epoch") == epoch]

    rrc = matching("rrc_ack")
    gtp = matching("gtp_ack")
    comp = matching("release_complete")
    audit = peer_audit(peer_text)
    result.update({
        "accept": {k: accept.get(k) for k in
                   ("assoc", "ran_id", "amf_id", "ctx_id", "radio_epoch", "release_token", "pending")},
        "pending_predicate": pred,
        "reason": reason,
        "rrc_ack": len(rrc),
        "gtp_ack": len(gtp),
        "release_complete": len(comp),
        "peer_audit": audit,
    })
    if mode == "positive":
        results_ok = (
            pred
            and len(rrc) == 1 and len(gtp) == 1 and len(comp) == 1
            and comp[0]["_idx"] > max(rrc[0]["_idx"], gtp[0]["_idx"])  # Complete strictly after both acks
            and audit is not None and audit["complete"] == 1 and audit["unexpected"] == 0
        )
        result["pass"] = bool(results_ok)
    elif mode == "negative":
        case_ok = audit is not None and audit["complete"] == 1
        rejected = (not pred) and reason in ("no_pending_data_transaction", "data_epoch_mismatch")
        result["case_ok"] = bool(case_ok)
        result["pending_predicate_false"] = (not pred)
        result["pass"] = bool(case_ok and rejected and len(comp) == 1)
    return result


def main():
    ap = argparse.ArgumentParser(description="Validate NR NGAP pending-release witness for one run")
    ap.add_argument("--mode", choices=["positive", "negative"], required=True)
    ap.add_argument("--witness", required=True, help="path to ngap-witness.jsonl")
    ap.add_argument("--peer-log", required=True, help="path to peer.log")
    args = ap.parse_args()
    peer_text = Path(args.peer_log).read_text() if Path(args.peer_log).is_file() else ""
    result = validate(args.mode, Path(args.witness), peer_text)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("pass") else 1)


if __name__ == "__main__":
    main()
