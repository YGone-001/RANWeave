#!/usr/bin/env python3
"""Strict, shared witness validator for the NR NGAP UE Context Release acceptance point (schema v2).

Given ONE isolated run's evidence package (a run manifest, the gNB read-only witness JSONL, and the peer-decoded N2
log), this validator joins them by a unique run_id and applies ONE judgement to both the positive scenarios and the
post-failure negative control. A third party can re-run this file against the downloaded artifacts and reach the same
verdict; it never trusts a stdout PASS or the author's interpretation.

Judgement (shared by both modes):
  * evidence_valid  -- the manifest, witness schema, run identity, setup anchor and ACK/Complete chain are all present,
                       well-typed, unambiguous and consistent. Invalid/missing/ambiguous evidence is NEVER mapped to a
                       "false" pending result; it fails as INVALID/INSUFFICIENT.
  * target_pending  -- at the moment the gNB accepted the Release, the SAME setup that this run registered (matched by
                       the anchored data token/epoch and the target PSI) was still pending.
  * case_ok         -- the shared release终局 is well-formed in BOTH modes: exactly one RRC ack, one GTP ack (both
                       matching the release token+epoch), both strictly before exactly one Release Complete, the peer
                       independently decoded exactly one Complete in the same window, zero unexpected messages.
Positive PASS  <=> evidence_valid and target_pending and case_ok.
Negative PASS  <=> evidence_valid and (not target_pending; reason no_pending_at_acceptance) and case_ok and the peer's
                   decoded failed-to-setup item PSI equals the target PSI.

Exit 0 only on PASS; any invalid/insufficient/negative-that-looks-pending is non-zero with a diagnostic reason.
Legacy invocations without a manifest are reported legacy/INSUFFICIENT and never yield a new-gate PASS.
"""
import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "ngap-release-witness/2"
AUTHORITATIVE_EVENTS = {"setup_anchored", "release_accept", "rrc_ack", "gtp_ack", "release_complete"}
AUDIT_RE = re.compile(
    r"NR-(?:PENDING-ACTIVITY|RELEASE-AFTER-FAILURE)-AUDIT complete=(\d+) release-request=(\d+) unexpected=(\d+)")
PEER_RELEASE_RE = re.compile(r"NR-PEER-RELEASE run_id=(\S+) ran=(-?\d+) amf=(-?\d+) stream=(\d+) psi=(\d+)")
FAILED_RE = re.compile(r"NR-SETUP-FAILED-BEFORE-RELEASE run_id=(\S+) failed_psi=(\d+) target_psi=(\d+)")


class EvidenceError(Exception):
    """Raised for structurally invalid / ambiguous / incomplete authoritative evidence."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _require(cond, reason):
    if not cond:
        raise EvidenceError(reason)


def _as_int(value, what):
    _require(isinstance(value, int) and not isinstance(value, bool), f"{what}: not an integer")
    return value


def load_manifest(path):
    p = Path(path)
    _require(p.is_file(), "manifest: missing file")
    try:
        doc = json.loads(p.read_text())
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"manifest: bad JSON ({exc})")
    _require(isinstance(doc, dict), "manifest: not an object")
    _require(doc.get("schema") == SCHEMA, "manifest: unknown schema")
    _require(doc.get("mode") in ("positive", "negative"), "manifest: bad mode")
    _require(isinstance(doc.get("case"), str) and doc["case"], "manifest: missing case")
    _require(isinstance(doc.get("run_id"), str) and doc["run_id"], "manifest: missing run_id")
    target_psi = _as_int(doc.get("target_psi"), "manifest.target_psi")
    _as_int(doc.get("target_amf_id"), "manifest.target_amf_id")
    return doc


def load_witness(path):
    p = Path(path)
    _require(p.is_file(), "witness: missing file")
    events = []
    for i, line in enumerate(p.read_text().splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            ev = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"witness line {i + 1}: bad JSON ({exc})")
        _require(isinstance(ev, dict), f"witness line {i + 1}: not an object")
        _require(ev.get("schema") == SCHEMA, f"witness line {i + 1}: unknown schema")
        _require(ev.get("event") in AUTHORITATIVE_EVENTS, f"witness line {i + 1}: unknown event")
        _require(isinstance(ev.get("run_id"), str) and ev["run_id"], f"witness line {i + 1}: missing run_id")
        ev["_idx"] = i
        events.append(ev)
    return events


def peer_facts(text):
    audit = None
    m = AUDIT_RE.search(text)
    if m:
        audit = {"complete": int(m.group(1)), "release_request": int(m.group(2)), "unexpected": int(m.group(3))}
    rel = None
    m = PEER_RELEASE_RE.search(text)
    if m:
        rel = {"run_id": m.group(1), "ran": int(m.group(2)), "amf": int(m.group(3)),
               "stream": int(m.group(4)), "psi": int(m.group(5))}
    failed = None
    m = FAILED_RE.search(text)
    if m:
        failed = {"run_id": m.group(1), "failed_psi": int(m.group(2)), "target_psi": int(m.group(3))}
    return audit, rel, failed


def _one(events, pred, reason):
    hits = [e for e in events if pred(e)]
    _require(len(hits) == 1, f"{reason} (found {len(hits)})")
    return hits[0]


def validate(mode, manifest, events, peer_text):
    _require(manifest["mode"] == mode, "manifest/mode mismatch")
    rid = manifest["run_id"]
    target_psi = manifest["target_psi"]
    audit, rel, failed = peer_facts(peer_text)
    _require(audit is not None, "peer: missing audit line")
    _require(rel is not None or mode == "negative", "peer: missing NR-PEER-RELEASE for positive")
    if rel is not None:
        _require(rel["run_id"] == rid, "peer: run_id mismatch with manifest")
        _require(rel["amf"] == manifest["target_amf_id"], "peer: amf id mismatch with manifest")
        _require(rel["psi"] == target_psi, "peer: target psi mismatch with manifest")
    if failed is not None:
        _require(failed["run_id"] == rid, "peer: failed run_id mismatch with manifest")

    # Exactly one acceptance and one independent setup anchor for this run and target PSI.
    accept = _one(events, lambda e: e["event"] == "release_accept" and e["run_id"] == rid,
                  "release_accept for this run_id")
    anchor = _one(events, lambda e: e["event"] == "setup_anchored" and e["run_id"] == rid
                  and isinstance(e.get("psi"), list) and target_psi in e["psi"],
                  "setup_anchored for this run_id and target psi")

    rt = _as_int(accept.get("release_token"), "accept.release_token")
    epoch = _as_int(accept.get("radio_epoch"), "accept.radio_epoch")
    a_token = _as_int(anchor.get("data_token"), "anchor.data_token")
    a_epoch = _as_int(anchor.get("data_epoch"), "anchor.data_epoch")
    _require(a_epoch == epoch, "anchor/accept epoch mismatch")

    pending = accept.get("pending")
    _require(isinstance(pending, dict), "accept.pending: not an object")
    exists = pending.get("exists")
    _require(isinstance(exists, bool), "accept.pending.exists: not a boolean")

    # RRC/GTP acks and the single Complete for this release token+epoch (both modes symmetric).
    def ack(kind):
        return _one(events, lambda e: e["event"] == kind and e.get("release_token") == rt
                    and e.get("radio_epoch") == epoch, f"{kind} for release token/epoch")

    rrc = ack("rrc_ack")
    gtp = ack("gtp_ack")
    comp = _one(events, lambda e: e["event"] == "release_complete" and e.get("release_token") == rt
                and e.get("radio_epoch") == epoch, "release_complete for release token/epoch")
    _require(comp["_idx"] > rrc["_idx"] and comp["_idx"] > gtp["_idx"], "Complete not strictly after both acks")
    _require(audit["complete"] == 1, "peer did not decode exactly one Complete")
    _require(audit["unexpected"] == 0, "peer reported unexpected messages")

    case_ok = True  # by construction above both modes require the full ACK/Complete chain

    if mode == "positive":
        pending_token_ok = exists and _as_int(pending.get("data_token", None), "accept.pending.data_token") == a_token
        pending_epoch_ok = exists and _as_int(pending.get("data_epoch", None), "accept.pending.data_epoch") == epoch
        pending_psi_ok = exists and isinstance(pending.get("psi"), list) and target_psi in pending["psi"]
        target_pending = bool(exists and pending_token_ok and pending_epoch_ok and pending_psi_ok)
        reason = "pending" if target_pending else (
            "no_pending_at_acceptance" if not exists else "pending_does_not_match_target_setup")
        verdict = "PASS" if target_pending and case_ok else "FAIL"
    else:
        # Negative: the target setup was registered (anchor exists) and had already failed, so at acceptance there was
        # no pending transaction for it. An epoch-mismatched or mismatching pending is NOT an acceptable negative.
        _require(failed is not None, "peer: missing failed-to-setup psi for negative control")
        _require(failed["target_psi"] == target_psi, "peer failed target_psi mismatch with manifest")
        _require(failed["failed_psi"] == target_psi, "peer failed-item PSI does not equal the target psi")
        target_pending = bool(exists)
        reason = "pending_present_in_negative" if exists else "no_pending_at_acceptance"
        verdict = "PASS" if (not exists) and case_ok and failed["failed_psi"] == target_psi else "FAIL"

    return {
        "schema": SCHEMA,
        "mode": mode,
        "run_id": rid,
        "evidence_valid": True,
        "target_pending": target_pending,
        "case_ok": case_ok,
        "verdict": verdict,
        "reason": reason,
        "accept": {"assoc": accept.get("assoc"), "ran_id": accept.get("ran_id"), "amf_id": accept.get("amf_id"),
                   "ctx_id": accept.get("ctx_id"), "radio_epoch": epoch, "release_token": rt, "pending": pending},
        "anchor": {"data_token": a_token, "data_epoch": a_epoch, "psi": anchor.get("psi")},
        "rrc_ack": 1, "gtp_ack": 1, "release_complete": 1,
        "peer_audit": audit,
        "peer_failed_psi": failed["failed_psi"] if failed else None,
    }


def run(args):
    if not args.manifest:
        # Legacy entry (witness + peer-log without manifest): explicitly insufficient, never a new-gate PASS.
        return {"schema": SCHEMA, "legacy": True, "evidence_valid": False, "verdict": "INSUFFICIENT",
                "reason": "legacy invocation without manifest", "target_pending": None, "case_ok": None}
    try:
        manifest = load_manifest(args.manifest)
        events = load_witness(args.witness)
        peer_text = Path(args.peer_log).read_text() if Path(args.peer_log).is_file() else ""
        result = validate(args.mode, manifest, events, peer_text)
    except EvidenceError as exc:
        return {"schema": SCHEMA, "mode": args.mode, "evidence_valid": False, "target_pending": None,
                "case_ok": None, "verdict": "INVALID", "reason": exc.reason}
    return result


def main():
    ap = argparse.ArgumentParser(description="Strict NR NGAP pending-release witness validator (schema v2)")
    ap.add_argument("--mode", choices=["positive", "negative"], required=True)
    ap.add_argument("--manifest", help="run manifest JSON (required for a gate verdict)")
    ap.add_argument("--witness", required=True, help="ngap-witness.jsonl")
    ap.add_argument("--peer-log", required=True, help="peer.log")
    args = ap.parse_args()
    result = run(args)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("verdict") == "PASS" else 1)


if __name__ == "__main__":
    main()
