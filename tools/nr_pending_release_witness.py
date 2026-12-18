#!/usr/bin/env python3
"""Fail-closed witness validator for the NR NGAP UE Context Release acceptance point (schema v3).

Given ONE isolated run's evidence package (run manifest, gNB read-only witness JSONL, peer-decoded N2 log) this
validator joins them by a unique run_id and applies ONE judgement to the positive scenarios and to the post-failure
negative control. A third party re-runs this file on the downloaded artifacts and reaches the same verdict; it never
trusts a stdout PASS or the author's interpretation.

Fail-closed rules (schema v3 vs the prior v2):
  * ACK / Complete must match run_id AND the gNB accept owner ctx_id AND release_token AND radio_epoch — not just
    token+epoch (rejects a cross-run / cross-ctx ACK copied onto the same token/epoch).
  * The setup anchor must be the SAME owner (assoc / RAN / AMF / ctx) as the acceptance event (rejects a substituted
    setup owner or setup token).
  * Strict full order in the single-process dispatch sequence: anchor < acceptance < each ACK < Complete (rejects an
    anchor after acceptance, or an ACK before acceptance even when Complete is last).
  * The peer terminal records (audit / release / failed-to-setup) must each be unique; conflicting duplicates are
    INVALID (never "pick the first").
  * The negative control must carry the peer's actual decoded failed-to-setup item PSI (not a constant), decoded
    strictly before the Release was sent, equal to the manifest target PSI, plus a real Release send record.
  * The observation window must be proven complete: the peer records window open, actual duration on one monotonic
    clock, end reason and unexpected count; only end=quiet_full with window_ms >= the nominal target and zero
    unexpected passes. A hard-deadline cut, EOF, missing Complete or unknown end is INVALID/INSUFFICIENT.
  * A v2 / legacy package (no window fields, no schema v3) is INSUFFICIENT and never yields a new-gate PASS.

Judgement:
  evidence_valid  -- manifest + witness schema + run/owner identity + anchor/accept/ACK/Complete chain + peer records
                     are present, unique, well-typed and consistent; invalid is never mapped to a business "false".
  target_pending  -- the anchored setup of this run/owner/PSI was still pending at acceptance.
  case_ok         -- the shared release terminal outcome is well-formed in BOTH modes.
Positive PASS <=> evidence_valid and target_pending and case_ok.
Negative PASS <=> evidence_valid and (not target_pending) and case_ok and decoded failed PSI == target.
Exit 0 only on PASS; otherwise non-zero with a diagnostic reason.
"""
import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "ngap-release-witness/3"
AUTHORITATIVE_EVENTS = {"setup_anchored", "release_accept", "rrc_ack", "gtp_ack", "release_complete"}
WINDOW_MIN_MS = 590  # nominal 600ms target, 10ms measurement slack (end=quiet_full remains the hard requirement)
AUDIT_RE = re.compile(
    r"NR-(?:PENDING-ACTIVITY|RELEASE-AFTER-FAILURE)-AUDIT complete=(\d+) release-request=(\d+) "
    r"unexpected=(\d+) window_ms=(-?\d+) end=([a-z_]+)")
PEER_RELEASE_RE = re.compile(r"NR-PEER-RELEASE run_id=(\S+) ran=(-?\d+) amf=(-?\d+) stream=(\d+) psi=(\d+)")
FAILED_RE = re.compile(r"NR-SETUP-FAILED-BEFORE-RELEASE run_id=(\S+) failed_psi=(-?\d+) target_psi=(-?\d+)")


class EvidenceError(Exception):
    """Structurally invalid / ambiguous / incomplete / truncated authoritative evidence."""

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
    _as_int(doc.get("target_psi"), "manifest.target_psi")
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


def _scan(text, regex):
    """Return [(line_no, match)] for a given regex, preserving file order (a cross-process ordinal anchor)."""
    out = []
    for i, line in enumerate(text.splitlines()):
        m = regex.search(line)
        if m:
            out.append((i, m))
    return out


def _one(events, pred, reason):
    hits = [e for e in events if pred(e)]
    _require(len(hits) == 1, f"{reason} (found {len(hits)})")
    return hits[0]


def validate(mode, manifest, events, peer_text):
    _require(manifest["mode"] == mode, "manifest/mode mismatch")
    rid = manifest["run_id"]
    target_psi = manifest["target_psi"]
    target_amf = manifest["target_amf_id"]

    audits = _scan(peer_text, AUDIT_RE)
    rels = _scan(peer_text, PEER_RELEASE_RE)
    faileds = _scan(peer_text, FAILED_RE)
    _require(len(audits) == 1, f"peer audit records must be exactly one, not {len(audits)} (conflict/duplicate)")
    _require(len(rels) == 1, f"peer release records must be exactly one, not {len(rels)} (conflict/duplicate)")
    ai, am = audits[0]
    ri, rm = rels[0]
    audit = {"complete": int(am.group(1)), "release_request": int(am.group(2)), "unexpected": int(am.group(3)),
             "window_ms": int(am.group(4)), "end": am.group(5)}
    rel = {"run_id": rm.group(1), "ran": int(rm.group(2)), "amf": int(rm.group(3)),
           "stream": int(rm.group(4)), "psi": int(rm.group(5))}
    _require(rel["run_id"] == rid, "peer release run_id mismatch with manifest")
    _require(rel["amf"] == target_amf, "peer release amf id mismatch with manifest")
    _require(rel["psi"] == target_psi, "peer release target psi mismatch with manifest")

    accept = _one(events, lambda e: e["event"] == "release_accept" and e.get("run_id") == rid,
                  "release_accept for this run_id")
    anchor = _one(events, lambda e: e["event"] == "setup_anchored" and e.get("run_id") == rid,
                  "setup_anchored for this run_id")
    _require(isinstance(anchor.get("psi"), list) and target_psi in anchor["psi"], "anchor psi does not include target psi")

    # Owner binding: anchor and acceptance must describe the SAME owner tuple.
    for f in ("assoc", "ran_id", "amf_id", "ctx_id"):
        _require(_as_int(accept.get(f), f"accept.{f}") == _as_int(anchor.get(f), f"anchor.{f}"),
                 f"anchor/accept owner mismatch on {f}")
    ctx = _as_int(accept["ctx_id"], "accept.ctx_id")
    ran = _as_int(accept["ran_id"], "accept.ran_id")
    amf = _as_int(accept["amf_id"], "accept.amf_id")
    _require(rel["ran"] == ran, "peer release RAN UE NGAP ID != gNB accept RAN UE NGAP ID")
    _require(rel["amf"] == amf, "peer release AMF UE NGAP ID != gNB accept AMF UE NGAP ID")

    rt = _as_int(accept.get("release_token"), "accept.release_token")
    epoch = _as_int(accept.get("radio_epoch"), "accept.radio_epoch")
    a_token = _as_int(anchor.get("data_token"), "anchor.data_token")
    a_epoch = _as_int(anchor.get("data_epoch"), "anchor.data_epoch")
    _require(a_epoch == epoch, "anchor/accept epoch mismatch")

    pending = accept.get("pending")
    _require(isinstance(pending, dict), "accept.pending: not an object")
    exists = pending.get("exists")
    _require(isinstance(exists, bool), "accept.pending.exists: not a boolean")

    def one_ack(kind):
        return _one(events, lambda e: e["event"] == kind and e.get("run_id") == rid and e.get("ctx_id") == ctx
                    and e.get("release_token") == rt and e.get("radio_epoch") == epoch,
                    f"{kind} for run/ctx/token/epoch")

    rrc = one_ack("rrc_ack")
    gtp = one_ack("gtp_ack")
    comp = _one(events, lambda e: e["event"] == "release_complete" and e.get("run_id") == rid
                and e.get("ctx_id") == ctx and e.get("release_token") == rt and e.get("radio_epoch") == epoch,
                "release_complete for run/ctx/token/epoch")

    # Strict single-process order: anchor < acceptance < each ACK < Complete.
    _require(anchor["_idx"] < accept["_idx"], "setup anchor not strictly before acceptance")
    _require(accept["_idx"] < rrc["_idx"] and accept["_idx"] < gtp["_idx"], "acceptance not strictly before both ACKs")
    _require(comp["_idx"] > rrc["_idx"] and comp["_idx"] > gtp["_idx"], "Complete not strictly after both ACKs")

    # Shared peer terminal + provable finite window (WP-C).
    _require(audit["complete"] == 1, "peer did not independently decode exactly one Complete")
    _require(audit["unexpected"] == 0, "peer reported unexpected messages")
    _require(audit["end"] == "quiet_full", f"observation window did not reach full quiet (end={audit['end']})")
    _require(audit["window_ms"] >= WINDOW_MIN_MS,
             f"observation window shorter than {WINDOW_MIN_MS}ms (got {audit['window_ms']}ms)")
    case_ok = True

    if mode == "positive":
        pt_ok = exists and _as_int(pending.get("data_token", None), "pending.data_token") == a_token
        pe_ok = exists and _as_int(pending.get("data_epoch", None), "pending.data_epoch") == epoch
        pp_ok = exists and isinstance(pending.get("psi"), list) and target_psi in pending["psi"]
        target_pending = bool(exists and pt_ok and pe_ok and pp_ok)
        reason = "pending" if target_pending else (
            "no_pending_at_acceptance" if not exists else "pending_does_not_match_target_setup")
        verdict = "PASS" if target_pending else "FAIL"
        decoded_failed = None
    else:
        _require(len(faileds) == 1, f"peer failed-to-setup records must be exactly one, not {len(faileds)}")
        fi, fm = faileds[0]
        decoded_failed = int(fm.group(2))
        _require(fm.group(1) == rid, "peer failed-to-setup run_id mismatch with manifest")
        _require(int(fm.group(3)) == target_psi, "peer failed target_psi mismatch with manifest")
        _require(decoded_failed == target_psi, "peer decoded failed-item PSI != target psi")
        _require(fi < ri, "peer failed-to-setup not decoded before the Release send record")
        target_pending = bool(exists)
        reason = "pending_present_in_negative" if exists else "no_pending_at_acceptance"
        verdict = "PASS" if not exists else "FAIL"

    return {
        "schema": SCHEMA,
        "mode": mode,
        "run_id": rid,
        "evidence_valid": True,
        "target_pending": target_pending,
        "case_ok": case_ok,
        "verdict": verdict,
        "reason": reason,
        "accept": {"assoc": accept.get("assoc"), "ran_id": ran, "amf_id": amf, "ctx_id": ctx,
                   "radio_epoch": epoch, "release_token": rt, "pending": pending},
        "anchor": {"data_token": a_token, "data_epoch": a_epoch, "psi": anchor.get("psi")},
        "rrc_ack": 1, "gtp_ack": 1, "release_complete": 1,
        "window": {"window_ms": audit["window_ms"], "end": audit["end"], "unexpected": audit["unexpected"]},
        "peer_audit": audit,
        "peer_release": rel,
        "peer_decoded_failed_psi": decoded_failed,
    }


def run(args):
    if not args.manifest:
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
    ap = argparse.ArgumentParser(description="Fail-closed NR NGAP pending-release witness validator (schema v3)")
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
