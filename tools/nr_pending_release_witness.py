#!/usr/bin/env python3
"""Fail-closed provenance/scenario witness validator for the NR NGAP UE Context Release acceptance point (schema v4).

Given ONE run's evidence (manifest, gNB read-only witness JSONL, peer-decoded N2 log) this validator joins them by a
unique run_id and applies ONE judgement to the positive scenarios and the post-failure negative control. A third party
re-runs it on the downloaded artifacts and reaches the same verdict; it never trusts a stdout PASS.

Schema v4 adds (on top of the v3 attribution/order/owner rules) — the §4/§5 gaps:
  * canonical scenario: manifest.case must be `release-during-pending-activity` (positive) or
    `release-after-setup-failure` (negative) — a wrong case prefix is rejected.
  * peer provenance: the SENT record (after a real send succeeds), the SENT->RECV order, the received UC
    UE-id pair and the received `sinfo_stream` are bound: recv_stream == sent_stream, recv_ran/amf == gNB accept
    ran/amf == sent ran/amf.
  * the positive path must NOT contain a target failed-to-setup record; the negative path must carry the real decoded
    failed PSI (equal to the target), decoded strictly before the send record, with the same UE-id pair.
  * duplicate / same-line conflicting peer records, JSON duplicate keys, bool-as-integer and non-int PSI elements are
    all rejected; a v2/v3 package is unknown-schema INSUFFICIENT (never a new-gate PASS).
  * a single-peer-monotonic finite window: window_start_ns / window_target_ns / window_hard_ns / window_end_ns; the
    window must reach the nominal 600 ms within a declared 10 ms measurement slack, end=quiet_full, unexpected=0, and
    must not exceed the hard deadline (end_ns <= hard_ns). Only then is case_ok true.

Exit 0 only on PASS; invalid/insufficient is non-zero with a diagnostic reason.
"""
import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "ngap-release-witness/4"
AUTHORITATIVE_EVENTS = {"setup_anchored", "release_accept", "rrc_ack", "gtp_ack", "release_complete"}
WINDOW_NOMINAL_NS = 600_000_000
WINDOW_SLACK_NS = 10_000_000
EXPECTED_CASE = {"positive": "release-during-pending-activity", "negative": "release-after-setup-failure"}
AUDIT_RE = re.compile(
    r"NR-(?:PENDING-ACTIVITY|RELEASE-AFTER-FAILURE)-AUDIT complete=(\d+) release-request=(\d+) unexpected=(\d+) "
    r"window_start_ns=(-?\d+) window_target_ns=(-?\d+) window_hard_ns=(-?\d+) window_end_ns=(-?\d+) end=([a-z_]+) "
    r"recv_ran=(-?\d+) recv_amf=(-?\d+) recv_stream=(-?\d+)")
PEER_RELEASE_RE = re.compile(r"NR-PEER-RELEASE run_id=(\S+) ran=(-?\d+) amf=(-?\d+) stream=(\d+) psi=(\d+)")
FAILED_RE = re.compile(
    r"NR-SETUP-FAILED-BEFORE-RELEASE run_id=(\S+) failed_psi=(-?\d+) target_psi=(-?\d+) ran=(-?\d+) amf=(-?\d+)")


class EvidenceError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _require(cond, reason):
    if not cond:
        raise EvidenceError(reason)


def _as_int(value, what):
    _require(isinstance(value, int) and not isinstance(value, bool), f"{what}: not an integer")
    return value


def _no_dup_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise EvidenceError(f"duplicate JSON key: {k}")
        seen.add(k)
    return dict(pairs)


def _load_json(path, what):
    p = Path(path)
    _require(p.is_file(), f"{what}: missing file")
    try:
        return json.loads(p.read_text(), object_pairs_hook=_no_dup_keys)
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"{what}: bad JSON ({exc})")


def load_manifest(path):
    doc = _load_json(path, "manifest")
    _require(isinstance(doc, dict), "manifest: not an object")
    _require(doc.get("schema") == SCHEMA, "manifest: unknown schema")
    _require(doc.get("mode") in ("positive", "negative"), "manifest: bad mode")
    for f in ("case", "slot", "run_id"):
        _require(isinstance(doc.get(f), str) and doc[f], f"manifest: missing {f}")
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
            ev = json.loads(stripped, object_pairs_hook=_no_dup_keys)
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
    """Return [(line_no, match)] for EVERY match (finditer) so a same-line duplicate is not silently collapsed."""
    out = []
    for i, line in enumerate(text.splitlines()):
        for m in regex.finditer(line):
            out.append((i, m))
    return out


def _one(events, pred, reason):
    hits = [e for e in events if pred(e)]
    _require(len(hits) == 1, f"{reason} (found {len(hits)})")
    return hits[0]


def validate(mode, manifest, events, peer_text):
    _require(manifest["mode"] == mode, "manifest/mode mismatch")
    _require(manifest["case"] == EXPECTED_CASE[mode],
             f"manifest case {manifest['case']} is not the canonical {EXPECTED_CASE[mode]} for {mode}")
    rid = manifest["run_id"]
    target_psi = _as_int(manifest["target_psi"], "manifest.target_psi")
    target_amf = _as_int(manifest["target_amf_id"], "manifest.target_amf_id")

    audits = _scan(peer_text, AUDIT_RE)
    rels = _scan(peer_text, PEER_RELEASE_RE)
    faileds = _scan(peer_text, FAILED_RE)
    _require(len(audits) == 1, f"peer audit records must be exactly one, not {len(audits)} (conflict/duplicate)")
    _require(len(rels) == 1, f"peer release/sent records must be exactly one, not {len(rels)} (conflict/duplicate)")
    _require(len(faileds) <= 1, f"peer failed-to-setup records must be at most one, not {len(faileds)}")
    ai, am = audits[0]
    ri, rm = rels[0]
    audit = {"complete": int(am.group(1)), "release_request": int(am.group(2)), "unexpected": int(am.group(3)),
             "start_ns": int(am.group(4)), "target_ns": int(am.group(5)), "hard_ns": int(am.group(6)),
             "end_ns": int(am.group(7)), "end": am.group(8), "recv_ran": int(am.group(9)),
             "recv_amf": int(am.group(10)), "recv_stream": int(am.group(11))}
    rel = {"run_id": rm.group(1), "ran": int(rm.group(2)), "amf": int(rm.group(3)),
           "stream": int(rm.group(4)), "psi": int(rm.group(5))}
    _require(rel["run_id"] == rid, "peer sent run_id mismatch with manifest")
    _require(rel["amf"] == target_amf, "peer sent amf id mismatch with manifest")
    _require(rel["psi"] == target_psi, "peer sent target psi mismatch with manifest")
    _require(ri < ai, "peer SENT record not before the receive/window audit (send fact must precede recv)")

    accept = _one(events, lambda e: e["event"] == "release_accept" and e.get("run_id") == rid,
                  "release_accept for this run_id")
    anchor = _one(events, lambda e: e["event"] == "setup_anchored" and e.get("run_id") == rid,
                  "setup_anchored for this run_id")
    _require(isinstance(anchor.get("psi"), list), "anchor.psi: not a list")
    _require(all(isinstance(x, int) and not isinstance(x, bool) for x in anchor["psi"]), "anchor.psi: non-integer element")
    _require(target_psi in anchor["psi"], "anchor psi does not include target psi")

    for f in ("assoc", "ran_id", "amf_id", "ctx_id"):
        _require(_as_int(accept.get(f), f"accept.{f}") == _as_int(anchor.get(f), f"anchor.{f}"),
                 f"anchor/accept owner mismatch on {f}")
    ctx = _as_int(accept["ctx_id"], "accept.ctx_id")
    ran = _as_int(accept["ran_id"], "accept.ran_id")
    amf = _as_int(accept["amf_id"], "accept.amf_id")
    # Peer provenance binding: sent and received UE-id pair must equal the gNB acceptance owner.
    _require(rel["ran"] == ran, "peer sent RAN UE NGAP ID != gNB accept RAN UE NGAP ID")
    _require(rel["amf"] == amf, "peer sent AMF UE NGAP ID != gNB accept AMF UE NGAP ID")
    _require(audit["recv_ran"] == ran, "peer received RAN UE NGAP ID != gNB accept RAN UE NGAP ID")
    _require(audit["recv_amf"] == amf, "peer received AMF UE NGAP ID != gNB accept AMF UE NGAP ID")
    _require(audit["recv_stream"] == rel["stream"], "peer received sinfo_stream != sent stream")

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
    _require(anchor["_idx"] < accept["_idx"], "setup anchor not strictly before acceptance")
    _require(accept["_idx"] < rrc["_idx"] and accept["_idx"] < gtp["_idx"], "acceptance not strictly before both ACKs")
    _require(comp["_idx"] > rrc["_idx"] and comp["_idx"] > gtp["_idx"], "Complete not strictly after both ACKs")

    # Finite window (single monotonic clock, provable endpoints).
    _require(audit["complete"] == 1, "peer did not independently decode exactly one Complete")
    _require(audit["unexpected"] == 0, "peer reported unexpected messages")
    _require(audit["end"] == "quiet_full", f"observation window did not reach full quiet (end={audit['end']})")
    _require(audit["start_ns"] >= 0 and audit["end_ns"] >= audit["start_ns"], "window endpoints not ordered")
    _require(audit["target_ns"] == audit["start_ns"] + WINDOW_NOMINAL_NS, "window target not start+600ms")
    _require(audit["end_ns"] - audit["start_ns"] >= WINDOW_NOMINAL_NS - WINDOW_SLACK_NS,
             f"window shorter than nominal-10ms (got {audit['end_ns'] - audit['start_ns']}ns)")
    _require(audit["hard_ns"] >= audit["end_ns"], "window ended after the hard deadline (over budget)")
    _require(audit["hard_ns"] >= audit["target_ns"], "hard deadline earlier than the quiet target")
    case_ok = True

    if mode == "positive":
        _require(len(faileds) == 0, "positive run must not contain a target failed-to-setup record")
        pt_ok = exists and _as_int(pending.get("data_token", None), "pending.data_token") == a_token
        pe_ok = exists and _as_int(pending.get("data_epoch", None), "pending.data_epoch") == epoch
        psi = pending.get("psi") if exists else None
        pp_ok = (isinstance(psi, list) and all(isinstance(x, int) and not isinstance(x, bool) for x in psi)
                 and target_psi in psi)
        target_pending = bool(exists and pt_ok and pe_ok and pp_ok)
        reason = "pending" if target_pending else (
            "no_pending_at_acceptance" if not exists else "pending_does_not_match_target_setup")
        verdict = "PASS" if target_pending else "FAIL"
        decoded_failed = None
    else:
        _require(len(faileds) == 1, "negative control missing the decoded failed-to-setup record")
        fi, fm = faileds[0]
        decoded_failed = int(fm.group(2))
        _require(fm.group(1) == rid, "peer failed-to-setup run_id mismatch with manifest")
        _require(int(fm.group(3)) == target_psi, "peer failed target_psi mismatch with manifest")
        _require(decoded_failed == target_psi, "peer decoded failed-item PSI != target psi")
        _require(int(fm.group(4)) == ran and int(fm.group(5)) == amf, "peer failed-to-setup UE-id != accept owner")
        _require(fi < ri, "peer failed-to-setup not decoded before the SENT record")
        target_pending = bool(exists)
        reason = "pending_present_in_negative" if exists else "no_pending_at_acceptance"
        verdict = "PASS" if not exists else "FAIL"

    return {
        "schema": SCHEMA, "mode": mode, "run_id": rid, "case": manifest["case"], "slot": manifest["slot"],
        "evidence_valid": True, "target_pending": target_pending, "case_ok": case_ok,
        "verdict": verdict, "reason": reason,
        "accept": {"assoc": accept.get("assoc"), "ran_id": ran, "amf_id": amf, "ctx_id": ctx,
                   "radio_epoch": epoch, "release_token": rt, "pending": pending},
        "anchor": {"data_token": a_token, "data_epoch": a_epoch, "psi": anchor.get("psi")},
        "rrc_ack": 1, "gtp_ack": 1, "release_complete": 1,
        "peer_sent": rel, "peer_recv": {"ran": audit["recv_ran"], "amf": audit["recv_amf"],
                                        "stream": audit["recv_stream"]},
        "window": {"start_ns": audit["start_ns"], "target_ns": audit["target_ns"],
                   "hard_ns": audit["hard_ns"], "end_ns": audit["end_ns"], "end": audit["end"],
                   "unexpected": audit["unexpected"]},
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
        return validate(args.mode, manifest, events, peer_text)
    except EvidenceError as exc:
        return {"schema": SCHEMA, "mode": args.mode, "evidence_valid": False, "target_pending": None,
                "case_ok": None, "verdict": "INVALID", "reason": exc.reason}


def main():
    ap = argparse.ArgumentParser(description="Fail-closed NR NGAP provenance/scenario witness validator (schema v4)")
    ap.add_argument("--mode", choices=["positive", "negative"], required=True)
    ap.add_argument("--manifest", help="run manifest JSON (required for a gate verdict)")
    ap.add_argument("--witness", required=True, help="ngap-witness.jsonl")
    ap.add_argument("--peer-log", required=True, help="peer.log")
    a = ap.parse_args()
    res = run(a)
    print(json.dumps(res, indent=2))
    sys.exit(0 if res.get("verdict") == "PASS" else 1)


if __name__ == "__main__":
    main()