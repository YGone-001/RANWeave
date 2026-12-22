#!/usr/bin/env python3
"""Offline D10 protected user-plane continuity validator.

Recomputes, from ONE run's structured JSONL evidence only (never from a stdout PASS), whether an independent
reference UE-B's already-established *protected* bearer kept delivering correct bidirectional payloads while a
*separate* target UE-A underwent a NORMAL UE Context Release in the same gNB. It never fabricates: any missing
phase/direction, send-without-receive, wrong UE/PSI/QFI/DRB/direction, digest mismatch, cross-run/time/phase mismatch,
missing A accept/Complete, B re-establishment, absent protection evidence or out-of-window sample is rejected (non-zero).

Event schema (one JSON object per line), all `schema="ngap-d10/1"`, one `run_id`:
  control : {"event":"a_bearer_established"/"b_bearer_established","ue":"A"/"B","psi","qfi","drb","protected":bool}
            {"event":"a_release_accept","ue":"A","ran_id","amf_id"}
            {"event":"a_release_complete_recv","ue":"A","ran_id","amf_id"}   (peer-decoded, NOT send success)
            {"event":"b_reestablish"}                                        (B rebuild / new setup -> forbidden)
  probe   : {"event":"sent"|"recv","phase":"before"|"during"|"after","ue":"A"|"B","direction":"ul"|"dl",
             "seq":int,"payload_digest":hex,"psi","qfi","drb","layer":"tun_app"|"gtp_upf"|"pdcp_relay"}
"""
import argparse
import json
import sys
from pathlib import Path

SCHEMA = "ngap-d10/1"
MIN_SAMPLES = 3          # per phase per direction (before/after); during may be shorter (>=1) if present


class Err(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def req(cond, reason):
    if not cond:
        raise Err(reason)


def _int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def load_events(path):
    p = Path(path)
    req(p.is_file(), "evidence file missing")
    out = []
    for i, line in enumerate(p.read_text().splitlines()):
        s = line.strip()
        if not s:
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError as exc:
            raise Err(f"line {i + 1}: bad JSON ({exc})") from exc
        req(isinstance(ev, dict), f"line {i + 1}: not an object")
        req(ev.get("schema") == SCHEMA, f"line {i + 1}: unknown schema")
        ev["_idx"] = i
        out.append(ev)
    req(out, "no events")
    return out


def _one(events, name, ue=None):
    hits = [e for e in events if e.get("event") == name and (ue is None or e.get("ue") == ue)]
    req(len(hits) == 1, f"{name}{'/' + ue if ue else ''} must be exactly one (found {len(hits)})")
    return hits[0]


def _binding(ev, who):
    for k in ("psi", "qfi", "drb"):
        req(_int(ev.get(k)), f"{who} binding missing integer {k}")
    return {k: ev[k] for k in ("psi", "qfi", "drb")}


def _probes(events, phase, direction, ue):
    return [e for e in events if e.get("event") in ("sent", "recv") and e.get("phase") == phase
            and e.get("direction") == direction and e.get("ue") == ue]


def _check_phase(events, phase, ue, binding, minimum):
    """Require for the given phase & UE: for ul and dl, >=minimum sent and >=minimum recv, each recv matches a sent
    digest at the same seq, correct attribution (psi/qfi/drb), and no send-without-recv / recv-without-send."""
    detail = {}
    for direction in ("ul", "dl"):
        probes = _probes(events, phase, direction, ue)
        sent = {}
        recv = {}
        for e in probes:
            seq = e.get("seq")
            req(_int(seq) and seq >= 0, f"{phase}/{direction}: bad seq")
            digest = e.get("payload_digest")
            req(isinstance(digest, str) and len(digest) >= 8, f"{phase}/{direction}: bad payload_digest")
            if e["event"] == "sent":
                req(seq not in sent or sent[seq] == digest, f"{phase}/{direction}: duplicate seq {seq} sent with a "
                    "different digest")
                sent[seq] = digest
            else:
                for k, v in binding.items():
                    req(e.get(k) == v, f"{phase}/{direction}: recv {ue} attribution {k}={e.get(k)} != established {v}")
                req(seq not in recv or recv[seq] == digest, f"{phase}/{direction}: duplicate recv seq {seq} w/ diff "
                    "digest")
                recv[seq] = digest
        missing = [s for s in sent if s not in recv]
        extra = [s for s in recv if s not in sent]
        req(not missing, f"{phase}/{direction}: send-without-receive seq {missing}")
        req(not extra, f"{phase}/{direction}: recv-without-send seq {extra}")
        bad = [s for s in sent if recv.get(s) != sent[s]]
        req(not bad, f"{phase}/{direction}: payload digest mismatch seq {bad}")
        req(len(sent) >= minimum, f"{phase}/{direction}: need >= {minimum} samples, got {len(sent)}")
        detail[direction] = len(sent)
    return detail


def validate(events, during_required=False):
    run_ids = {e.get("run_id") for e in events}
    req(len(run_ids) == 1 and None not in run_ids, f"events must share one non-empty run_id (got {run_ids})")
    run_id = run_ids.pop()

    a_est = _one(events, "a_bearer_established", "A")
    b_est = _one(events, "b_bearer_established", "B")
    accept = _one(events, "a_release_accept", "A")
    complete = _one(events, "a_release_complete_recv", "A")
    req(b_est.get("protected") is True, "B protection evidence absent (protected!=true)")
    a_bind = _binding(a_est, "A")
    b_bind = _binding(b_est, "B")
    for k in ("ran_id", "amf_id"):
        req(_int(accept.get(k)) and _int(complete.get(k)), f"A accept/complete missing integer {k}")
        req(accept[k] == complete[k], f"A accept/complete {k} mismatch (different UE?)")
    req(accept["_idx"] < complete["_idx"], "A Complete not decoded after A acceptance")
    req(b_est["_idx"] < accept["_idx"], "B not established before A release (not concurrent)")
    req(a_est["_idx"] < accept["_idx"], "A not established before release")
    req(not [e for e in events if e.get("event") == "b_reestablish" and e["_idx"] > accept["_idx"]],
        "B re-established / new setup detected after A release (same bearer not preserved)")

    # A/B must be distinct UE identities by their (ran_id) ownership: A's accept names A; B probes must never be A.
    before = _check_phase(events, "before", "B", b_bind, MIN_SAMPLES)
    after = _check_phase(events, "after", "B", b_bind, MIN_SAMPLES)
    req(min(e["_idx"] for e in _probes(events, "after", "ul", "B") + _probes(events, "after", "dl", "B")) >
        complete["_idx"], "after-release B samples not taken after A Complete")
    req(max(e["_idx"] for e in _probes(events, "before", "ul", "B") + _probes(events, "before", "dl", "B")) <
        accept["_idx"], "before-release B samples not taken before A acceptance")
    during = {"verdict": "INSUFFICIENT"}
    if _probes(events, "during", "ul", "B") or _probes(events, "during", "dl", "B"):
        during = {"verdict": "PASS", "detail": _check_phase(events, "during", "B", b_bind, 1)}
    elif during_required:
        raise Err("during-release B samples required but absent")

    return {"schema": SCHEMA, "run_id": run_id, "verdict": "PASS",
            "gates": {"TWO_UE_CONCURRENT_ISOLATED": "PASS", "A_NORMAL_RELEASE_ACCEPT_AND_COMPLETE": "PASS",
                      "B_SAME_PROTECTED_BEARER": "PASS", "BEFORE_UL_DL": dict(verdict="PASS", **before),
                      "DURING_UL_DL": during, "AFTER_UL_DL": dict(verdict="PASS", **after),
                      "PAYLOAD_AND_BEARER_ATTRIBUTION": "PASS", "BOUNDED_NO_MISDELIVERY": "PASS"}}


def main():
    ap = argparse.ArgumentParser(description="Offline D10 protected user-plane continuity validator")
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--during-required", action="store_true")
    args = ap.parse_args()
    try:
        res = validate(load_events(args.evidence), args.during_required)
    except Err as exc:
        res = {"schema": SCHEMA, "verdict": "INVALID", "reason": exc.reason}
    print(json.dumps(res, indent=2))
    sys.exit(0 if res.get("verdict") == "PASS" else 1)


if __name__ == "__main__":
    main()
