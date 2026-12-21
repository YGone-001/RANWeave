#!/usr/bin/env python3
"""Offline D06 validator (GTP configuration-transaction seam, D06A/D06B).

Recomputes from one run's raw evidence — the peer log (real setup->gate->Release->Complete markers), the gNB read-only
witness (setup_anchored / release_accept / rrc_ack / gtp_ack / release_complete / old_result_dropped) and the seam gate
files (reached-<point>, release-<point>) — using only the candidate's own code. It never trusts a stdout PASS.

D06A pass: gate reached-a exists (target DATA_TRANSACTION dequeued, not yet consumed), a real Release accepted, the
old ordinary result is consumed and dropped (old_result_dropped) after acceptance, both real cleanups precede exactly
one decoded Complete, and the peer saw no Setup Response / no second Complete.
D06B pass: gate reached-b exists (ordinary result produced, not yet enqueued), a real Release accepted, then the old
result is enqueued+consumed+dropped after acceptance, both ACKs precede exactly one Complete.
Invalid/missing/ambiguous evidence is INVALID (non-zero), never a business "true".
"""
import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "ngap-release-witness/4"
REACHED_RE = re.compile(r"NR-D06-REACHED point=([ab]) run_id=(\S+)")
SENT_RE = re.compile(r"NR-D06-RELEASE-SENT run_id=(\S+) point=([ab])")
COMPLETE_RE = re.compile(r"NR-D06-COMPLETE run_id=(\S+) point=([ab])")
AUDIT_RE = re.compile(r"NR-D06-AUDIT complete=(\d+) release-request=\d+ unexpected=(\d+)")


class Err(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def req(cond, reason):
    if not cond:
        raise Err(reason)


def load_events(path):
    p = Path(path)
    req(p.is_file(), "witness: missing file")
    out = []
    for i, line in enumerate(p.read_text().splitlines()):
        s = line.strip()
        if not s:
            continue
        try:
            ev = json.loads(s)
        except json.JSONDecodeError as exc:
            raise Err(f"witness line {i + 1}: bad JSON ({exc})")
        req(isinstance(ev, dict), f"witness line {i + 1}: not an object")
        req(ev.get("schema") == SCHEMA, f"witness line {i + 1}: unknown schema")
        ev["_idx"] = i
        out.append(ev)
    return out


def one(events, name):
    hits = [e for e in events if e.get("event") == name]
    req(len(hits) == 1, f"{name} must be exactly one (found {len(hits)})")
    return hits[0]


def validate(mode, gate_dir, witness_path, peer_text):
    req(mode in ("a", "b"), "mode must be a or b")
    point = mode
    lines = peer_text.splitlines()
    reached, sent, audit, complete = [], [], [], []
    for i, line in enumerate(lines):
        m = REACHED_RE.search(line)
        if m:
            reached.append((i, m))
        m = SENT_RE.search(line)
        if m:
            sent.append((i, m))
        m = COMPLETE_RE.search(line)
        if m:
            complete.append((i, m))
        m = AUDIT_RE.search(line)
        if m:
            audit.append((i, m))
    req(len(reached) == 1 and len(sent) == 1 and len(audit) == 1 and len(complete) == 1,
        f"peer D06 records not unique (reached={len(reached)} sent={len(sent)} audit={len(audit)} complete={len(complete)})")
    ri, rm = reached[0]
    si, sm = sent[0]
    ai, am = audit[0]
    ci, cm = complete[0]
    req(rm.group(1) == point and sm.group(2) == point and cm.group(2) == point, "peer point != mode")
    run_id = rm.group(2)
    req(sm.group(1) == run_id and cm.group(1) == run_id, "peer run_id mismatch")
    req(int(am.group(1)) == 1 and int(am.group(2)) == 0, "peer audit is not a single clean Complete")
    req(ri < si < ai and si < ci, "peer order reached<sent<audit/complete violated")
    gate = Path(gate_dir)
    req((gate / f"reached-{point}").is_file(), "gate reached file missing (batch not at the legal gate)")
    req((gate / f"release-{point}").is_file(), "gate release file missing")
    events = load_events(witness_path)
    anchor = one(events, "setup_anchored")
    accept = one(events, "release_accept")
    rrc = one(events, "rrc_ack")
    gtp = one(events, "gtp_ack")
    comp = one(events, "release_complete")
    drop = one(events, "old_result_dropped")
    req(len([e for e in events if e.get("event") == "release_complete"]) == 1, "must be exactly one Release Complete")
    for e in (anchor, accept, rrc, gtp, comp, drop):
        req(e.get("run_id") == run_id, "witness run_id != peer run_id")
    for f in ("assoc", "ran_id", "amf_id", "ctx_id"):
        req(accept.get(f) == anchor.get(f), f"anchor/accept owner mismatch on {f}")
    req(anchor["_idx"] < accept["_idx"], "setup anchor not before acceptance")
    req(accept["_idx"] < rrc["_idx"] and accept["_idx"] < gtp["_idx"], "acceptance not before both cleanups")
    req(comp["_idx"] > rrc["_idx"] and comp["_idx"] > gtp["_idx"], "Complete not after both cleanups")
    req(accept["_idx"] < drop["_idx"], "old result not consumed after acceptance (would be resurrection)")
    return {
        "schema": SCHEMA, "mode": mode, "run_id": run_id, "evidence_valid": True, "verdict": "PASS",
        "gate": {"reached": True, "release": True},
        "witness": {"setup_anchored": 1, "release_accept": 1, "rrc_ack": 1, "gtp_ack": 1,
                    "release_complete": 1, "old_result_dropped": 1},
        "peer": {"reached": True, "release_sent": True, "audit_complete": 1, "unexpected": 0},
        "order": {"accept_before_rrc": True, "accept_before_gtp": True,
                  "complete_after_acks": True, "old_result_after_accept": True},
    }


def main():
    ap = argparse.ArgumentParser(description="Offline D06 seam validator (D06A/D06B)")
    ap.add_argument("--mode", choices=["a", "b"], required=True)
    ap.add_argument("--gate-dir", required=True)
    ap.add_argument("--witness", required=True)
    ap.add_argument("--peer-log", required=True)
    a = ap.parse_args()
    try:
        peer = Path(a.peer_log).read_text() if Path(a.peer_log).is_file() else ""
        res = validate(a.mode, a.gate_dir, a.witness, peer)
    except Err as exc:
        res = {"schema": SCHEMA, "mode": a.mode, "evidence_valid": False, "verdict": "INVALID", "reason": exc.reason}
    print(json.dumps(res, indent=2))
    sys.exit(0 if res.get("verdict") == "PASS" else 1)


if __name__ == "__main__":
    main()