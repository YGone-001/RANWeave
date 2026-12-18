#!/usr/bin/env python3
"""Fail-closed acceptance-batch checker for the NR NGAP pending-release witness (schema v3).

Enforces the batch contract independently of any completion-marker grep: exactly 3 positive runs and 1 negative run,
four unique run_ids, each run's manifest mode agrees with its directory, every required file present, and every run
re-validated by the SAME validator. Output is a structured ledger; exit 0 only when the whole fixed 3+1 batch passes.
"""
import argparse
import json
import sys
from pathlib import Path

import nr_pending_release_witness as v

REQUIRED = ("manifest.json", "ngap-witness.jsonl", "peer.log")


def check_run(run_dir, mode):
    for name in REQUIRED:
        if not (run_dir / name).is_file():
            return {"run": run_dir.name, "verdict": "INVALID", "reason": f"missing {name}"}
    try:
        man = v.load_manifest(run_dir / "manifest.json")
        if man["mode"] != mode:
            return {"run": run_dir.name, "verdict": "INVALID", "reason": f"manifest mode {man['mode']} != dir {mode}"}
        if man.get("slot") != run_dir.name:
            return {"run": run_dir.name, "verdict": "INVALID", "reason": f"manifest slot {man.get('slot')} != dir {run_dir.name}"}
        if man.get("case") != v.EXPECTED_CASE[mode]:
            return {"run": run_dir.name, "verdict": "INVALID", "reason": "manifest case is not the canonical scenario"}
        events = v.load_witness(run_dir / "ngap-witness.jsonl")
        res = v.validate(mode, man, events, (run_dir / "peer.log").read_text())
        return {"run": run_dir.name, "run_id": man["run_id"], "mode": mode, "verdict": res["verdict"],
                "target_pending": res["target_pending"], "case_ok": res["case_ok"], "reason": res.get("reason")}
    except v.EvidenceError as exc:
        return {"run": run_dir.name, "verdict": "INVALID", "reason": exc.reason}


def main():
    ap = argparse.ArgumentParser(description="Fail-closed NR witness acceptance batch (3 positive + 1 negative)")
    ap.add_argument("--root-dir", default=".", help="directory containing witness-pos/ and witness-neg/")
    args = ap.parse_args()
    root = Path(args.root_dir)
    pos_dir, neg_dir = root / "witness-pos", root / "witness-neg"
    pos = sorted(pos_dir.glob("run-*")) if pos_dir.is_dir() else []
    neg = sorted(neg_dir.glob("run-*")) if neg_dir.is_dir() else []
    problems = []
    if len(pos) != 3:
        problems.append(f"expected exactly 3 positive runs, found {len(pos)}")
    if len(neg) != 1:
        problems.append(f"expected exactly 1 negative run, found {len(neg)}")
    if {d.name for d in pos} != {"run-1", "run-2", "run-3"}:
        problems.append(f"positive slots must be run-1/2/3, got {sorted(d.name for d in pos)}")
    if {d.name for d in neg} != {"run-1"}:
        problems.append(f"negative slot must be run-1, got {sorted(d.name for d in neg)}")
    results = [check_run(d, "positive") for d in pos] + [check_run(d, "negative") for d in neg]
    run_ids = [r["run_id"] for r in results if r.get("run_id")]
    if len(run_ids) != len(set(run_ids)):
        problems.append("duplicate run_id across runs")
    if len([r for r in results if r["verdict"] == "PASS"]) != len(results):
        problems.append("not every run passed the shared validator")
    passed = not problems
    ledger = {"schema": v.SCHEMA, "expected": {"positive": 3, "negative": 1},
              "found": {"positive": len(pos), "negative": len(neg)},
              "run_ids": run_ids, "results": results, "problems": problems,
              "batch_verdict": "PASS" if passed else "FAIL"}
    print(json.dumps(ledger, indent=2))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
