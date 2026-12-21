#!/usr/bin/env python3
"""Fail-closed D06 acceptance batch checker (D06A x3 + D06B x3).

Independently of any completion marker, enforces: exactly three A runs and three B runs, the fixed slots run-1/2/3 in
each, six unique run_ids, and every run re-validated by the SAME causal validator. Exit 0 only for the whole 3+3 pass.
"""
import argparse
import json
import sys
from pathlib import Path

import nr_d06_validator as v


def check_group(root, scenario, mode):
    group = root / scenario
    runs = sorted(group.glob("run-*")) if group.is_dir() else []
    problems = []
    if {d.name for d in runs} != {"run-1", "run-2", "run-3"}:
        problems.append(f"{scenario}: slots must be run-1/2/3, got {sorted(d.name for d in runs)}")
    results = []
    for run in runs:
        try:
            res = v.validate(mode, str(run))
            results.append({"run": run.name, "run_id": res.get("run_id"), "verdict": res["verdict"]})
        except v.Err as exc:
            results.append({"run": run.name, "run_id": None, "verdict": "INVALID", "reason": exc.reason})
    return runs, results, problems


def main():
    ap = argparse.ArgumentParser(description="Fail-closed D06 acceptance batch (3 A + 3 B)")
    ap.add_argument("--root-dir", default=".")
    args = ap.parse_args()
    root = Path(args.root_dir)
    a_runs, a_results, problems = check_group(root, "witness-d06-a", "a")
    b_runs, b_results, b_problems = check_group(root, "witness-d06-b", "b")
    problems += b_problems
    results = a_results + b_results
    if len(a_runs) != 3:
        problems.append(f"expected exactly 3 A runs, found {len(a_runs)}")
    if len(b_runs) != 3:
        problems.append(f"expected exactly 3 B runs, found {len(b_runs)}")
    run_ids = [r["run_id"] for r in results if r.get("run_id")]
    if len(run_ids) != len(set(run_ids)):
        problems.append("duplicate run_id across runs")
    if len([r for r in results if r["verdict"] == "PASS"]) != len(results):
        problems.append("not every run passed the shared causal validator")
    passed = not problems
    ledger = {"schema": v.RECORD_SCHEMA, "expected": {"a": 3, "b": 3},
              "found": {"a": len(a_runs), "b": len(b_runs)}, "run_ids": run_ids,
              "results": results, "problems": problems, "batch_verdict": "PASS" if passed else "FAIL"}
    print(json.dumps(ledger, indent=2))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
