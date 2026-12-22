#!/usr/bin/env python3
"""Offline D10 validator self-test (negative controls D10-C3/C4). Pure synthesis; no network, no real run.

LEGAL passes. Each negative mutates ONE structured fact of a synthetic evidence copy and must fail closed:
send-without-receive, missing direction/phase, wrong UE/PSI/QFI/direction attribution, digest mismatch, duplicate
seq with different digest, cross-run mismatch, missing A accept/Complete, B re-establishment, absent protection
evidence, after-sample before Complete, and during-required-but-absent / during incomplete.
"""
import tempfile
from pathlib import Path

import nr_d10_validator as v

RUN = "d10-r1"
A_BIND = {"psi": 1, "qfi": 9, "drb": 1}
B_BIND = {"psi": 2, "qfi": 17, "drb": 2}


def ev(event, **kw):
    e = {"schema": v.SCHEMA, "run_id": RUN, "event": event}
    e.update(kw)
    return e


def probe(phase, direction, seq, kind, ue="B", bind=None):
    bind = B_BIND if bind is None else bind
    digest = f"{phase[0]}{direction}{seq:02d}".ljust(16, "0")
    return ev(kind, phase=phase, direction=direction, seq=seq, payload_digest=digest, ue=ue,
              layer="gtp_upf", **bind)


def build():
    e = [ev("a_bearer_established", ue="A", protected=True, **A_BIND),
         ev("b_bearer_established", ue="B", protected=True, **B_BIND)]
    for d in ("ul", "dl"):
        for s in range(v.MIN_SAMPLES):
            e += [probe("before", d, s, "sent"), probe("before", d, s, "recv")]
    e.append(ev("a_release_accept", ue="A", ran_id=1, amf_id=301))
    e.append(ev("a_release_complete_recv", ue="A", ran_id=1, amf_id=301))
    for d in ("ul", "dl"):
        for s in range(v.MIN_SAMPLES):
            e += [probe("after", d, s, "sent"), probe("after", d, s, "recv")]
    return e


def run_case(cases, name, expect, events=None, during_required=False):
    events = build() if events is None else events
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "ev.jsonl"
        p.write_text("\n".join(__import__("json").dumps(x) for x in events))
        try:
            res = v.validate(v.load_events(p), during_required)
            verdict, reason = res["verdict"], None
        except v.Err as exc:
            verdict, reason = "INVALID", exc.reason
    cases.append((name, verdict, reason, expect))


def main():
    cases = []
    run_case(cases, "LEGAL", "PASS")
    e = build();
    e += [ev("b_reestablish", ue="B")]  # appended AFTER accept -> forbidden
    run_case(cases, "B_REBUILD", "INVALID", e)
    run_case(cases, "NO_PROTECTION", "INVALID", [dict(x, protected=False) if x.get("event") == "b_bearer_established"
                                                 else x for x in build()])
    run_case(cases, "MISSING_ACCEPT", "INVALID", [x for x in build() if x.get("event") != "a_release_accept"])
    run_case(cases, "MISSING_COMPLETE", "INVALID", [x for x in build() if x.get("event") != "a_release_complete_recv"])
    # send without receive: drop one before/ul recv
    e = build()
    idx = next(i for i, x in enumerate(e) if x.get("event") == "recv" and x.get("phase") == "before"
               and x.get("direction") == "ul")
    run_case(cases, "SEND_WITHOUT_RECV", "INVALID", [x for i, x in enumerate(e) if i != idx])
    # missing whole DL direction in before
    run_case(cases, "MISSING_DL_BEFORE", "INVALID",
             [x for x in build() if not (x.get("phase") == "before" and x.get("direction") == "dl")])
    # wrong QFI attribution on a B recv
    e = build()
    for x in e:
        if x.get("event") == "recv" and x.get("phase") == "after" and x.get("direction") == "ul":
            x["qfi"] = 99
            break
    run_case(cases, "WRONG_QFI", "INVALID", e)
    # digest mismatch
    e = build()
    for x in e:
        if x.get("event") == "recv" and x.get("phase") == "before" and x.get("seq") == 1:
            x["payload_digest"] = "deadbeef"
            break
    run_case(cases, "DIGEST_MISMATCH", "INVALID", e)
    # duplicate seq different digest (extra sent)
    e = build()
    e.append(probe("before", "ul", 0, "sent"))  # same digest -> ok-ish; make different:
    e[-1]["payload_digest"] = "different"
    run_case(cases, "DUP_SEQ_DIFF", "INVALID", e)
    # cross-run
    e = build()
    e[3]["run_id"] = "other-run"
    run_case(cases, "CROSS_RUN", "INVALID", e)
    # after sample before Complete: move first after probe to just after accept
    e = build()
    first_after = next(i for i, x in enumerate(e) if x.get("phase") == "after")
    moved = e.pop(first_after)
    acc = next(i for i, x in enumerate(e) if x.get("event") == "a_release_accept")
    e.insert(acc + 1, moved)
    run_case(cases, "AFTER_BEFORE_COMPLETE", "INVALID", e)
    # during required but absent
    run_case(cases, "DURING_REQUIRED_ABSENT", "INVALID", during_required=True)
    # during present but incomplete (send without recv)
    e = build()
    acc = next(i for i, x in enumerate(e) if x.get("event") == "a_release_accept")
    e.insert(acc + 1, probe("during", "ul", 0, "sent"))
    run_case(cases, "DURING_INCOMPLETE", "INVALID", e)
    # legal with complete during window passes
    e = build()
    acc = next(i for i, x in enumerate(e) if x.get("event") == "a_release_accept")
    for d in ("ul", "dl"):
        e.insert(acc + 1, probe("during", d, 0, "sent"))
        e.insert(acc + 2, probe("during", d, 0, "recv"))
    run_case(cases, "LEGAL_WITH_DURING", "PASS", e)

    ok = True
    for name, verdict, reason, expect in cases:
        good = verdict == expect
        ok = ok and good
        print(f"{'ok ' if good else 'BAD'} {name}: verdict={verdict} expect={expect} reason={reason}")
    print(f"\n{len(cases)} cases, {'ALL OK' if ok else 'FAILURES'}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
