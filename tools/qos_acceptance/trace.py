"""Parse and summarise the opt-in ``QOSDEC`` admission trace.

Production instances print these lines only when ``RANWEAVE_QOS_TRACE`` is
set; every other run must stay silent. The parser is deliberately strict about
the field set so a format change cannot silently skew evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_LINE = re.compile(
    r"^QOSDEC tag=(?P<tag>\S+) bucket=(?P<bucket>-?\d+) now=(?P<now>\d+) "
    r"bytes=(?P<bytes>\d+) rate=(?P<rate>\d+) burst=(?P<burst>\d+) "
    r"cb=(?P<cb>\d+) car=(?P<car>\d+) ca=(?P<ca>\d+) "
    r"admitted=(?P<admitted>[01]) admission=(?P<admission>[012])$"
)

ADMISSIONS = {0: "accepted", 1: "first-limit", 2: "second-limit"}


@dataclass(frozen=True)
class Decision:
    tag: str
    bucket: int
    now_us: int
    nbytes: int
    rate_bps: int
    burst_bytes: int
    credit_before: int
    credit_after_refill: int
    credit_after: int
    admitted: bool
    admission: str


def parse_line(line: str) -> Decision | None:
    match = _LINE.match(line.strip())
    if not match:
        return None
    fields = match.groupdict()
    admitted = fields["admitted"] == "1"
    admission = ADMISSIONS[int(fields["admission"])]
    if admitted != (admission == "accepted"):
        raise ValueError(f"inconsistent admission fields: {line.strip()}")
    return Decision(
        tag=fields["tag"], bucket=int(fields["bucket"]), now_us=int(fields["now"]),
        nbytes=int(fields["bytes"]), rate_bps=int(fields["rate"]),
        burst_bytes=int(fields["burst"]), credit_before=int(fields["cb"]),
        credit_after_refill=int(fields["car"]), credit_after=int(fields["ca"]),
        admitted=admitted, admission=admission,
    )


def parse_text(text: str) -> list[Decision]:
    return [d for d in (parse_line(line) for line in text.splitlines()) if d]


def parse_file(path) -> list[Decision]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_text(handle.read())


def summarize(decisions: list[Decision]) -> dict:
    if not decisions:
        return {"decisions": 0, "groups": {}}
    groups: dict[str, dict] = {}
    for d in decisions:
        key = f"{d.tag}/bucket{d.bucket}"
        group = groups.setdefault(key, {
            "tag": d.tag, "bucket": d.bucket, "rates": set(), "bursts": set(),
            "offered_packets": 0, "offered_bytes": 0, "admitted_packets": 0,
            "admitted_bytes": 0, "rejected_packets": 0, "rejected_bytes": 0,
            "first_us": d.now_us, "last_us": d.now_us,
        })
        group["rates"].add(d.rate_bps)
        group["bursts"].add(d.burst_bytes)
        group["offered_packets"] += 1
        group["offered_bytes"] += d.nbytes
        bucket = "admitted" if d.admitted else "rejected"
        group[f"{bucket}_packets"] += 1
        group[f"{bucket}_bytes"] += d.nbytes
        group["first_us"] = min(group["first_us"], d.now_us)
        group["last_us"] = max(group["last_us"], d.now_us)
    for group in groups.values():
        group["rates"] = sorted(group["rates"])
        group["bursts"] = sorted(group["bursts"])
        group["window_us"] = group["last_us"] - group["first_us"]
    return {
        "decisions": len(decisions),
        "first_us": min(d.now_us for d in decisions),
        "last_us": max(d.now_us for d in decisions),
        "groups": groups,
    }


def require_disabled(text: str) -> None:
    """Raise when a run that must not diagnose produced trace output."""
    if any(parse_line(line) for line in text.splitlines()):
        raise ValueError("QOSDEC output present while tracing is expected to be off")


_BUCKET = re.compile(
    r"owner=(?P<owner>[\w-]+).*?(?:ebi=(?P<ebi>\d+))?\s*(?P<direction>ul|dl)\s+"
    r"policy=(?P<kind>\w+) rate=(?P<rate>\d+) burst=(?P<burst>\d+) generation=(?P<generation>\d+) "
    r"offered=(?P<offered_packets>\d+)/(?P<offered_bytes>\d+) "
    r"admitted=(?P<admitted_packets>\d+)/(?P<admitted_bytes>\d+) "
    r"rate-rejected=(?P<rejected_packets>\d+)/(?P<rejected_bytes>\d+) "
    r"forwarded=(?P<forwarded_packets>\d+)/(?P<forwarded_bytes>\d+) "
    r"forwarding-failed=(?P<failed_packets>\d+)/(?P<failed_bytes>\d+)"
)


def parse_bucket_summaries(text: str) -> list[dict]:
    """Parse the LTE eNB ``owner=mbr``/``owner=ue-ambr`` summary lines."""
    result = []
    for line in text.splitlines():
        if "policy=" not in line:
            continue
        match = _BUCKET.search(line)
        if not match:
            continue
        row = match.groupdict()
        for key in ("ebi", "rate", "burst", "generation"):
            if row[key] is not None:
                row[key] = int(row[key])
        for prefix in ("offered", "admitted", "rejected", "forwarded", "failed"):
            row[f"{prefix}_packets"] = int(row[f"{prefix}_packets"])
            row[f"{prefix}_bytes"] = int(row[f"{prefix}_bytes"])
        result.append(row)
    return result
