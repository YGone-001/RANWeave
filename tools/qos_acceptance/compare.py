"""Matched isolated/real comparison for the same bounded scenario."""
from __future__ import annotations


def matched_rates(real_bps: float, isolated_bps: float, *, relative: float = 0.05,
                  absolute_bps: float = 2_000) -> dict:
    """Compare two delivered rates with an explicit dual tolerance."""
    if real_bps < 0 or isolated_bps < 0:
        raise ValueError("rates must be non-negative")
    delta = real_bps - isolated_bps
    allowed = max(absolute_bps, relative * max(real_bps, isolated_bps))
    return {
        "real_bps": round(real_bps, 1),
        "isolated_bps": round(isolated_bps, 1),
        "delta_bps": round(delta, 1),
        "allowed_bps": round(allowed, 1),
        "matched": abs(delta) <= allowed,
        "relative_tolerance": relative,
        "absolute_tolerance_bps": absolute_bps,
    }


def comparison_table(pairs: dict[str, dict]) -> dict:
    return {name: matched_rates(entry["real_bps"], entry["isolated_bps"],
                                relative=entry.get("relative", 0.05),
                                absolute_bps=entry.get("absolute_bps", 2_000))
            for name, entry in pairs.items()}
