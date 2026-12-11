"""Token-bucket rate envelope reconciliation for acceptance runs.

The simulator's limiter stores credit in bit-microseconds
(``credit_bits_us``): a bucket of ``burst`` bytes holds
``burst * 8_000_000`` units, refills by ``elapsed_us * rate_bps`` and admits a
packet when ``bytes * 8_000_000 <= credit``. This module reproduces that model
so a run's own decisions (not another run's window) define its envelope.
"""
from __future__ import annotations

from dataclasses import dataclass

BITS_US_PER_BYTE = 8_000_000


@dataclass(frozen=True)
class Policy:
    rate_bps: int
    burst_bytes: int
    initial_bytes: int

    def __post_init__(self) -> None:
        if self.rate_bps < 0 or self.burst_bytes < 0 or self.initial_bytes < 0:
            raise ValueError("policy values must be non-negative")
        if self.initial_bytes > self.burst_bytes:
            raise ValueError("initial credit exceeds burst")
        if self.rate_bps and not self.burst_bytes:
            raise ValueError("finite rate requires a non-zero burst")

    @classmethod
    def one_second(cls, rate_bps: int, max_packet_bytes: int = 0) -> "Policy":
        """Mirror ``qos::Policy::OneSecond``."""
        if rate_bps < 0 or max_packet_bytes < 0:
            raise ValueError("negative rate or packet size")
        if rate_bps == 0:
            return cls(0, 0, 0)
        burst = max((rate_bps + 7) // 8, max_packet_bytes)
        return cls(rate_bps, burst, rate_bps // 8)

    @property
    def capacity(self) -> int:
        return self.burst_bytes * BITS_US_PER_BYTE


class TokenBucket:
    def __init__(self, policy: Policy, now_us: int = 0):
        self.policy = policy
        self.credit = policy.initial_bytes * BITS_US_PER_BYTE
        self.last = now_us

    def refill(self, now_us: int) -> None:
        if now_us <= self.last:
            return
        if self.policy.rate_bps and self.policy.burst_bytes:
            room = self.policy.capacity - self.credit
            added = (now_us - self.last) * self.policy.rate_bps
            self.credit += min(room, added)
        self.last = now_us

    def admit(self, nbytes: int, now_us: int) -> bool:
        self.refill(now_us)
        if self.policy.rate_bps == 0 and self.policy.burst_bytes == 0:
            return True
        if nbytes * BITS_US_PER_BYTE <= self.credit:
            self.credit -= nbytes * BITS_US_PER_BYTE
            return True
        return False

    @property
    def credit_bytes(self) -> float:
        return self.credit / BITS_US_PER_BYTE


@dataclass(frozen=True)
class Decision:
    now_us: int
    nbytes: int
    admitted: bool
    credit_before: int = 0
    credit_after_refill: int = 0
    credit_after: int = 0


def envelope_bytes(policy: Policy, start_us: int, end_us: int, start_credit_bytes: float) -> float:
    """Maximum deliverable bytes in ``[start_us, end_us]`` from a known start.

    Admission never exceeds the credit present at ``start_us`` plus the refill
    added over the window. Starting from the run's own observed credit avoids
    reusing another run's window or assuming a full bucket.
    """
    if end_us < start_us:
        raise ValueError("end precedes start")
    added = policy.rate_bps * (end_us - start_us) / 8 / 1_000_000
    return start_credit_bytes + added


def reconcile(decisions: list[Decision], delivered_bytes: int, policy: Policy) -> dict:
    """Reconcile admitted bytes and delivered bytes against the run envelope.

    ``delivered_bytes`` is measured independently (for example from the N3 or
    S1-U capture). The envelope uses the first decision's observed refill
    credit and the last decision's timestamp, so only this run's window counts.
    """
    if not decisions:
        raise ValueError("no decisions")
    admitted = [d for d in decisions if d.admitted]
    rejected = [d for d in decisions if not d.admitted]
    admitted_bytes = sum(d.nbytes for d in admitted)
    rejected_bytes = sum(d.nbytes for d in rejected)
    first, last = decisions[0], decisions[-1]
    envelope = envelope_bytes(policy, first.now_us, last.now_us,
                              first.credit_after_refill / BITS_US_PER_BYTE)
    excess = delivered_bytes - envelope
    return {
        "decisions": len(decisions),
        "admitted_packets": len(admitted),
        "rejected_packets": len(rejected),
        "admitted_bytes": admitted_bytes,
        "rejected_bytes": rejected_bytes,
        "delivered_bytes": delivered_bytes,
        "envelope_bytes": round(envelope, 1),
        "excess_bytes": round(excess, 1),
        "window_us": last.now_us - first.now_us,
        "within_envelope": excess <= 0,
        "rate_bps": policy.rate_bps,
        "burst_bytes": policy.burst_bytes,
        "initial_bytes": policy.initial_bytes,
    }


def reconcile_window(decisions: list[Decision], start_us: int, end_us: int, policy: Policy) -> dict:
    """Reconcile one direction over this run's own decision window."""
    window = [d for d in decisions if start_us <= d.now_us <= end_us]
    if not window:
        raise ValueError("no decisions in window")
    return reconcile(window, sum(d.nbytes for d in window if d.admitted), policy)


def theoretical_burst(rate_bps: int, max_packet_bytes: int = 0) -> int:
    return Policy.one_second(rate_bps, max_packet_bytes).burst_bytes
