"""Reusable evidence tooling for hierarchical QoS acceptance.

The package is analysis- and lifecycle-only: it never starts a core network,
never contains subscriber identifiers, and is never linked into a simulator
binary. Live orchestration supplies explicit configuration.
"""
from . import acceptance, compare, envelope, evidence, lifecycle, subscriber, trace, traffic

__all__ = ["acceptance", "compare", "envelope", "evidence", "lifecycle", "subscriber", "trace", "traffic"]
