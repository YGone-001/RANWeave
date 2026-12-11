"""Canonical TS 29.214 Flow-Description construction for the test AF.

Direction is relative to the IP-CAN/UE: ``in`` is uplink (UE -> AF/server) and
``out`` is downlink (AF/server -> UE). Writing this backwards makes the core
compile the server port as a UE-local port, so the flow never matches. Use
these helpers instead of hand-writing flow strings.
"""
from __future__ import annotations

from .rx import Flow


def uplink(ue: str, server: str, port: int, protocol: str = "17",
           ue_port: int | None = None) -> Flow:
    """Uplink IPFilterRule: ``permit in <proto> from <ue> [port] to <server> <port>``."""
    if port <= 0:
        raise ValueError("server port must be positive")
    rule = f"permit in {protocol} from {ue}"
    if ue_port:
        rule += f" {ue_port}"
    rule += f" to {server} {port}"
    return Flow("in", rule=rule)


def downlink(ue: str, server: str, port: int, protocol: str = "17") -> Flow:
    """Downlink IPFilterRule: ``permit out <proto> from <server> <port> to <ue>``."""
    if port <= 0:
        raise ValueError("server port must be positive")
    return Flow("out", rule=f"permit out {protocol} from {server} {port} to {ue}")


def media_flows(ue: str, server: str, port: int, protocol: str = "17") -> list[Flow]:
    """The pair of flows for one bidirectional application port."""
    return [uplink(ue, server, port, protocol), downlink(ue, server, port, protocol)]


def is_uplink(flow: Flow) -> bool:
    rule = flow.ip_filter_rule()
    return rule.startswith("permit in ")


def is_downlink(flow: Flow) -> bool:
    rule = flow.ip_filter_rule()
    return rule.startswith("permit out ")
