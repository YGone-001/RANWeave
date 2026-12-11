"""Rx (TS 29.214) test-AF adapter.

Builds standards-shaped Diameter Rx requests and parses answers. The socket
client performs the CER/CEA handshake then AAR/AAA and STR/STA. It is only ever
used by the test AF; it is never linked into the eNB, gNB or UE binaries.
"""
from __future__ import annotations

import secrets
import socket
from dataclasses import dataclass, field

from . import diameter as d

def _message_id(value: int | None) -> int:
    return secrets.randbits(32) if value is None else value


@dataclass
class Flow:
    """A single IPFilterRule media sub-component flow (TS 29.214 Flow-Description)."""

    direction: str          # "in" or "out"
    destination: str = ""   # remote address
    protocol: str = "17"    # IP protocol number as text (17=UDP, 6=TCP)
    destination_port: int = 0
    source: str = "0.0.0.0"
    source_port: int = 0
    rule: str = ""          # verbatim IPFilterRule; overrides the fields above

    def ip_filter_rule(self) -> str:
        """Render an RFC 6733 IPFilterRule (TS 29.214 Flow-Description)."""
        if self.rule:
            return self.rule
        if self.direction not in ("in", "out"):
            raise ValueError("direction must be 'in' or 'out'")
        rule = f"permit {self.direction} {self.protocol}"
        if self.source not in ("", "0.0.0.0"):
            rule += f" from {self.source}"
            if self.source_port:
                rule += f" {self.source_port}"
        rule += f" to {self.destination}"
        if self.destination_port:
            rule += f" {self.destination_port}"
        return rule


@dataclass
class MediaComponent:
    number: int
    media_type: int = d.MEDIA_TYPE_DATA
    qos_reference: str = ""
    flows: list[Flow] = field(default_factory=list)
    af_charging_id: str = "ranweave-test-af"
    max_bandwidth_ul: int = 0
    max_bandwidth_dl: int = 0
    min_bandwidth_ul: int = 0
    min_bandwidth_dl: int = 0

    def avps(self) -> bytes:
        vendor = d.THREEGPP_VENDOR
        children = [d.encode_uint32(d.MEDIA_COMPONENT_NUMBER, self.number, vendor=vendor),
                    d.encode_uint32(d.MEDIA_TYPE, self.media_type, vendor=vendor)]
        for code, value in ((d.MAX_REQUESTED_BANDWIDTH_UL, self.max_bandwidth_ul),
                            (d.MAX_REQUESTED_BANDWIDTH_DL, self.max_bandwidth_dl),
                            (d.MIN_REQUESTED_BANDWIDTH_UL, self.min_bandwidth_ul),
                            (d.MIN_REQUESTED_BANDWIDTH_DL, self.min_bandwidth_dl)):
            if value:
                children.append(d.encode_uint32(code, value, vendor=vendor))
        for index, flow in enumerate(self.flows, start=1):
            children.append(d.encode_grouped(
                d.MEDIA_SUB_COMPONENT,
                [d.encode_uint32(d.FLOW_NUMBER, index, vendor=vendor),
                 d.encode_utf8(d.FLOW_DESCRIPTION, flow.ip_filter_rule(), vendor=vendor)],
                vendor=vendor))
        return d.encode_grouped(d.MEDIA_COMPONENT_DESCRIPTION, children, vendor=vendor)


@dataclass
class RxRequest:
    session_id: str
    imsi: str
    ue_address: str
    af_application_id: str
    origin_host: str
    origin_realm: str
    destination_realm: str
    destination_host: str = ""
    media: list[MediaComponent] = field(default_factory=list)
    subscription_id_type: int = d.SUBSCRIPTION_ID_END_USER_IMSI
    hop_by_hop: int | None = None
    end_to_end: int | None = None

    def aar(self) -> bytes:
        avps = [
            d.encode_utf8(d.SESSION_ID, self.session_id),
            d.encode_utf8(d.ORIGIN_HOST, self.origin_host),
            d.encode_utf8(d.ORIGIN_REALM, self.origin_realm),
            d.encode_utf8(d.DESTINATION_REALM, self.destination_realm),
            d.encode_uint32(d.AUTH_APPLICATION_ID, d.RX_APPLICATION_ID),
            d.encode_utf8(d.AF_APPLICATION_ID, self.af_application_id, vendor=d.THREEGPP_VENDOR),
        ]
        if self.destination_host:
            avps.append(d.encode_utf8(d.DESTINATION_HOST, self.destination_host))
        avps.append(d.encode_grouped(d.SUBSCRIPTION_ID, [
            d.encode_uint32(d.SUBSCRIPTION_ID_TYPE, self.subscription_id_type),
            d.encode_utf8(d.SUBSCRIPTION_ID_DATA, self.imsi),
        ]))
        address_code = d.FRAMED_IPV6_PREFIX if ":" in self.ue_address else d.FRAMED_IP_ADDRESS
        avps.append(d.encode_address(address_code, self.ue_address))
        for component in self.media:
            avps.append(component.avps())
        return d.encode_message(d.CMD_AA, d.RX_APPLICATION_ID, avps, request=True,
                                hop_by_hop=_message_id(self.hop_by_hop),
                                end_to_end=_message_id(self.end_to_end))

    def str_message(self, cause: int = 1) -> bytes:
        avps = [
            d.encode_utf8(d.SESSION_ID, self.session_id),
            d.encode_utf8(d.ORIGIN_HOST, self.origin_host),
            d.encode_utf8(d.ORIGIN_REALM, self.origin_realm),
            d.encode_utf8(d.DESTINATION_REALM, self.destination_realm),
            d.encode_uint32(d.AUTH_APPLICATION_ID, d.RX_APPLICATION_ID),
            d.encode_uint32(d.TERMINATION_CAUSE, cause),
        ]
        return d.encode_message(d.CMD_SESSION_TERMINATION, d.RX_APPLICATION_ID, avps, request=True,
                                hop_by_hop=_message_id(self.hop_by_hop),
                                end_to_end=_message_id(self.end_to_end))


def parse_answer(message: d.Message) -> dict:
    """Return a normalized answer for AAA/STA: session id and result code."""
    if message.is_request:
        raise d.DiameterError("expected an answer, got a request")
    return {
        "command": message.command,
        "session_id": (message.find(d.SESSION_ID).text() if message.find(d.SESSION_ID) else None),
        "result_code": message.result_code(),
        "is_success": message.result_code() == d.RESULT_SUCCESS,
    }


class RxClient:
    """Blocking Diameter client for one Rx peer (test AF only)."""

    def __init__(self, request: RxRequest, peer: tuple[str, int], timeout: float = 5.0,
                 host_ip: str = "127.0.0.1"):
        self.request = request
        self.peer = peer
        self.timeout = timeout
        self.hop = 0
        self.host_ip = host_ip

    def _next(self) -> int:
        self.hop += 1
        return self.hop

    def _exchange(self, sock: socket.socket, wire: bytes) -> d.Message:
        sock.sendall(wire)
        return d.read_message(sock.makefile("rb"))

    def run(self) -> dict:
        """Open a connection, run CER/CEA, AAR/AAA, STR/STA and report outcomes."""
        outcome: dict = {"cer": None, "aa": None, "st": None}
        with socket.create_connection(self.peer, timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            cer = d.encode_message(d.CMD_CAPABILITIES, d.BASE_APPLICATION_ID, [
                d.encode_utf8(d.ORIGIN_HOST, self.request.origin_host),
                d.encode_utf8(d.ORIGIN_REALM, self.request.origin_realm),
                d.encode_host_ip(d.HOST_IP_ADDRESS, self.host_ip),
                d.encode_uint32(d.VENDOR_ID, 10415),
                d.encode_utf8(d.PRODUCT_NAME, "ranweave-test-af"),
                d.encode_uint32(d.ORIGIN_STATE_ID, 1),
            ], request=True, hop_by_hop=self._next(), end_to_end=self._next())
            outcome["cer"] = parse_answer(self._exchange(sock, cer))
            outcome["aa"] = parse_answer(self._exchange(sock, self.request.aar()))
            outcome["st"] = parse_answer(self._exchange(sock, self.request.str_message()))
        return outcome
