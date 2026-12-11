"""Minimal Diameter base/Rx codec used by the test AF.

Implements only the message and AVP framing needed for the Rx procedures the
test AF drives (CER/CEA, AAR/AAA, STR/STA, RAR/RAA). It is deliberately small
and dependency-free; it is reference-checked in the deterministic unit tests.
See RFC 6733 (base) and TS 29.214 (Rx).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

VERSION = 1
FLAG_REQUEST = 0x80
FLAG_PROXYABLE = 0x40
FLAG_ERROR = 0x20
FLAG_RETRANSMITTED = 0x10

CMD_CAPABILITIES = 257
CMD_ACCOUNTING = 271
CMD_ABORT_SESSION = 274
CMD_RE_AUTH = 258
CMD_AA = 265
CMD_SESSION_TERMINATION = 275
CMD_DEVICE_WATCHDOG = 280

BASE_APPLICATION_ID = 0
RX_APPLICATION_ID = 16777236
GX_APPLICATION_ID = 16777238
THREEGPP_VENDOR = 10415

# Diameter base AVPs (RFC 6733 section 4 / 7).
SESSION_ID = 263
RESULT_CODE = 268
ORIGIN_HOST = 264
ORIGIN_REALM = 296
DESTINATION_REALM = 283
DESTINATION_HOST = 293
AUTH_APPLICATION_ID = 258
ACCT_APPLICATION_ID = 259
VENDOR_SPECIFIC_APPLICATION_ID = 260
VENDOR_ID = 266
ORIGIN_STATE_ID = 278
PRODUCT_NAME = 269
HOST_IP_ADDRESS = 257
TERMINATION_CAUSE = 295
USER_NAME = 1
FRAMED_IP_ADDRESS = 8
FRAMED_IPV6_PREFIX = 97
SUBSCRIPTION_ID = 443
SUBSCRIPTION_ID_TYPE = 450
SUBSCRIPTION_ID_DATA = 444
SUBSCRIPTION_ID_END_USER_IMSI = 1
SUBSCRIPTION_ID_END_USER_SIP_URI = 2
SUBSCRIPTION_ID_END_USER_NAI = 3

# Rx AVPs (TS 29.214).
AF_APPLICATION_ID = 504
AF_CHARGING_IDENTIFIER = 505
FLOW_DESCRIPTION = 507
FLOW_NUMBER = 509
MEDIA_COMPONENT_DESCRIPTION = 517
MEDIA_COMPONENT_NUMBER = 518
MEDIA_SUB_COMPONENT = 519
MEDIA_TYPE = 520
FLOW_USAGE = 512
MAX_REQUESTED_BANDWIDTH_DL = 515
MAX_REQUESTED_BANDWIDTH_UL = 516
MIN_REQUESTED_BANDWIDTH_DL = 534
MIN_REQUESTED_BANDWIDTH_UL = 535
REQUIRED_ACCESS_INFO = 536
SPECIFIC_ACTION = 513
SPECIFIC_ACTION_CHRG = 0
SPECIFIC_ACTION_INDICATION = 1
SERVICE_INFO_STATUS = 527
RX_REQUESTED_ACTION = 546
# Subscription-Id-Type / Media-Type / Flow-Usage enum values.
MEDIA_TYPE_AUDIO = 0
MEDIA_TYPE_VIDEO = 1
MEDIA_TYPE_DATA = 2
MEDIA_TYPE_APPLICATION = 3

# AVPs that themselves carry AVPs (RFC 6733 grouped type).
GROUPED = {
    VENDOR_SPECIFIC_APPLICATION_ID: {VENDOR_ID, AUTH_APPLICATION_ID},
    SUBSCRIPTION_ID: {SUBSCRIPTION_ID_TYPE, SUBSCRIPTION_ID_DATA},
    MEDIA_SUB_COMPONENT: {FLOW_NUMBER, FLOW_DESCRIPTION, FLOW_USAGE},
    MEDIA_COMPONENT_DESCRIPTION: {
        MEDIA_COMPONENT_NUMBER, MEDIA_SUB_COMPONENT, MEDIA_TYPE, AF_APPLICATION_ID,
        REQUIRED_ACCESS_INFO, SPECIFIC_ACTION, AF_CHARGING_IDENTIFIER, SERVICE_INFO_STATUS,
    },
}

RESULT_SUCCESS = 2001


class DiameterError(ValueError):
    """Raised for malformed Diameter framing or AVP data."""


def _pad(data: bytes) -> bytes:
    return b"\x00" * ((4 - len(data) % 4) % 4)


def encode_avp(code: int, data: bytes, *, vendor: int | None = None,
               mandatory: bool = True) -> bytes:
    flags = 0
    if vendor is not None:
        flags |= 0x80
    if mandatory:
        flags |= 0x40
    if vendor is not None:
        payload = struct.pack("!I", vendor) + data
    else:
        payload = data
    length = 8 + len(payload)
    header = struct.pack("!I", code) + bytes([flags]) + length.to_bytes(3, "big")
    return header + payload + _pad(payload)


def encode_grouped(code: int, avps: list[bytes], *, vendor: int | None = None) -> bytes:
    return encode_avp(code, b"".join(avps), vendor=vendor)


def encode_uint32(code: int, value: int, *, vendor: int | None = None) -> bytes:
    return encode_avp(code, struct.pack("!I", value), vendor=vendor)


def encode_utf8(code: int, value: str, *, vendor: int | None = None) -> bytes:
    return encode_avp(code, value.encode(), vendor=vendor)


def encode_host_ip(code: int, address: str) -> bytes:
    """Encode a Diameter Address-type AVP (Host-IP-Address, AVP 257)."""
    import ipaddress

    ip = ipaddress.ip_address(address)
    family = b"\x00\x01" if ip.version == 4 else b"\x00\x02"
    return encode_avp(code, family + ip.packed)


def encode_address(code: int, address: str) -> bytes:
    """Encode an IPv4 (Framed-IP-Address) or IPv6 (Framed-IPv6-Prefix) AVP value."""
    import ipaddress

    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        return encode_avp(code, ip.packed)
    # RFC 3162 Framed-IPv6-Prefix: reserved(2), prefix-length(1), prefix(16).
    return encode_avp(code, b"\x00\x00\x80" + ip.packed)


@dataclass
class Avp:
    code: int
    flags: int
    data: bytes
    vendor: int | None = None
    children: list["Avp"] = field(default_factory=list)

    def uint32(self) -> int:
        if len(self.data) != 4:
            raise DiameterError(f"AVP {self.code} is not 32 bits")
        return struct.unpack("!I", self.data)[0]

    def text(self) -> str:
        return self.data.decode(errors="replace")


@dataclass
class Message:
    command: int
    application_id: int
    flags: int
    hop_by_hop: int
    end_to_end: int
    avps: list[Avp]

    @property
    def is_request(self) -> bool:
        return bool(self.flags & FLAG_REQUEST)

    def find(self, code: int) -> Avp | None:
        for avp in self.avps:
            if avp.code == code:
                return avp
        return None

    def find_all(self, code: int) -> list[Avp]:
        return [a for a in self.avps if a.code == code]

    def result_code(self) -> int | None:
        avp = self.find(RESULT_CODE)
        return avp.uint32() if avp else None


def _parse_avps(data: bytes, *, grouped: dict[int, set[int]] = GROUPED) -> list[Avp]:
    avps: list[Avp] = []
    offset = 0
    while offset < len(data):
        if offset + 8 > len(data):
            raise DiameterError("truncated AVP header")
        code = int.from_bytes(data[offset:offset + 4], "big")
        flags = data[offset + 4]
        length = int.from_bytes(data[offset + 5:offset + 8], "big")
        if length < 8 or offset + length > len(data):
            raise DiameterError("invalid AVP length")
        body = data[offset + 8:offset + length]
        vendor = None
        if flags & 0x80:
            if len(body) < 4:
                raise DiameterError("vendor flag without vendor id")
            vendor = struct.unpack("!I", body[:4])[0]
            body = body[4:]
        children = _parse_avps(body, grouped=grouped) if code in grouped else []
        avps.append(Avp(code=code, flags=flags, data=body, vendor=vendor, children=children))
        offset += length + ((4 - length % 4) % 4)
    return avps


def encode_message(command: int, application_id: int, avps: list[bytes], *,
                   request: bool, hop_by_hop: int = 0, end_to_end: int = 0,
                   error: bool = False) -> bytes:
    flags = (FLAG_REQUEST if request else 0) | (FLAG_PROXYABLE if request else 0)
    if error:
        flags |= FLAG_ERROR
    body = b"".join(avps)
    length = 20 + len(body)
    header = bytes([VERSION]) + length.to_bytes(3, "big") + bytes([flags])
    header += command.to_bytes(3, "big")
    header += struct.pack("!III", application_id, hop_by_hop, end_to_end)
    return header + body


def decode_message(data: bytes) -> Message:
    if len(data) < 20:
        raise DiameterError("truncated Diameter header")
    version = data[0]
    if version != VERSION:
        raise DiameterError(f"unsupported Diameter version {version}")
    length = int.from_bytes(data[1:4], "big")
    if length != len(data):
        raise DiameterError("Diameter length field disagrees with buffer")
    flags = data[4]
    command = int.from_bytes(data[5:8], "big")
    application_id, hop_by_hop, end_to_end = struct.unpack("!III", data[8:20])
    return Message(command=command, application_id=application_id, flags=flags,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end,
                   avps=_parse_avps(data[20:]))


def read_message(stream) -> Message:
    """Read exactly one Diameter message from a blocking binary stream."""
    header = stream.read(4)
    if len(header) != 4:
        raise DiameterError("connection closed before message header")
    length = int.from_bytes(header[1:4], "big")
    if length < 20:
        raise DiameterError("invalid Diameter message length")
    rest = b""
    while len(rest) < length - 4:
        chunk = stream.read(length - 4 - len(rest))
        if not chunk:
            raise DiameterError("connection closed mid-message")
        rest += chunk
    return decode_message(header + rest)
