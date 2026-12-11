"""Listening Rx peer for the test AF (PCRF connects to the AF).

The deployed PCRF uses active peers (`ConnectTo`) toward the AF, like the
P-CSCF Rx listener. This class accepts that connection, answers the peer's CER
with CEA (Vendor-Id 10415 and the Rx application), and then drives AAR/STR while
answering device watchdogs. It never fabricates a success: callers inspect the
actual Result-Code.
"""
from __future__ import annotations

import socket

from . import diameter as d


class RxPeerListener:
    def __init__(self, host: str, port: int, identity: str, realm: str,
                 host_ip: str = "127.0.0.1", accept_timeout: float = 60.0,
                 io_timeout: float = 15.0):
        self.identity = identity
        self.realm = realm
        self.host_ip = host_ip
        self.io_timeout = io_timeout
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, port))
        self.srv.listen(1)
        self.srv.settimeout(accept_timeout)
        self.conn = None
        self.stream = None

    def accept(self) -> d.Message:
        self.conn, _ = self.srv.accept()
        self.conn.settimeout(self.io_timeout)
        self.stream = self.conn.makefile("rb")
        cer = d.read_message(self.stream)
        if cer.command != d.CMD_CAPABILITIES or not cer.is_request:
            raise d.DiameterError("expected peer CER")
        cea = d.encode_message(d.CMD_CAPABILITIES, d.BASE_APPLICATION_ID, [
            d.encode_utf8(d.ORIGIN_HOST, self.identity),
            d.encode_utf8(d.ORIGIN_REALM, self.realm),
            d.encode_host_ip(d.HOST_IP_ADDRESS, self.host_ip),
            d.encode_uint32(d.VENDOR_ID, d.THREEGPP_VENDOR),
            d.encode_utf8(d.PRODUCT_NAME, "ranweave-test-af"),
            d.encode_uint32(d.RESULT_CODE, d.RESULT_SUCCESS),
            d.encode_grouped(d.VENDOR_SPECIFIC_APPLICATION_ID, [
                d.encode_uint32(d.VENDOR_ID, d.THREEGPP_VENDOR),
                d.encode_uint32(d.AUTH_APPLICATION_ID, d.RX_APPLICATION_ID)]),
        ], request=False, hop_by_hop=cer.hop_by_hop, end_to_end=cer.end_to_end)
        self.conn.sendall(cea)
        return cer

    def _watchdog(self, msg: d.Message) -> None:
        dwa = d.encode_message(d.CMD_DEVICE_WATCHDOG, d.BASE_APPLICATION_ID, [
            d.encode_utf8(d.ORIGIN_HOST, self.identity),
            d.encode_utf8(d.ORIGIN_REALM, self.realm),
            d.encode_uint32(d.RESULT_CODE, d.RESULT_SUCCESS),
        ], request=False, hop_by_hop=msg.hop_by_hop, end_to_end=msg.end_to_end)
        self.conn.sendall(dwa)

    def _read_answer(self, command: int) -> d.Message:
        while True:
            msg = d.read_message(self.stream)
            if msg.command == d.CMD_DEVICE_WATCHDOG and msg.is_request:
                self._watchdog(msg)
                continue
            if msg.command == command and not msg.is_request:
                return msg

    def aar(self, request) -> d.Message:
        self.conn.sendall(request.aar())
        return self._read_answer(d.CMD_AA)

    def terminate(self, request) -> d.Message:
        self.conn.sendall(request.str_message())
        return self._read_answer(d.CMD_SESSION_TERMINATION)

    def close(self) -> None:
        try:
            if self.conn:
                self.conn.close()
        finally:
            self.srv.close()
