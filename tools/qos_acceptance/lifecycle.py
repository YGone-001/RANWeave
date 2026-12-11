"""Reusable Rx and N5 AF-session lifecycles with guaranteed termination."""
from __future__ import annotations

import json
import queue
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tools.test_af import diameter as d
from tools.test_af import n5
from tools.test_af.rx import RxRequest


class RxPeer:
    """Listening Diameter peer for a PCRF that connects out (test AF only).

    The PCRF configuration opens the connection (``ConnectPeer``); this peer
    answers the CER, services DWR, and exposes synchronous AAR/STR exchanges.
    """

    def __init__(self, host: str, port: int, origin_host: str, origin_realm: str,
                 vendor_id: int = d.THREEGPP_VENDOR, timeout: float = 200.0):
        self.host = host
        self.port = port
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.vendor_id = vendor_id
        self.timeout = timeout
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, port))
        self.srv.listen(1)
        self.srv.settimeout(timeout)
        self.conn: socket.socket | None = None
        self.stream = None
        self._answers: queue.Queue = queue.Queue()
        self._send_lock = threading.Lock()
        self._ready = threading.Event()
        self._error: Exception | None = None
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "RxPeer":
        self._thread.start()
        return self

    def _serve(self) -> None:
        try:
            self.conn, _ = self.srv.accept()
            self.conn.settimeout(15)
            self.stream = self.conn.makefile("rb")
            cer = d.read_message(self.stream)
            if cer.command != d.CMD_CAPABILITIES or not cer.is_request:
                raise RuntimeError("expected peer CER")
            cea = d.encode_message(d.CMD_CAPABILITIES, d.BASE_APPLICATION_ID, [
                d.encode_utf8(d.ORIGIN_HOST, self.origin_host),
                d.encode_utf8(d.ORIGIN_REALM, self.origin_realm),
                d.encode_host_ip(d.HOST_IP_ADDRESS, "127.0.0.1"),
                d.encode_uint32(d.VENDOR_ID, self.vendor_id),
                d.encode_utf8(d.PRODUCT_NAME, "ranweave-test-af"),
                d.encode_uint32(d.RESULT_CODE, 2001),
                d.encode_grouped(d.VENDOR_SPECIFIC_APPLICATION_ID, [
                    d.encode_uint32(d.VENDOR_ID, self.vendor_id),
                    d.encode_uint32(d.AUTH_APPLICATION_ID, d.RX_APPLICATION_ID)]),
            ], request=False, hop_by_hop=cer.hop_by_hop, end_to_end=cer.end_to_end)
            self.conn.sendall(cea)
            # The handshake uses the accept timeout; the answer loop must not
            # die during a quiet gap between AF requests.
            self.conn.settimeout(None)
            self._ready.set()
            while True:
                message = d.read_message(self.stream)
                if message.command == d.CMD_ABORT_SESSION and message.is_request:
                    session = message.find(d.SESSION_ID)
                    asa = d.encode_message(d.CMD_ABORT_SESSION, d.RX_APPLICATION_ID, [
                        d.encode_utf8(d.SESSION_ID, session.text() if session else ""),
                        d.encode_utf8(d.ORIGIN_HOST, self.origin_host),
                        d.encode_utf8(d.ORIGIN_REALM, self.origin_realm),
                        d.encode_uint32(d.AUTH_APPLICATION_ID, d.RX_APPLICATION_ID),
                        d.encode_uint32(d.RESULT_CODE, 2001),
                    ], request=False, hop_by_hop=message.hop_by_hop, end_to_end=message.end_to_end)
                    with self._send_lock:
                        self.conn.sendall(asa)
                elif message.command == d.CMD_DEVICE_WATCHDOG and message.is_request:
                    dwa = d.encode_message(d.CMD_DEVICE_WATCHDOG, d.BASE_APPLICATION_ID, [
                        d.encode_utf8(d.ORIGIN_HOST, self.origin_host),
                        d.encode_utf8(d.ORIGIN_REALM, self.origin_realm),
                        d.encode_uint32(d.RESULT_CODE, 2001),
                        d.encode_uint32(d.ORIGIN_STATE_ID, 1),
                    ], request=False, hop_by_hop=message.hop_by_hop, end_to_end=message.end_to_end)
                    with self._send_lock:
                        self.conn.sendall(dwa)
                elif not message.is_request:
                    self._answers.put(message)
        except Exception as exc:  # noqa: BLE001 - surfaced through wait()
            self._error = exc
            self._ready.set()

    def wait(self) -> None:
        if not self._ready.wait(self.timeout):
            raise RuntimeError("PCRF peer did not connect")
        if self._error:
            raise self._error
        if self.conn is None:
            raise RuntimeError("no PCRF peer connection")

    def _exchange(self, payload: bytes, command: int) -> d.Message:
        with self._send_lock:
            self.conn.sendall(payload)
        while True:
            message = self._answers.get(timeout=15)
            if message.command == command:
                return message
            raise RuntimeError(f"unexpected Diameter answer {message.command}")

    def aar(self, request: RxRequest):
        request.destination_host = request.destination_host or ""
        return self._exchange(request.aar(), d.CMD_AA)

    def terminate(self, request: RxRequest):
        return self._exchange(request.str_message(), d.CMD_SESSION_TERMINATION)

    def close(self) -> None:
        try:
            if self.conn:
                self.conn.close()
        finally:
            self.srv.close()


class N5Lifecycle:
    """Create/update/delete one N5 AppSessionContext; delete on close."""

    def __init__(self, request: n5.N5Request, transport):
        self.client = n5.N5Client(request, transport)
        self.app_session_id: str | None = None
        self.history: list[dict] = []

    def create(self) -> dict:
        result = self.client.create()
        self.history.append({"op": "create", **result})
        if not result["ok"]:
            raise RuntimeError(f"N5 create rejected: {result['status']} {result['body']}")
        if not result["app_session_id"]:
            raise RuntimeError("N5 create returned no app session id")
        self.app_session_id = result["app_session_id"]
        return result

    def update(self, **kwargs) -> dict:
        if not self.app_session_id:
            raise RuntimeError("no active N5 session")
        result = self.client.update(self.app_session_id, **kwargs)
        self.history.append({"op": "update", **result})
        if not result["ok"]:
            raise RuntimeError(f"N5 update rejected: {result['status']} {result['body']}")
        return result

    def delete(self) -> dict:
        if not self.app_session_id:
            return {"ok": True, "status": 204, "deleted": False}
        result = self.client.delete(self.app_session_id)
        self.history.append({"op": "delete", **result})
        if not result["ok"]:
            raise RuntimeError(f"N5 delete rejected: {result['status']} {result['body']}")
        self.app_session_id = None
        return result

    def close(self) -> None:
        self.delete()


class NotificationSink:
    """Minimal N5 notification receiver bound to an ephemeral loopback port."""

    def __init__(self) -> None:
        self.records: list[dict] = []
        records = self.records

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                try:
                    records.append(json.loads(body) if body else {})
                except json.JSONDecodeError:
                    records.append({"raw": body.decode(errors="replace")})
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def uri(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/notify"

    def __enter__(self) -> "NotificationSink":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
