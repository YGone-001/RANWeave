"""Explicitly-enabled operational runners for the Test AF.

Live execution is off by default. A run requires ``--enable-live`` plus a local
JSON configuration whose ``mode`` is ``live``, ``lab`` is ``true`` and whose peer
is in an explicit allowlist. This keeps the AF restricted to the approved
laboratory configuration and never runs implicitly. It is still a test tool and
is never linked into the production eNB, gNB or UE binaries.
"""
from __future__ import annotations

import json
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import diameter as d
from .n5 import MediaComponent as N5Media, N5Client, N5Request, curl_transport
from .rx import Flow, MediaComponent as RxMedia, RxClient, RxRequest
from .session import AfSessionManager


class OperationalConfigError(ValueError):
    """Raised when an operational request is not explicitly authorized."""


class OperationalError(RuntimeError):
    """Raised when a live AF step returns a non-success result."""


def _require(data: dict, keys: tuple[str, ...], where: str) -> None:
    missing = [key for key in keys if not data.get(key)]
    if missing:
        raise OperationalConfigError(f"{where} missing {', '.join(missing)}")


def validate_config(data: dict) -> None:
    if data.get("mode") != "live":
        raise OperationalConfigError("mode must be 'live'")
    if data.get("lab") is not True:
        raise OperationalConfigError("lab must be true")
    rat = data.get("rat")
    allow = list(data.get("allow_peers") or [])
    if rat == "lte":
        peer = data.get("peer") or {}
        key = f"{peer.get('host')}:{peer.get('port')}"
        if key not in allow:
            raise OperationalConfigError(f"LTE peer {key} is not allowlisted")
        _require(data, ("origin_host", "origin_realm", "destination_realm",
                        "af_application_id", "session_id", "imsi", "ue_address"), "lte")
    elif rat == "nr":
        base = data.get("base_url", "")
        host = urllib.parse.urlparse(base).hostname or ""
        if base not in allow and host not in allow:
            raise OperationalConfigError(f"NR endpoint {base} is not allowlisted")
        _require(data, ("af_app_id", "dnn", "notif_uri"), "nr")
    else:
        raise OperationalConfigError("rat must be 'lte' or 'nr'")


def build_rx_request(data: dict) -> RxRequest:
    flow = Flow(direction=data.get("direction", "out"),
                destination=data.get("destination", ""),
                protocol=str(data.get("protocol", "17")),
                destination_port=int(data.get("port", 0)))
    media = RxMedia(number=1, media_type=d.MEDIA_TYPE_DATA,
                    qos_reference=data.get("qos_reference", ""), flows=[flow])
    return RxRequest(session_id=data["session_id"], imsi=data["imsi"],
                     ue_address=data["ue_address"],
                     af_application_id=data["af_application_id"],
                     origin_host=data["origin_host"], origin_realm=data["origin_realm"],
                     destination_realm=data["destination_realm"],
                     destination_host=data.get("destination_host", ""), media=[media])


def build_n5_request(data: dict) -> N5Request:
    media = N5Media(med_comp_n=int(data.get("med_comp_n", 1)),
                    med_type=data.get("med_type", "DATA"),
                    qos_reference=data.get("qos_reference", ""),
                    flows=[data["flow"]] if data.get("flow") else [])
    return N5Request(af_app_id=data["af_app_id"], dnn=data["dnn"],
                     notif_uri=data["notif_uri"], ue_ipv4=data.get("ue_ipv4", ""),
                     ue_ipv6=data.get("ue_ipv6", ""), sst=int(data.get("sst", 1)),
                     media=[media])


def run_rx(data: dict, *, client_factory=None) -> dict:
    validate_config(data)
    request = build_rx_request(data)
    manager = AfSessionManager()
    manager.open(session_id=request.session_id, rat="lte",
                 subscriber=data.get("subscriber_label", ""), dnn=data.get("dnn", "cmnet"))
    try:
        factory = client_factory or RxClient
        client = factory(request, (data["peer"]["host"], int(data["peer"]["port"])),
                         timeout=float(data.get("timeout", 5.0)))
        outcome = client.run()
        if outcome["aa"]["is_success"]:
            manager.install(request.session_id, outcome["aa"]["session_id"] or request.session_id)
    finally:
        state = manager.sessions.get(request.session_id)
        if state is not None and state.state != "removed":
            manager.remove(request.session_id)
    return {"rat": "lte", "success": all(step["is_success"] for step in outcome.values()),
            "outcome": outcome, "sessions": json.loads(manager.evidence())}


def run_n5(data: dict, *, transport=None, sink: "NotificationSink | None" = None) -> dict:
    validate_config(data)
    request = build_n5_request(data)
    manager = AfSessionManager()
    label = data.get("session_id") or f"{request.af_app_id};{request.dnn}"
    manager.open(session_id=label, rat="nr",
                 subscriber=data.get("subscriber_label", ""), dnn=request.dnn)
    send = transport or curl_transport(data["base_url"], float(data.get("timeout", 5.0)))
    client = N5Client(request, send)
    result: dict = {"rat": "nr", "steps": [], "notifications": []}
    created = None
    try:
        created_resp = client.create()
        result["steps"].append(created_resp)
        if not created_resp["ok"] or not created_resp["app_session_id"]:
            raise OperationalError("N5 create was not accepted")
        created = created_resp["app_session_id"]
        manager.install(label, created)
        update_qos = data.get("update_qos_reference", "")
        update_flow = data.get("update_flow")
        if update_qos or update_flow is not None:
            updated = client.update(created, qos_reference=update_qos,
                                    flows=[update_flow] if update_flow is not None else None)
            result["steps"].append(updated)
            if not updated["ok"]:
                raise OperationalError("N5 update was not accepted")
        result["sessions"] = json.loads(manager.evidence())
        return result
    finally:
        if created:
            result["delete"] = client.delete(created)
        state = manager.sessions.get(label)
        if state is not None and state.state != "removed":
            manager.remove(label)
        if sink is not None:
            result["notifications"] = sink.records()
        result["sessions"] = json.loads(manager.evidence())


class NotificationSink:
    """Loopback N5 notification receiver for operational (lab) runs."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        records: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 (http.server API)
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                records.append({"path": self.path, "body": body.decode(errors="replace")})
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):  # silence the test sink
                pass

        self._server = ThreadingHTTPServer((host, port), Handler)
        self._records = records
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def address(self) -> tuple[str, int]:
        return self._server.server_address

    def records(self) -> list[dict]:
        return list(self._records)

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def load_config(path: str | Path) -> dict:
    return json.loads(Path(path).read_text())
