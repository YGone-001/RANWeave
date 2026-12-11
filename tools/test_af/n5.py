"""N5 (TS 29.514 Npcf_PolicyAuthorization) test-AF adapter.

Builds standards-shaped AppSessionContext payloads and drives the create /
update / delete lifecycle. A transport callback keeps the request shape
independently testable (see tools/tests/test_test_af.py) while the default
transport issues a real HTTP/2 request with curl.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field

APP_SESSION_PATH = "/npcf-policyauthorization/v1/app-sessions"


@dataclass
class MediaComponent:
    med_comp_n: int
    med_type: str = "DATA"          # AUDIO | VIDEO | DATA | APPLICATION
    qos_reference: str = ""
    flows: list[str] = field(default_factory=list)


@dataclass
class N5Request:
    af_app_id: str
    dnn: str
    notif_uri: str
    ue_ipv4: str = ""
    ue_ipv6: str = ""
    sst: int = 1
    media: list[MediaComponent] = field(default_factory=list)
    supp_feat: str = "1"

    def med_components(self) -> dict:
        result = {}
        for component in self.media:
            entry = {"medCompN": component.med_comp_n, "medType": component.med_type}
            if component.qos_reference:
                entry["qosReference"] = component.qos_reference
            if component.flows:
                # TS 29.514 MediaComponent.medSubComps: flows live in a
                # MediaSubComponent, not at the component level.
                entry["medSubComps"] = {"1": {"fNum": 1, "fDescs": list(component.flows)}}
            result[str(component.med_comp_n)] = entry
        return result

    def asc_req_data(self) -> dict:
        data: dict = {
            "afAppId": self.af_app_id,
            "dnn": self.dnn,
            "notifUri": self.notif_uri,
            "suppFeat": self.supp_feat,
            "sliceInfo": {"sst": self.sst},
        }
        if self.ue_ipv4:
            data["ueIpv4"] = self.ue_ipv4
        if self.ue_ipv6:
            data["ueIpv6"] = self.ue_ipv6
        if self.media:
            data["medComponents"] = self.med_components()
        return data

    def create_body(self) -> bytes:
        return json.dumps({"ascReqData": self.asc_req_data()}, sort_keys=True).encode()

    def update_body(self, *, qos_reference: str = "", flows: list[str] | None = None) -> bytes:
        med = {"medCompN": self.media[0].med_comp_n if self.media else 0}
        if qos_reference:
            med["qosReference"] = qos_reference
        if flows is not None:
            med["medSubComps"] = {"1": {"fNum": 1, "fDescs": list(flows)}}
        return json.dumps({"ascReqData": {"medComponents": {str(med["medCompN"]): med}}},
                          sort_keys=True).encode()


def parse_response(status: int, headers: dict[str, str], body: bytes) -> dict:
    payload = {}
    if body:
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            payload = {"raw": body.decode(errors="replace")}
    location = headers.get("location") or headers.get("Location") or ""
    app_session_id = payload.get("appSessionId") or location.rstrip("/").rsplit("/", 1)[-1]
    return {
        "status": status,
        "ok": 200 <= status < 300,
        "app_session_id": app_session_id or None,
        "location": location or None,
        "body": payload,
    }


def parse_notification(body: bytes) -> dict:
    """Normalize an N5 event notification (evsNotif/ascRespData)."""
    payload = json.loads(body)
    notification = {"raw": payload}
    asc = payload.get("ascRespData") or {}
    events = payload.get("evsNotif") or asc.get("evsNotif") or {}
    if events:
        notification["events"] = events
    return notification


def curl_transport(base_url: str, timeout: float = 5.0):
    """Return a transport that issues real HTTP/2 requests (live use only)."""

    def send(method: str, path: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, dict, bytes]:
        cmd = ["curl", "-sS", "--http2-prior-knowledge", "--max-time", str(timeout),
               "-X", method, "-D", "-", "-o", "-", base_url + path]
        for key, value in headers.items():
            cmd += ["-H", f"{key}: {value}"]
        if body is not None:
            cmd += ["--data-binary", "@-"]
        proc = subprocess.run(cmd, input=body, capture_output=True)
        if proc.returncode != 0:
            raise RuntimeError(f"curl failed: {proc.stderr.decode(errors='replace').strip()}")
        header_blob, _, payload = proc.stdout.partition(b"\r\n\r\n")
        status = 0
        hdrs: dict[str, str] = {}
        for line in header_blob.decode(errors="replace").split("\r\n"):
            if line.startswith("HTTP/"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            elif ":" in line:
                key, value = line.split(":", 1)
                hdrs[key.strip().lower()] = value.strip()
        return status, hdrs, payload

    return send


class N5Client:
    def __init__(self, request: N5Request, transport):
        self.request = request
        self.transport = transport
        self.headers = {"Content-Type": "application/json", "Accept": "application/json"}

    def create(self) -> dict:
        status, headers, body = self.transport("POST", APP_SESSION_PATH, self.request.create_body(), self.headers)
        return parse_response(status, headers, body)

    def update(self, app_session_id: str, **kwargs) -> dict:
        path = f"{APP_SESSION_PATH}/{app_session_id}"
        status, headers, body = self.transport("PATCH", path, self.request.update_body(**kwargs), self.headers)
        return parse_response(status, headers, body)

    def delete(self, app_session_id: str) -> dict:
        # TS 29.514 terminates an AF session with POST .../{id}/delete.
        path = f"{APP_SESSION_PATH}/{app_session_id}/delete"
        status, headers, body = self.transport("POST", path, None, self.headers)
        return parse_response(status, headers, body)
