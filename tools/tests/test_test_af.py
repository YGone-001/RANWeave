import json
import os
import socket
import socketserver
import struct
import sys
import threading
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.test_af import diameter as d
from tools.test_af import flows, n5
from tools.test_af.rx import Flow, MediaComponent as RxMedia, RxClient, RxRequest
from tools.test_af.rx_server import RxPeerListener
from tools.test_af.session import AfSessionManager


def sample_rx_request() -> RxRequest:
    flow = Flow(direction="out", destination="10.45.0.1", protocol="17", destination_port=42009)
    media = RxMedia(number=1, media_type=d.MEDIA_TYPE_DATA,
                    qos_reference="standard-data", flows=[flow])
    return RxRequest(session_id="ranweave-test-af;1001", imsi="460020000000007",
                     ue_address="10.45.0.33", af_application_id="ranweave-test-af",
                     origin_host="af.example.org", origin_realm="example.org",
                     destination_realm="example.org", media=[media])


class DiameterCodecTests(unittest.TestCase):
    def test_avp_roundtrip_and_padding(self):
        avp = d.encode_utf8(d.ORIGIN_HOST, "af.example.org")  # 14 bytes -> padded
        parsed = d._parse_avps(avp)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].code, d.ORIGIN_HOST)
        self.assertEqual(parsed[0].text(), "af.example.org")
        self.assertEqual(len(avp) % 4, 0)

    def test_grouped_avp_children(self):
        wire = d.encode_grouped(d.SUBSCRIPTION_ID, [
            d.encode_uint32(d.SUBSCRIPTION_ID_TYPE, d.SUBSCRIPTION_ID_END_USER_IMSI),
            d.encode_utf8(d.SUBSCRIPTION_ID_DATA, "460020000000007")])
        avp = d._parse_avps(wire)[0]
        self.assertEqual(avp.code, d.SUBSCRIPTION_ID)
        self.assertEqual([c.code for c in avp.children],
                         [d.SUBSCRIPTION_ID_TYPE, d.SUBSCRIPTION_ID_DATA])

    def test_message_roundtrip_request_flag(self):
        wire = d.encode_message(d.CMD_AA, d.RX_APPLICATION_ID, [d.encode_utf8(d.SESSION_ID, "x")],
                                request=True, hop_by_hop=9, end_to_end=7)
        msg = d.decode_message(wire)
        self.assertTrue(msg.is_request)
        self.assertEqual(msg.command, d.CMD_AA)
        self.assertEqual(msg.application_id, d.RX_APPLICATION_ID)
        self.assertEqual((msg.hop_by_hop, msg.end_to_end), (9, 7))

    def test_truncated_message_rejected(self):
        good = d.encode_message(d.CMD_AA, d.RX_APPLICATION_ID, [], request=True)
        with self.assertRaises(d.DiameterError):
            d.decode_message(good[:-1])


class RxRequestTests(unittest.TestCase):
    def test_aar_fields_and_flow_rule(self):
        msg = d.decode_message(sample_rx_request().aar())
        self.assertTrue(msg.is_request)
        self.assertEqual(msg.application_id, d.RX_APPLICATION_ID)
        self.assertEqual(msg.find(d.AUTH_APPLICATION_ID).uint32(), d.RX_APPLICATION_ID)
        self.assertEqual(msg.find(d.SESSION_ID).text(), "ranweave-test-af;1001")
        subscription = msg.find(d.SUBSCRIPTION_ID)
        data = next(c for c in subscription.children if c.code == d.SUBSCRIPTION_ID_DATA)
        self.assertEqual(data.text(), "460020000000007")
        af = msg.find(d.AF_APPLICATION_ID)
        self.assertEqual(af.vendor, d.THREEGPP_VENDOR)
        media = msg.find(d.MEDIA_COMPONENT_DESCRIPTION)
        self.assertEqual(media.vendor, d.THREEGPP_VENDOR)
        sub = next(c for c in media.children if c.code == d.MEDIA_SUB_COMPONENT)
        rule = next(c for c in sub.children if c.code == d.FLOW_DESCRIPTION)
        self.assertEqual(rule.text(), "permit out 17 to 10.45.0.1 42009")

    def test_str_termination_cause(self):
        msg = d.decode_message(sample_rx_request().str_message())
        self.assertEqual(msg.command, d.CMD_SESSION_TERMINATION)
        self.assertEqual(msg.find(d.TERMINATION_CAUSE).uint32(), 1)


class _MockDiameterHandler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            try:
                message = d.read_message(self.rfile)
            except d.DiameterError:
                return
            session = message.find(d.SESSION_ID)
            avps = [d.encode_utf8(d.ORIGIN_HOST, "pcrf.example.org"),
                    d.encode_utf8(d.ORIGIN_REALM, "example.org"),
                    d.encode_uint32(d.RESULT_CODE, d.RESULT_SUCCESS)]
            if session is not None:
                avps.append(d.encode_utf8(d.SESSION_ID, session.text()))
            answer = d.encode_message(message.command, message.application_id, avps,
                                      request=False, hop_by_hop=message.hop_by_hop,
                                      end_to_end=message.end_to_end)
            self.wfile.write(answer)
            self.wfile.flush()


class RxClientTests(unittest.TestCase):
    def test_cer_aar_str_handshake(self):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MockDiameterHandler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            peer = server.server_address
            outcome = RxClient(sample_rx_request(), peer, timeout=3).run()
        finally:
            server.shutdown()
            server.server_close()
        for step in ("cer", "aa", "st"):
            self.assertTrue(outcome[step]["is_success"], step)
        self.assertEqual(outcome["aa"]["session_id"], "ranweave-test-af;1001")


class N5Tests(unittest.TestCase):
    def request(self) -> n5.N5Request:
        media = n5.MediaComponent(med_comp_n=1, med_type="DATA", qos_reference="standard-data",
                                  flows=["permit out 17 to 10.45.0.1 42009"])
        return n5.N5Request(af_app_id="ranweave-test-af", dnn="cmnet",
                            notif_uri="http://127.0.0.1:9999/notify", ue_ipv4="10.45.0.33",
                            sst=1, media=[media])

    def test_create_body_shape(self):
        body = json.loads(self.request().create_body())
        asc = body["ascReqData"]
        self.assertEqual(asc["afAppId"], "ranweave-test-af")
        self.assertEqual(asc["dnn"], "cmnet")
        self.assertEqual(asc["ueIpv4"], "10.45.0.33")
        component = asc["medComponents"]["1"]
        self.assertEqual(component["qosReference"], "standard-data")
        # TS 29.514: flow descriptions live in medSubComps, not the component.
        self.assertEqual(component["medSubComps"]["1"]["fDescs"],
                         ["permit out 17 to 10.45.0.1 42009"])
        self.assertNotIn("fDescs", component)

    def test_update_and_delete_shapes(self):
        request = self.request()
        self.assertEqual(json.loads(request.update_body(flows=["permit out 17 to 10.45.0.1 42019"]))
                         ["ascReqData"]["medComponents"]["1"]["medSubComps"]["1"]["fDescs"],
                         ["permit out 17 to 10.45.0.1 42019"])

    def test_lifecycle_with_fake_transport(self):
        calls = []
        responses = [
            (201, {"location": "http://pcf/npcf-policyauthorization/v1/app-sessions/app-7"}, b""),
            (200, {}, b'{"appSessionId":"app-7"}'),
            (204, {}, b""),
        ]

        def transport(method, path, body, headers):
            calls.append({"method": method, "path": path, "body": body})
            return responses[len(calls) - 1]

        client = n5.N5Client(self.request(), transport)
        created = client.create()
        self.assertTrue(created["ok"])
        self.assertEqual(created["app_session_id"], "app-7")
        updated = client.update("app-7", qos_reference="low-latency",
                                flows=["permit out 17 to 10.45.0.1 42019"])
        self.assertTrue(updated["ok"])
        removed = client.delete("app-7")
        self.assertTrue(removed["ok"])
        self.assertEqual([c["method"] for c in calls], ["POST", "PATCH", "POST"])
        self.assertTrue(calls[1]["path"].endswith("/app-7"))
        self.assertTrue(calls[2]["path"].endswith("/app-7/delete"))
        self.assertEqual(json.loads(calls[1]["body"])["ascReqData"]["medComponents"]["1"]["qosReference"],
                         "low-latency")

    def test_notification_parse(self):
        note = n5.parse_notification(json.dumps(
            {"ascRespData": {"evsNotif": {"terminationNotif": True}}}).encode())
        self.assertIn("events", note)

    def test_rejects_malformed_response_body(self):
        parsed = n5.parse_response(400, {}, b"not-json")
        self.assertFalse(parsed["ok"])
        self.assertIn("raw", parsed["body"])


class SessionManagerTests(unittest.TestCase):
    def test_lifecycle_and_duplicate(self):
        manager = AfSessionManager()
        manager.open(session_id="s1", rat="nr", subscriber="460020000000400", dnn="cmnet")
        manager.install("s1", "app-1")
        self.assertEqual([s.session_id for s in manager.active()], ["s1"])
        manager.remove("s1")
        self.assertEqual(manager.active(), [])
        self.assertIn('"state": "removed"', manager.evidence())
        with self.assertRaises(ValueError):
            manager.open(session_id="s1", rat="nr", subscriber="x", dnn="cmnet")


class CliTests(unittest.TestCase):
    def test_encode_rx_is_decodable(self):
        from tools.test_af import __main__ as cli
        wire = cli.rx_encoder(cli.argparse.Namespace(
            session_id="cli;1", imsi="460020000000007", ue_address="10.45.0.1",
            af_app_id="ranweave-test-af", origin_host="af.example.org",
            origin_realm="example.org", realm="example.org", destination="10.45.0.1",
            direction="out", protocol="17", port=42009, qos_reference="standard-data"))
        message = d.decode_message(wire)
        self.assertEqual(message.find(d.SESSION_ID).text(), "cli;1")

    def test_encode_n5_is_json(self):
        from tools.test_af import __main__ as cli
        wire = cli.n5_encoder(cli.argparse.Namespace(
            direction="out", protocol="17", destination="10.45.0.1", port=42009,
            qos_reference="standard-data", af_app_id="ranweave-test-af", dnn="cmnet",
            notif_uri="http://127.0.0.1:9999/notify", ue_address="10.45.0.1"))
        self.assertIn("ascReqData", json.loads(wire))


class ProductionIsolationTests(unittest.TestCase):
    def test_no_production_reference(self):
        offenders = []
        for root, _, files in os.walk(os.path.join(REPO_ROOT, "src")):
            for name in files:
                path = os.path.join(root, name)
                try:
                    with open(path, "r", errors="ignore") as handle:
                        if "test_af" in handle.read():
                            offenders.append(path)
                except OSError:
                    continue
        self.assertEqual(offenders, [])

    def test_not_a_build_target(self):
        with open(os.path.join(REPO_ROOT, "CMakeLists.txt"), errors="ignore") as handle:
            self.assertNotIn("test_af", handle.read())


class _SilentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        import time
        time.sleep(2)


def _lte_config(port: int, allow: list[str] | None = None) -> dict:
    return {
        "mode": "live", "lab": True, "rat": "lte",
        "peer": {"host": "127.0.0.1", "port": port},
        "allow_peers": allow if allow is not None else [f"127.0.0.1:{port}"],
        "origin_host": "af.example.org", "origin_realm": "example.org",
        "destination_realm": "example.org", "af_application_id": "ranweave-test-af",
        "session_id": "ranweave-test-af;op1", "imsi": "460020000000007",
        "ue_address": "10.45.0.33", "destination": "10.45.0.1", "port": 42009,
        "qos_reference": "standard-data", "subscriber_label": "lte-designated", "timeout": 3.0,
    }


def _nr_config(base_url: str, allow: list[str] | None = None) -> dict:
    return {
        "mode": "live", "lab": True, "rat": "nr", "base_url": base_url,
        "allow_peers": allow if allow is not None else [base_url],
        "af_app_id": "ranweave-test-af", "dnn": "cmnet",
        "notif_uri": "http://127.0.0.1:9999/notify", "ue_ipv4": "10.45.0.33",
        "flow": "permit out 17 to 10.45.0.1 42009", "qos_reference": "standard-data",
        "update_qos_reference": "low-latency", "subscriber_label": "nr-designated",
        "session_id": "nr-op", "timeout": 3.0,
    }


class OperationalConfigTests(unittest.TestCase):
    def test_rejects_non_live_or_non_lab(self):
        from tools.test_af import operational
        base = _lte_config(3868)
        for mutate in ({"mode": "offline"}, {"lab": False}):
            data = dict(base); data.update(mutate)
            with self.assertRaises(operational.OperationalConfigError):
                operational.validate_config(data)

    def test_rejects_unlisted_peer_and_missing_fields(self):
        from tools.test_af import operational
        with self.assertRaises(operational.OperationalConfigError):
            operational.validate_config(_lte_config(3868, allow=["10.0.0.1:3868"]))
        broken = _lte_config(3868); broken.pop("imsi")
        with self.assertRaises(operational.OperationalConfigError):
            operational.validate_config(broken)

    def test_nr_requires_allowlisted_endpoint(self):
        from tools.test_af import operational
        with self.assertRaises(operational.OperationalConfigError):
            operational.validate_config(_nr_config("http://127.0.0.1:7777", allow=["10.0.0.9"]))


class OperationalRxTests(unittest.TestCase):
    def test_rx_lifecycle_success_and_cleanup(self):
        from tools.test_af import operational
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MockDiameterHandler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            result = operational.run_rx(_lte_config(server.server_address[1]))
        finally:
            server.shutdown(); server.server_close()
        self.assertTrue(result["success"])
        self.assertEqual(result["outcome"]["aa"]["session_id"], "ranweave-test-af;op1")
        state = result["sessions"]["ranweave-test-af;op1"]
        self.assertEqual(state["state"], "removed")

    def test_rx_timeout_is_bounded(self):
        from tools.test_af import operational
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SilentHandler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = _lte_config(server.server_address[1]); config["timeout"] = 0.5
        try:
            with self.assertRaises(OSError):
                operational.run_rx(config)
        finally:
            server.shutdown(); server.server_close()


class _RecordingTransport:
    def __init__(self, responses):
        self.calls = []
        self.responses = responses

    def __call__(self, method, path, body, headers):
        self.calls.append({"method": method, "path": path, "body": body})
        return self.responses[len(self.calls) - 1]


class OperationalN5Tests(unittest.TestCase):
    def test_n5_lifecycle_with_update(self):
        from tools.test_af import operational
        transport = _RecordingTransport([
            (201, {"location": "http://pcf/x/app-sessions/app-9"}, b""),
            (200, {}, b'{"appSessionId":"app-9"}'),
            (204, {}, b""),
        ])
        result = operational.run_n5(_nr_config("http://127.0.0.1:7777"), transport=transport)
        self.assertEqual([step["ok"] for step in result["steps"]], [True, True])
        self.assertTrue(result["delete"]["ok"])
        self.assertEqual([c["method"] for c in transport.calls], ["POST", "PATCH", "POST"])
        self.assertTrue(transport.calls[2]["path"].endswith("/delete"))

    def test_n5_delete_runs_when_update_fails(self):
        from tools.test_af import operational
        transport = _RecordingTransport([
            (201, {"location": "http://pcf/x/app-sessions/app-9"}, b""),
            (400, {}, b"{}"),
            (204, {}, b""),
        ])
        with self.assertRaises(operational.OperationalError):
            operational.run_n5(_nr_config("http://127.0.0.1:7777"), transport=transport)
        self.assertEqual([c["method"] for c in transport.calls], ["POST", "PATCH", "POST"])
        self.assertTrue(transport.calls[2]["path"].endswith("/delete"))

    def test_n5_create_failure_skips_delete(self):
        from tools.test_af import operational
        transport = _RecordingTransport([(403, {}, b"{}")])
        with self.assertRaises(operational.OperationalError):
            operational.run_n5(_nr_config("http://127.0.0.1:7777"), transport=transport)
        self.assertEqual([c["method"] for c in transport.calls], ["POST"])


class NotificationSinkTests(unittest.TestCase):
    def test_records_notification_body(self):
        import urllib.request
        from tools.test_af import operational
        sink = operational.NotificationSink()
        try:
            host, port = sink.address
            req = urllib.request.Request(f"http://{host}:{port}/notify",
                                         data=json.dumps({"ascRespData": {}}).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=3).read()
            records = sink.records()
        finally:
            sink.stop()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["path"], "/notify")


class CliOperationalTests(unittest.TestCase):
    def test_cli_requires_enable_live(self):
        from tools.test_af import __main__ as cli
        with self.assertRaises(SystemExit):
            cli.main(["run-rx", "--config", "/nonexistent.json"])
        with self.assertRaises(SystemExit):
            cli.main(["run-n5", "--config", "/nonexistent.json"])


class RxPeerListenerTests(unittest.TestCase):
    def test_listener_cea_watchdog_and_lifecycle(self):
        listener = RxPeerListener("127.0.0.1", 0, "ranweave-test-af.example.org", "example.org", accept_timeout=5, io_timeout=5)
        port = listener.srv.getsockname()[1]
        errors = []

        def pcrf():
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                s.settimeout(5)
                f = s.makefile("rb")
                cer = d.encode_message(d.CMD_CAPABILITIES, d.BASE_APPLICATION_ID, [
                    d.encode_utf8(d.ORIGIN_HOST, "pcrf.example.org"),
                    d.encode_utf8(d.ORIGIN_REALM, "example.org"),
                    d.encode_host_ip(d.HOST_IP_ADDRESS, "127.0.0.1"),
                    d.encode_uint32(d.VENDOR_ID, d.THREEGPP_VENDOR),
                    d.encode_utf8(d.PRODUCT_NAME, "mock-pcrf")], request=True, hop_by_hop=1, end_to_end=1)
                s.sendall(cer)
                cea = d.read_message(f)
                assert cea.result_code() == d.RESULT_SUCCESS, cea.result_code()
                aar = d.read_message(f)
                assert aar.command == d.CMD_AA and aar.is_request
                sid = aar.find(d.SESSION_ID).text()
                s.sendall(d.encode_message(d.CMD_DEVICE_WATCHDOG, d.BASE_APPLICATION_ID, [
                    d.encode_utf8(d.ORIGIN_HOST, "pcrf.example.org"),
                    d.encode_utf8(d.ORIGIN_REALM, "example.org")], request=True, hop_by_hop=7, end_to_end=7))
                dwa = d.read_message(f)
                assert dwa.command == d.CMD_DEVICE_WATCHDOG and not dwa.is_request
                s.sendall(d.encode_message(d.CMD_AA, d.RX_APPLICATION_ID, [
                    d.encode_utf8(d.SESSION_ID, sid), d.encode_uint32(d.RESULT_CODE, d.RESULT_SUCCESS)],
                    request=False, hop_by_hop=aar.hop_by_hop, end_to_end=aar.end_to_end))
                st = d.read_message(f)
                assert st.command == d.CMD_SESSION_TERMINATION and st.is_request
                s.sendall(d.encode_message(d.CMD_SESSION_TERMINATION, d.RX_APPLICATION_ID, [
                    d.encode_utf8(d.SESSION_ID, sid), d.encode_uint32(d.RESULT_CODE, d.RESULT_SUCCESS)],
                    request=False, hop_by_hop=st.hop_by_hop, end_to_end=st.end_to_end))
                s.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threading.Thread(target=pcrf, daemon=True).start()
        listener.accept()
        request = sample_rx_request()
        self.assertEqual(listener.aar(request).result_code(), d.RESULT_SUCCESS)
        self.assertEqual(listener.terminate(request).result_code(), d.RESULT_SUCCESS)
        listener.close()
        self.assertEqual(errors, [])

    def test_listener_reports_real_failure(self):
        listener = RxPeerListener("127.0.0.1", 0, "ranweave-test-af.example.org", "example.org", accept_timeout=5, io_timeout=5)
        port = listener.srv.getsockname()[1]

        def pcrf():
            s = socket.create_connection(("127.0.0.1", port), timeout=5); s.settimeout(5); f = s.makefile("rb")
            s.sendall(d.encode_message(d.CMD_CAPABILITIES, d.BASE_APPLICATION_ID, [
                d.encode_utf8(d.ORIGIN_HOST, "pcrf.example.org"),
                d.encode_utf8(d.ORIGIN_REALM, "example.org"),
                d.encode_host_ip(d.HOST_IP_ADDRESS, "127.0.0.1"),
                d.encode_uint32(d.VENDOR_ID, d.THREEGPP_VENDOR),
                d.encode_utf8(d.PRODUCT_NAME, "mock-pcrf")], request=True, hop_by_hop=1, end_to_end=1))
            d.read_message(f)
            aar = d.read_message(f)
            s.sendall(d.encode_message(d.CMD_AA, d.RX_APPLICATION_ID, [
                d.encode_utf8(d.SESSION_ID, aar.find(d.SESSION_ID).text()),
                d.encode_uint32(d.RESULT_CODE, 5001)], request=False))
            s.close()

        threading.Thread(target=pcrf, daemon=True).start()
        listener.accept()
        self.assertEqual(listener.aar(sample_rx_request()).result_code(), 5001)
        listener.close()


class FlowDirectionTests(unittest.TestCase):
    """Regression for the confirmed TS 29.214 direction defect."""

    def test_uplink_is_in_and_downlink_is_out(self):
        up = flows.uplink("10.0.0.2", "10.45.0.1", 42009)
        down = flows.downlink("10.0.0.2", "10.45.0.1", 42009)
        self.assertEqual(up.ip_filter_rule(), "permit in 17 from 10.0.0.2 to 10.45.0.1 42009")
        self.assertEqual(down.ip_filter_rule(), "permit out 17 from 10.45.0.1 42009 to 10.0.0.2")
        self.assertTrue(flows.is_uplink(up))
        self.assertTrue(flows.is_downlink(down))
        self.assertFalse(flows.is_uplink(down))

    def test_media_flows_pair(self):
        pair = flows.media_flows("10.0.0.2", "10.45.0.1", 42009)
        self.assertEqual([flows.is_uplink(f) for f in pair], [True, False])
        self.assertIn("permit in", pair[0].ip_filter_rule())
        self.assertIn("permit out", pair[1].ip_filter_rule())

    def test_reversed_direction_is_regression(self):
        # The previous defect: uplink written as "permit out ... from ue to server".
        wrong = Flow("out", rule="permit out 17 from 10.0.0.2 to 10.45.0.1 42009")
        self.assertFalse(flows.is_uplink(wrong))
        self.assertNotEqual(wrong.ip_filter_rule(), flows.uplink("10.0.0.2", "10.45.0.1", 42009).ip_filter_rule())

    def test_server_port_required(self):
        with self.assertRaises(ValueError):
            flows.uplink("10.0.0.2", "10.45.0.1", 0)
        with self.assertRaises(ValueError):
            flows.downlink("10.0.0.2", "10.45.0.1", -1)

    def test_flows_nest_under_med_sub_comps(self):
        media = n5.MediaComponent(med_comp_n=1, med_type="DATA",
                                  flows=[f.ip_filter_rule() for f in flows.media_flows("10.0.0.2", "10.45.0.1", 42009)])
        request = n5.N5Request(af_app_id="ranweave-test-af", dnn="cmnet",
                                notif_uri="http://127.0.0.1:1/notify", ue_ipv4="10.0.0.2", media=[media])
        body = json.loads(request.create_body())["ascReqData"]["medComponents"]["1"]
        self.assertEqual(body["medSubComps"]["1"]["fDescs"],
                         ["permit in 17 from 10.0.0.2 to 10.45.0.1 42009",
                          "permit out 17 from 10.45.0.1 42009 to 10.0.0.2"])


if __name__ == "__main__":
    unittest.main()
