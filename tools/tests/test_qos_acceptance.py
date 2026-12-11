import json
import math
import os
import tempfile
import unittest
from pathlib import Path

from tools.qos_acceptance import compare, envelope, evidence, lifecycle, subscriber, trace, traffic
from tools.test_af import n5


class EnvelopeTest(unittest.TestCase):
    def test_one_second_matches_cpp_policy(self):
        policy = envelope.Policy.one_second(64_000, 0)
        self.assertEqual(policy.burst_bytes, 8_000)
        self.assertEqual(policy.initial_bytes, 8_000)
        self.assertEqual(envelope.Policy.one_second(64_000, 9_000).burst_bytes, 9_000)
        self.assertEqual(envelope.Policy.one_second(0, 0), envelope.Policy(0, 0, 0))

    def test_refill_is_capped_at_burst(self):
        policy = envelope.Policy(64_000, 8_000, 0)
        bucket = envelope.TokenBucket(policy)
        bucket.refill(10_000_000)  # 10 s would add 80 kB
        self.assertEqual(bucket.credit, policy.capacity)

    def test_admission_needs_whole_byte_credit(self):
        policy = envelope.Policy(64_000, 8_000, 0)
        bucket = envelope.TokenBucket(policy)
        bucket.refill(1_000_000)  # exactly 8000 bytes
        self.assertTrue(bucket.admit(8_000, 1_000_000))
        self.assertFalse(bucket.admit(1, 1_000_000))

    def test_envelope_uses_run_own_window(self):
        policy = envelope.Policy(64_000, 8_000, 0)
        start_credit = 4_000 * envelope.BITS_US_PER_BYTE
        allowed = envelope.envelope_bytes(policy, 0, 1_000_000, 4_000)
        self.assertAlmostEqual(allowed, 4_000 + 8_000)

    def test_reconcile_within_and_outside(self):
        policy = envelope.Policy(64_000, 8_000, 0)
        decisions = [
            envelope.Decision(0, 400, True, 0, 8_000 * envelope.BITS_US_PER_BYTE, 7_600 * envelope.BITS_US_PER_BYTE),
            envelope.Decision(1_000_000, 400, True),
            envelope.Decision(1_100_000, 400, False),
        ]
        inside = envelope.reconcile(decisions, 800, policy)
        self.assertTrue(inside["within_envelope"])
        self.assertEqual(inside["admitted_bytes"], 800)
        self.assertEqual(inside["rejected_bytes"], 400)
        outside = envelope.reconcile(decisions, 100_000, policy)
        self.assertFalse(outside["within_envelope"])
        self.assertGreater(outside["excess_bytes"], 0)


class EnvelopeWindowTest(unittest.TestCase):
    def test_window_filters_by_this_run(self):
        policy = envelope.Policy(64_000, 8_000, 0)
        decisions = [envelope.Decision(0, 400, True, 0, 8_000 * envelope.BITS_US_PER_BYTE,
                                       7_600 * envelope.BITS_US_PER_BYTE),
                     envelope.Decision(1_000, 400, True),
                     envelope.Decision(2_000_000, 400, True)]
        result = envelope.reconcile_window(decisions[:2], 0, 1_500, policy)
        self.assertEqual(result["decisions"], 2)
        self.assertEqual(result["admitted_bytes"], 800)
        with self.assertRaises(ValueError):
            envelope.reconcile_window(decisions, 5_000_000, 6_000_000, policy)


class TraceTest(unittest.TestCase):
    VALID = ("QOSDEC tag=ul bucket=0 now=1000 bytes=400 rate=64000 burst=8000 "
             "cb=8000000000 car=8000000000 ca=4800000000 admitted=1 admission=0")

    def test_parse_valid_line(self):
        decision = trace.parse_line(self.VALID)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.tag, "ul")
        self.assertEqual(decision.bucket, 0)
        self.assertEqual(decision.nbytes, 400)
        self.assertTrue(decision.admitted)
        self.assertEqual(decision.admission, "accepted")

    def test_rejected_admission_number(self):
        line = self.VALID.replace("admitted=1 admission=0", "admitted=0 admission=2")
        decision = trace.parse_line(line)
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.admission, "second-limit")

    def test_inconsistent_admission_rejected(self):
        line = self.VALID.replace("admitted=1 admission=0", "admitted=0 admission=0")
        with self.assertRaises(ValueError):
            trace.parse_line(line)

    def test_require_disabled(self):
        trace.require_disabled("ordinary log line\n")
        with self.assertRaises(ValueError):
            trace.require_disabled(self.VALID)

    def test_summarize_groups(self):
        lines = "\n".join([
            self.VALID,
            self.VALID.replace("now=1000", "now=2000").replace("admitted=1 admission=0", "admitted=0 admission=1"),
            self.VALID.replace("tag=ul", "tag=dl").replace("now=1500", "now=1500"),
        ])
        summary = trace.summarize(trace.parse_text(lines))
        self.assertEqual(summary["decisions"], 3)
        self.assertEqual(summary["groups"]["ul/bucket0"]["admitted_bytes"], 400)
        self.assertEqual(summary["groups"]["ul/bucket0"]["rejected_bytes"], 400)
        self.assertEqual(summary["groups"]["ul/bucket0"]["window_us"], 1000)
        self.assertEqual(summary["groups"]["dl/bucket0"]["rates"], [64_000])


class BucketSummaryTest(unittest.TestCase):
    LINE = ("[lte-enb] [INFO] LTE rate owner=mbr ue=1 ebi=6 ul policy=finite rate=64000 "
            "burst=8000 generation=2 offered=65/27820 admitted=48/20544 rate-rejected=17/7276 "
            "forwarded=48/20544 forwarding-failed=0/0")

    def test_parse_lte_summary(self):
        rows = trace.parse_bucket_summaries(self.LINE)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["owner"], "mbr")
        self.assertEqual(row["ebi"], 6)
        self.assertEqual(row["direction"], "ul")
        self.assertEqual(row["rate"], 64_000)
        self.assertEqual(row["admitted_bytes"], 20_544)
        self.assertEqual(row["rejected_bytes"], 7_276)

    def test_ignore_unrelated_lines(self):
        self.assertEqual(trace.parse_bucket_summaries("plain log\n"), [])


class EvidenceTest(unittest.TestCase):
    def test_run_directory_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = evidence.RunDirectory(Path(tmp), "run")
            second = evidence.RunDirectory(Path(tmp), "run")
            self.assertNotEqual(first.path, second.path)
            self.assertEqual(second.path.name, "run-2")

    def test_cleanup_is_lifo_and_reports_errors(self):
        stack = evidence.CleanupStack()
        order = []
        stack.push("one", lambda: order.append("one"))
        stack.push("two", lambda: order.append("two"))
        stack.push("bad", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        errors = stack.close()
        self.assertEqual(order, ["two", "one"])
        self.assertEqual(len(errors), 1)
        self.assertIn("bad: boom", errors[0])

    def test_ledger_requires_evidence_for_accept(self):
        ledger = evidence.Ledger()
        with self.assertRaises(ValueError):
            ledger.record("X", "ACCEPTED", "scope")
        ledger.record("X", "NOT_MEASURED", "scope")
        with self.assertRaises(ValueError):
            ledger.record("Y", "OK", "scope")
        self.assertIn("NOT_MEASURED", ledger.render())

    def test_bounded_traffic_ceiling(self):
        with self.assertRaises(ValueError):
            evidence.BoundedTraffic(400, 140, 65, 20_000)
        plan = evidence.BoundedTraffic(400, 140, 6, 2_400)
        self.assertEqual(plan.duration_ms, 700)


class SubscriberTest(unittest.TestCase):
    def test_rate_units(self):
        self.assertEqual(subscriber.parse_rate(64, 1), 64_000)
        self.assertEqual(subscriber.parse_rate(1, 3), 1_000_000_000)
        with self.assertRaises(ValueError):
            subscriber.parse_rate(1, 9)

    def test_spec_validation_and_env(self):
        rule = {"qos": {"index": 1, "arp": {"priority_level": 8, "pre_emption_capability": 1,
                                            "pre_emption_vulnerability": 1},
                        "gbr": {"uplink": {"value": 32, "unit": 1},
                                "downlink": {"value": 32, "unit": 1}}}, "flow": []}
        spec = subscriber.PolicySpec("001010000000001", "cmnet", 64_000, 128_000, [rule])
        env = spec.env("apply", Path("/tmp/b.json"), expect_ue_bps=1_000_000_000)
        self.assertEqual(env["QOS_POLICY_EXPECT_UE_BPS"], "1000000000")
        self.assertIn("index", env["QOS_POLICY_RULES_JSON"])
        sessions = json.loads(env["QOS_POLICY_SESSIONS_JSON"])
        self.assertEqual(sessions, [{"name": "cmnet", "bps": 128_000}])
        with self.assertRaises(ValueError):
            subscriber.PolicySpec("123", "cmnet", 64_000, 128_000)
        with self.assertRaises(ValueError):
            subscriber.PolicySpec("001010000000001", "cmnet", 0, 128_000)
        with self.assertRaises(ValueError):
            subscriber.PolicySpec("001010000000001", "cmnet", 64_000, 128_000,
                                  [{"qos": {"index": 999}}])

    def test_extra_sessions_are_validated_and_encoded(self):
        spec = subscriber.PolicySpec("001010000000002", "cmnet", 64_000, 128_000,
                                     extra_sessions={"cmwap": 128_000})
        env = spec.env("apply", Path("/tmp/b.json"))
        self.assertEqual(json.loads(env["QOS_POLICY_SESSIONS_JSON"]),
                         [{"name": "cmnet", "bps": 128_000},
                          {"name": "cmwap", "bps": 128_000}])
        with self.assertRaises(ValueError):
            subscriber.PolicySpec("001010000000002", "cmnet", 64_000, 128_000,
                                  extra_sessions={"cmnet": 128_000})
        with self.assertRaises(ValueError):
            subscriber.PolicySpec("001010000000002", "cmnet", 64_000, 128_000,
                                  extra_sessions={"cmwap": 0})

    def test_apply_refuses_existing_backup(self):
        spec = subscriber.PolicySpec("001010000000001", "cmnet", 64_000, 128_000)
        policy = subscriber.SubscriberPolicy(spec, mongosh="true")
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / "backup.json"
            backup.write_text("{}")
            with self.assertRaises(FileExistsError):
                policy.apply(backup)

    def test_policy_script_uses_single_record_cas(self):
        script = (Path(subscriber.__file__).with_name("subscriber_policy.js")).read_text()
        self.assertIn("updateOne", script)
        self.assertIn("flag: \"wx\"", script)
        self.assertIn("NumberInt", script)
        self.assertIn("QOS_POLICY_SESSIONS_JSON", script)
        self.assertIn("matchedCount !== 1", script)


class TrafficTest(unittest.TestCase):
    def test_plan_refuses_oversized(self):
        with self.assertRaises(ValueError):
            traffic.TrafficPlan(400, 25, 65, 25_000)
        plan = traffic.TrafficPlan(400, 25, 65, 26_000)
        self.assertEqual(plan.offered_bytes, 26_000)
        self.assertEqual(plan.duration_ms, 1_600)

    def test_payload_is_exact_and_marked(self):
        plan = traffic.TrafficPlan(64, 25, 2, 128)
        payload = plan.payload("T", 1)
        self.assertEqual(len(payload), 64)
        self.assertTrue(payload.startswith(b"T:1:"))

    def test_schedule(self):
        plan = traffic.TrafficPlan(400, 25, 3, 1_200)
        self.assertEqual(plan.schedule_us(1_000), [1_000, 26_000, 51_000])

    def test_evidence_ownership(self):
        evidence_rows = traffic.TrafficEvidence([
            {"udp.srcport": "42009", "udp.dstport": "5555", "udp.length": "48",
             "data.data": b"AAA:0:....".hex()},
            {"udp.srcport": "42009", "udp.dstport": "5555", "udp.length": "48",
             "data.data": b"BBB:0:....".hex()},
        ])
        self.assertEqual(evidence_rows.packets_for("AAA:0", source_port=42009), 1)
        self.assertEqual(evidence_rows.bytes_for("BBB:0"), 48)
        self.assertEqual(evidence_rows.ownership({"a": "AAA:0", "b": "BBB:0"}),
                         {"a": 1, "b": 1})


class CompareTest(unittest.TestCase):
    def test_matched_rates(self):
        result = compare.matched_rates(64_500, 64_000)
        self.assertTrue(result["matched"])
        far = compare.matched_rates(128_000, 64_000)
        self.assertFalse(far["matched"])
        self.assertEqual(far["delta_bps"], 64_000)

    def test_table(self):
        table = compare.comparison_table({"ul": {"real_bps": 64_100, "isolated_bps": 64_000}})
        self.assertTrue(table["ul"]["matched"])


class RxBandwidthTest(unittest.TestCase):
    def test_bandwidth_avps_are_vendor_specific(self):
        from tools.test_af.rx import MediaComponent as RxMedia
        component = RxMedia(number=1, media_type=0, max_bandwidth_ul=128_000, max_bandwidth_dl=128_000,
                            min_bandwidth_ul=32_000, min_bandwidth_dl=32_000)
        avps = component.avps()
        for code in (515, 516, 534, 535):
            self.assertIn(code.to_bytes(4, "big"), avps)


class NotificationSinkTest(unittest.TestCase):
    def test_sink_receives_n5_notification(self):
        import urllib.request
        with lifecycle.NotificationSink() as sink:
            body = b'{"evsNotif":{"evNotif":"x"}}'
            request = urllib.request.Request(sink.uri, data=body,
                                             headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 204)
        self.assertEqual(sink.records, [{"evsNotif": {"evNotif": "x"}}])


class N5LifecycleTest(unittest.TestCase):
    def _request(self):
        return n5.N5Request(af_app_id="af", dnn="cmnet", notif_uri="http://127.0.0.1:1/n",
                            ue_ipv4="10.45.0.9",
                            media=[n5.MediaComponent(1, "CONTROL", flows=["permit in 17 from 10.45.0.9 to 10.45.0.1 42009"]),
                                   n5.MediaComponent(2, "CONTROL", flows=["permit in 17 from 10.45.0.9 to 10.45.0.1 42011"])])

    def test_two_components_live_in_med_sub_comps(self):
        body = json.loads(self._request().create_body())
        components = body["ascReqData"]["medComponents"]
        self.assertEqual(sorted(components), ["1", "2"])
        self.assertIn("fDescs", components["1"]["medSubComps"]["1"])

    def test_create_update_delete(self):
        calls = []

        def transport(method, path, body, headers):
            calls.append((method, path))
            if method == "POST" and path.endswith("/app-sessions"):
                return 201, {"location": "http://pcf/app-sessions/7"}, b""
            if method == "PATCH":
                return 200, {}, b"{}"
            return 204, {}, b""

        session = lifecycle.N5Lifecycle(self._request(), transport)
        created = session.create()
        self.assertEqual(created["app_session_id"], "7")
        session.update(qos_reference="standard-data")
        session.delete()
        self.assertIsNone(session.app_session_id)
        self.assertEqual([c[0] for c in calls], ["POST", "PATCH", "POST"])

    def test_close_after_failed_create_is_safe(self):
        def transport(method, path, body, headers):
            return 403, {}, b"{}"

        session = lifecycle.N5Lifecycle(self._request(), transport)
        with self.assertRaises(RuntimeError):
            session.create()
        session.close()


if __name__ == "__main__":
    unittest.main()
