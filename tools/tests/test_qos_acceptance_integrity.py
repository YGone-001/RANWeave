import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.qos_acceptance import acceptance, envelope

REPO = Path(__file__).resolve().parents[2]
PAYLOAD = 400
OVERHEAD = 28


def simulate(policy, packets, interval_us, payload=PAYLOAD, identity="flow-ul", direction="ul",
             rate_override=None):
    bucket = envelope.TokenBucket(policy, now_us=0)
    out = []
    for index in range(packets):
        now = index * interval_us
        before = bucket.credit
        bucket.refill(now)
        after_refill = bucket.credit
        size = payload + OVERHEAD
        admitted = bucket.admit(size, now)
        out.append(acceptance.DecisionRecord(
            now_us=now, nbytes=size, admitted=admitted, identity=identity,
            credit_before=before, credit_after_refill=after_refill, credit_after=bucket.credit,
            rate_bps=rate_override or policy.rate_bps, burst_bytes=policy.burst_bytes))
    return out


def valid_bucket(packets=65, interval_us=25_000, rate=64_000, payload=PAYLOAD,
                 expect_full=False, identity="flow-ul", direction="ul"):
    policy = envelope.Policy.one_second(rate, 4_096)
    decisions = simulate(policy, packets, interval_us, payload, identity, direction)
    admitted = [d for d in decisions if d.admitted]
    offered = acceptance.PacketBytes(len(decisions), sum(d.nbytes for d in decisions), "inner_ip")
    receiver = acceptance.PacketBytes(len(admitted), len(admitted) * payload, "application_payload")
    return acceptance.BucketEvidence(
        identity=identity, direction=direction,
        window_start_us=0, window_end_us=decisions[-1].now_us, policy=policy,
        decisions=decisions, offered=offered, receiver=receiver,
        receiver_source="udp_receiver", receiver_tag=identity,
        classification_expected="ebi=6", classification_observed="ebi=6",
        expect_full_delivery=expect_full, delivered_overhead_per_packet=OVERHEAD,
        run_id="test-run")


class ValidEvidenceTest(unittest.TestCase):
    def test_limited_bucket_accepted_at_every_level(self):
        result = acceptance.evaluate_bucket(valid_bucket())
        self.assertEqual(result["scenario_status"], acceptance.ACCEPTED)
        for name in acceptance.LEVELS:
            self.assertEqual(result["levels"][name]["status"], acceptance.ACCEPTED, name)
        self.assertGreater(result["levels"]["DECISION_REPLAY_MATCH"]["detail"].count("decisions"), 0)

    def test_full_delivery_below_limit(self):
        bucket = valid_bucket(packets=40, interval_us=60_000, expect_full=True)
        self.assertEqual(acceptance.evaluate_bucket(bucket)["scenario_status"], acceptance.ACCEPTED)

    def test_unlimited_and_zero_rate_semantics(self):
        unlimited = valid_bucket(packets=4, interval_us=100_000, rate=0)
        unlimited.unlimited = True
        unlimited.policy = envelope.Policy(0, 0, 0)
        for decision in unlimited.decisions:
            decision.credit_before = 0
            decision.credit_after_refill = 0
            decision.credit_after = 0
            decision.admitted = True
        unlimited.offered = acceptance.PacketBytes(4, 4 * 428, "inner_ip")
        unlimited.receiver = acceptance.PacketBytes(4, 4 * PAYLOAD, "application_payload")
        self.assertEqual(acceptance.evaluate_bucket(unlimited)["scenario_status"], acceptance.ACCEPTED)

        zero_policy = envelope.Policy(0, 8_000, 1_000)
        zero = valid_bucket(packets=10, interval_us=25_000)
        zero.policy = zero_policy
        zero.decisions = simulate(zero_policy, 10, 25_000)
        admitted = [d for d in zero.decisions if d.admitted]
        zero.offered = acceptance.PacketBytes(10, 10 * 428, "inner_ip")
        zero.receiver = acceptance.PacketBytes(len(admitted), len(admitted) * PAYLOAD, "application_payload")
        zero.expect_full_delivery = False
        result = acceptance.evaluate_bucket(zero)
        self.assertEqual(result["levels"]["DECISION_REPLAY_MATCH"]["status"], acceptance.ACCEPTED)
        self.assertLess(len(admitted), 10)


class NegativeEvidenceTest(unittest.TestCase):
    def assertNotAccepted(self, bucket, level=None, status=None):
        result = acceptance.evaluate_bucket(bucket)
        self.assertNotEqual(result["scenario_status"], acceptance.ACCEPTED)
        if level:
            self.assertEqual(result["levels"][level]["status"], status)
        return result

    def test_all_lost_is_not_accepted(self):
        bucket = valid_bucket()
        bucket.receiver = acceptance.PacketBytes(0, 0, "application_payload")
        self.assertNotAccepted(bucket, "INDEPENDENT_DELIVERY_RECONCILIATION", acceptance.FAILED)

    def test_sender_without_receiver_is_insufficient(self):
        bucket = valid_bucket()
        bucket.receiver = None
        self.assertNotAccepted(bucket, "INDEPENDENT_DELIVERY_RECONCILIATION", acceptance.INSUFFICIENT)

    def test_expected_control_loss_fails(self):
        bucket = valid_bucket(packets=40, interval_us=60_000, expect_full=True)
        bucket.receiver = acceptance.PacketBytes(30, 30 * PAYLOAD, "application_payload")
        self.assertNotAccepted(bucket, "INDEPENDENT_DELIVERY_RECONCILIATION", acceptance.FAILED)

    def test_wrong_classification_fails(self):
        bucket = valid_bucket()
        bucket.classification_observed = "ebi=5"
        self.assertNotAccepted(bucket, "CLASSIFICATION_VERIFICATION", acceptance.FAILED)

    def test_duplicate_capture_fails_accounting(self):
        bucket = valid_bucket()
        admitted = sum(1 for d in bucket.decisions if d.admitted)
        bucket.receiver = acceptance.PacketBytes(admitted + 5, (admitted + 5) * PAYLOAD,
                                                 "application_payload")
        self.assertNotAccepted(bucket, "PACKET_ACCOUNTING_RECONCILIATION", acceptance.FAILED)

    def test_decision_from_other_bucket_fails(self):
        bucket = valid_bucket()
        bucket.decisions[-1].identity = "flow-dl"
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_duplicate_series_identity_rejected(self):
        buckets = [valid_bucket(), valid_bucket()]
        result = acceptance.evaluate_scenario(buckets)
        self.assertEqual(result["scenario_status"], acceptance.FAILED)

    def test_decision_outside_window_fails(self):
        bucket = valid_bucket()
        bucket.window_end_us = bucket.decisions[-1].now_us - 10_000
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_wrong_time_order_fails(self):
        bucket = valid_bucket()
        bucket.decisions[0], bucket.decisions[1] = bucket.decisions[1], bucket.decisions[0]
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_missing_initial_credit_is_insufficient(self):
        bucket = valid_bucket()
        for decision in bucket.decisions:
            decision.credit_after_refill = None
            decision.credit_after = None
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.INSUFFICIENT)

    def test_impossible_unit_conversion_fails(self):
        bucket = valid_bucket()
        bucket.receiver = acceptance.PacketBytes(1, 10, "gtp_outer")
        bucket.delivered_overhead_per_packet = None
        self.assertNotAccepted(bucket, "PACKET_ACCOUNTING_RECONCILIATION", acceptance.FAILED)

    def test_delivered_above_admitted_fails(self):
        bucket = valid_bucket()
        admitted = sum(1 for d in bucket.decisions if d.admitted)
        bucket.receiver = acceptance.PacketBytes(admitted, admitted * PAYLOAD, "application_payload")
        bucket.receiver = acceptance.PacketBytes(admitted + 1, (admitted + 1) * PAYLOAD,
                                                 "application_payload")
        self.assertNotAccepted(bucket, "PACKET_ACCOUNTING_RECONCILIATION", acceptance.FAILED)

    def test_dynamic_rate_without_segments_fails(self):
        bucket = valid_bucket()
        for decision in bucket.decisions[-5:]:
            decision.rate_bps = 128_000
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_empty_evidence_is_insufficient(self):
        empty = valid_bucket()
        empty.decisions = []
        result = acceptance.evaluate_bucket(empty)
        self.assertEqual(result["scenario_status"], acceptance.INSUFFICIENT)
        self.assertEqual(acceptance.evaluate_scenario([])["scenario_status"], acceptance.INSUFFICIENT)

    def test_invalid_inputs_raise(self):
        with self.assertRaises(ValueError):
            acceptance.PacketBytes(-1, 0, "inner_ip")
        with self.assertRaises(ValueError):
            acceptance.PacketBytes(0, 0, "mystery")
        with self.assertRaises(ValueError):
            envelope.Policy(64_000, 0, 0)

    def test_envelope_only_is_not_scenario_acceptance(self):
        bucket = valid_bucket()
        bucket.receiver = None
        result = acceptance.evaluate_bucket(bucket, required={"ENVELOPE_COMPLIANCE"})
        self.assertEqual(result["scenario_status"], acceptance.INSUFFICIENT)
        # A direct mathematical check can pass while independent delivery is absent.
        self.assertEqual(result["levels"]["ENVELOPE_COMPLIANCE"]["status"], acceptance.INSUFFICIENT)


class CorrectedBoundaryTest(unittest.TestCase):
    def assertNotAccepted(self, bucket, level=None, status=None):
        result = acceptance.evaluate_bucket(bucket)
        self.assertNotEqual(result["scenario_status"], acceptance.ACCEPTED)
        if level:
            self.assertEqual(result["levels"][level]["status"], status)
        return result

    def test_all_rejected_with_expect_full_fails(self):
        policy = envelope.Policy.one_second(64_000, 4_096)
        decisions = simulate(policy, 5, 25_000)
        for decision in decisions:
            decision.now_us = 0
            decision.admitted = False
            decision.credit_before = decision.credit_after_refill = decision.credit_after = 0
            decision.rate_bps = policy.rate_bps
            decision.burst_bytes = policy.burst_bytes
        bucket = valid_bucket()
        bucket.policy = policy
        bucket.decisions = decisions
        bucket.offered = acceptance.PacketBytes(5, 5 * 428, "inner_ip")
        bucket.receiver = acceptance.PacketBytes(0, 0, "application_payload")
        bucket.expect_full_delivery = True
        result = acceptance.evaluate_bucket(bucket)
        self.assertEqual(result["levels"]["INDEPENDENT_DELIVERY_RECONCILIATION"]["status"],
                         acceptance.FAILED)
        self.assertEqual(result["scenario_status"], acceptance.FAILED)

    def test_expect_full_compares_offered_not_admitted(self):
        bucket = valid_bucket(expect_full=True)
        admitted = sum(1 for d in bucket.decisions if d.admitted)
        bucket.receiver = acceptance.PacketBytes(admitted, admitted * PAYLOAD, "application_payload")
        self.assertNotAccepted(bucket, "INDEPENDENT_DELIVERY_RECONCILIATION", acceptance.FAILED)

    def test_full_delivery_checks_bytes_not_only_packets(self):
        bucket = valid_bucket(packets=40, interval_us=60_000, expect_full=True)
        bucket.receiver = acceptance.PacketBytes(40, 40 * (PAYLOAD - 1), "application_payload")
        self.assertNotAccepted(bucket, "INDEPENDENT_DELIVERY_RECONCILIATION", acceptance.FAILED)

    def test_single_decision_rate_must_match_policy(self):
        bucket = valid_bucket(packets=1)
        bucket.decisions[0].rate_bps = 128_000
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_first_credit_above_capacity_fails(self):
        bucket = valid_bucket(packets=1)
        bucket.decisions[0].credit_after_refill = 9_000 * envelope.BITS_US_PER_BYTE
        self.assertNotAccepted(bucket, "DECISION_REPLAY_MATCH", acceptance.FAILED)

    def test_mixed_run_identity_fails_and_missing_is_insufficient(self):
        first = valid_bucket()
        second = valid_bucket(packets=1, identity="flow-dl", direction="dl")
        second.run_id = "other-run"
        result = acceptance.evaluate_scenario([first, second])
        self.assertEqual(result["scenario_status"], acceptance.FAILED)
        second.run_id = ""
        result = acceptance.evaluate_scenario([first, second])
        self.assertEqual(result["scenario_status"], acceptance.INSUFFICIENT)

    def test_required_subset_is_only_partial(self):
        result = acceptance.evaluate_scenario([valid_bucket()],
                                              required={"CLASSIFICATION_VERIFICATION"})
        self.assertEqual(result["scenario_status"], acceptance.PARTIAL_ACCEPTANCE)
        self.assertFalse(result["complete_required"])

    def test_failed_wins_over_insufficient(self):
        bucket = valid_bucket()
        bucket.receiver = None
        bucket.classification_observed = "wrong"
        result = acceptance.evaluate_bucket(bucket)
        self.assertEqual(result["scenario_status"], acceptance.FAILED)
        self.assertEqual(result["levels"]["CLASSIFICATION_VERIFICATION"]["status"], acceptance.FAILED)
        self.assertEqual(result["levels"]["INDEPENDENT_DELIVERY_RECONCILIATION"]["status"],
                         acceptance.INSUFFICIENT)

    def test_payload_conversion_needs_explicit_overhead(self):
        bucket = valid_bucket()
        bucket.delivered_overhead_per_packet = None
        self.assertNotAccepted(bucket, "PACKET_ACCOUNTING_RECONCILIATION", acceptance.FAILED)

    def test_limited_scenario_still_accepted(self):
        result = acceptance.evaluate_scenario([valid_bucket()])
        self.assertEqual(result["scenario_status"], acceptance.ACCEPTED)


class CliVerifyTest(unittest.TestCase):
    def _spec(self):
        bucket = valid_bucket()
        policy = bucket.policy
        return {
            "label": "NEW_EVIDENCE_REANALYSIS",
            "required": list(acceptance.LEVELS),
            "buckets": [{
                "identity": bucket.identity,
                "direction": bucket.direction,
                "window_us": [bucket.window_start_us, bucket.window_end_us],
                "policy": {"rate_bps": policy.rate_bps, "burst_bytes": policy.burst_bytes,
                           "initial_bytes": policy.initial_bytes},
                "decisions": [vars(d) for d in bucket.decisions],
                "offered": vars(bucket.offered),
                "receiver": vars(bucket.receiver),
                "receiver_source": bucket.receiver_source,
                "receiver_tag": bucket.receiver_tag,
                "classification": {"expected": bucket.classification_expected,
                                   "observed": bucket.classification_observed},
                "expect_full_delivery": bucket.expect_full_delivery,
                "delivered_overhead_per_packet": bucket.delivered_overhead_per_packet,
                "run_id": bucket.run_id,
            }],
        }

    def _run(self, spec):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "spec.json"
            path.write_text(json.dumps(spec))
            return subprocess.run([sys.executable, "tools/qos-acceptance.py", "verify", str(path)],
                                  cwd=REPO, capture_output=True, text=True, timeout=30)

    def test_verify_accepts_complete_evidence(self):
        proc = self._run(self._spec())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["scenario_status"], "ACCEPTED")

    def test_verify_refuses_incomplete_evidence(self):
        spec = self._spec()
        spec["buckets"][0]["receiver"] = None
        proc = self._run(spec)
        self.assertEqual(proc.returncode, 1)
        self.assertNotEqual(json.loads(proc.stdout)["scenario_status"], "ACCEPTED")

    def test_reconcile_labels_envelope_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "trace.log"
            trace_path.write_text("QOSDEC tag=ul bucket=1 now=1000 bytes=428 rate=64000 burst=8000 "
                                  "cb=8000000000 car=8000000000 ca=4576000000 admitted=1 admission=0\n")
            proc = subprocess.run([sys.executable, "tools/qos-acceptance.py", "reconcile", str(trace_path),
                                   "--delivered-bytes", "428", "--rate", "64000"],
                                  cwd=REPO, capture_output=True, text=True, timeout=30)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["judgement"], "ENVELOPE_COMPLIANCE_ONLY")
        self.assertFalse(payload["scenario_accepted"])


if __name__ == "__main__":
    unittest.main()
