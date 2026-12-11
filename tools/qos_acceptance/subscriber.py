"""Config-driven temporary subscriber policy with backup/restore guarantees.

This is the reusable form of the bounded lab mutation used for GBR and AMBR
acceptance. It never contains a subscriber identity or rate by itself: callers
supply the designated record, the session, the trial values and the backup path.
The database work happens in ``subscriber_policy.js`` with a single-record CAS.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

JS = Path(__file__).with_name("subscriber_policy.js")
IDENTITY = re.compile(r"^\d{15}$")
UNITS = {0: 1, 1: 1_000, 2: 1_000_000, 3: 1_000_000_000, 4: 1_000_000_000_000}


def parse_rate(value: int, unit: int) -> int:
    if unit not in UNITS:
        raise ValueError(f"invalid rate unit {unit}")
    return int(value) * UNITS[unit]


def validate_rule(rule: dict) -> dict:
    qos = rule.get("qos") or {}
    index = qos.get("index")
    if not isinstance(index, int) or not 1 <= index <= 255:
        raise ValueError("rule qos.index must be an integer in 1..255")
    arp = qos.get("arp") or {}
    for key in ("priority_level", "pre_emption_capability", "pre_emption_vulnerability"):
        if not isinstance(arp.get(key), int):
            raise ValueError(f"rule qos.arp.{key} must be an integer")
    for name in ("gbr", "mbr"):
        if name in qos:
            for direction in ("uplink", "downlink"):
                entry = qos[name].get(direction) or {}
                if not isinstance(entry.get("value"), int) or entry.get("value") <= 0:
                    raise ValueError(f"rule qos.{name}.{direction}.value must be positive")
                if entry.get("unit") not in UNITS:
                    raise ValueError(f"rule qos.{name}.{direction}.unit invalid")
    flow = rule.get("flow", [])
    if not isinstance(flow, list):
        raise ValueError("rule flow must be a list")
    return rule


@dataclass(frozen=True)
class PolicySpec:
    imsi: str
    session: str
    ue_bps: int
    session_bps: int
    rules: list[dict] = field(default_factory=list)
    extra_sessions: dict[str, int] = field(default_factory=dict)

    def __post_init__(self):
        if not IDENTITY.match(self.imsi):
            raise ValueError("imsi must be 15 digits")
        if not self.session:
            raise ValueError("session name required")
        if not (0 < self.ue_bps < 2**31) or not (0 < self.session_bps < 2**31):
            raise ValueError("rates must fit a signed 32-bit counter")
        if self.session in self.extra_sessions:
            raise ValueError("extra session repeats the primary session")
        for name, rate in self.extra_sessions.items():
            if not name or not (0 < rate < 2**31):
                raise ValueError("invalid extra session target")
        for rule in self.rules:
            validate_rule(rule)

    def env(self, phase: str, backup: Path, expect_ue_bps: int | None = None,
            expect_session_bps: int | None = None) -> dict:
        result = {
            "QOS_POLICY_PHASE": phase,
            "QOS_POLICY_ID": self.imsi,
            "QOS_POLICY_BACKUP": str(backup),
            "QOS_POLICY_SESSION": self.session,
            "QOS_POLICY_UE_BPS": str(self.ue_bps),
            "QOS_POLICY_SESSION_BPS": str(self.session_bps),
            "QOS_POLICY_RULES_JSON": json.dumps(self.rules, sort_keys=True),
            "QOS_POLICY_SESSIONS_JSON": json.dumps(
                [{"name": self.session, "bps": self.session_bps}] +
                [{"name": name, "bps": rate} for name, rate in self.extra_sessions.items()],
                sort_keys=True),
        }
        if expect_ue_bps is not None:
            result["QOS_POLICY_EXPECT_UE_BPS"] = str(expect_ue_bps)
        if expect_session_bps is not None:
            result["QOS_POLICY_EXPECT_SESSION_BPS"] = str(expect_session_bps)
        return result


def _last_json(text: str) -> dict:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"policy script produced no JSON: {text.strip()[:200]}")


class SubscriberPolicy:
    def __init__(self, spec: PolicySpec, *, mongosh: str = "mongosh", timeout: float = 20.0):
        self.spec = spec
        self.mongosh = mongosh
        self.timeout = timeout

    def _run(self, phase: str, backup: Path, **expect) -> dict:
        env = os.environ.copy()
        env.update(self.spec.env(phase, backup, **expect))
        proc = subprocess.run([self.mongosh, "--nodb", "--quiet", "--file", str(JS)],
                              env=env, text=True, capture_output=True, timeout=self.timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"subscriber policy {phase} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        result = _last_json(proc.stdout)
        if not result.get("verified"):
            raise RuntimeError(f"subscriber policy {phase} not verified: {result}")
        return result

    def apply(self, backup: Path, *, expect_ue_bps: int | None = None,
              expect_session_bps: int | None = None) -> dict:
        if Path(backup).exists():
            raise FileExistsError(f"backup already exists: {backup}")
        return self._run("apply", Path(backup), expect_ue_bps=expect_ue_bps,
                         expect_session_bps=expect_session_bps)

    def restore(self, backup: Path) -> dict:
        return self._run("restore", Path(backup))
