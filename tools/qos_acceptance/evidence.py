"""Run layout, structured results, and bounded cleanup for acceptance runs."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

STATUSES = {
    "ACCEPTED", "PARTIALLY_ACCEPTED", "FAILED", "NOT_EXECUTED", "NOT_MEASURED",
    "NOT_ESTABLISHED", "BLOCKED_AUTHORIZATION", "BLOCKED_CORE_COMPATIBILITY",
    "BLOCKED_OPERATIONAL_RECOVERY",
}


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


class RunDirectory:
    """Create a non-overwriting run directory and write structured results."""

    def __init__(self, root: Path, label: str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        candidate = self.root / label
        index = 2
        while candidate.exists():
            candidate = self.root / f"{label}-{index}"
            index += 1
        candidate.mkdir()
        self.path = candidate
        self.label = candidate.name

    def write_json(self, name: str, payload) -> Path:
        path = self.path / name
        _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return path

    def write_bytes(self, name: str, payload: bytes) -> Path:
        path = self.path / name
        path.write_bytes(payload)
        return path

    def text(self, name: str) -> str:
        return (self.path / name).read_text(errors="replace")


class CleanupStack:
    """LIFO cleanup that records every failure instead of hiding it."""

    def __init__(self):
        self._items = []

    def push(self, name: str, action):
        self._items.append((name, action))

    def close(self) -> list[str]:
        errors = []
        while self._items:
            name, action = self._items.pop()
            try:
                action()
            except Exception as exc:  # noqa: BLE001 - cleanup is best effort
                errors.append(f"{name}: {exc}")
        return errors


class Ledger:
    """Acceptance ledger with explicit status and evidence references."""

    def __init__(self):
        self.items: dict[str, dict] = {}

    def record(self, key: str, status: str, scope: str, evidence: str = "", detail: str = "") -> None:
        if status not in STATUSES:
            raise ValueError(f"invalid status {status}")
        if status == "ACCEPTED" and not evidence:
            raise ValueError(f"ACCEPTED item {key} requires evidence")
        self.items[key] = {"status": status, "scope": scope, "evidence": evidence, "detail": detail}

    def render(self) -> str:
        lines = ["| Item | Status | Scope | Evidence |", "|---|---|---|---|"]
        for key in sorted(self.items):
            item = self.items[key]
            lines.append(f"| {key} | {item['status']} | {item['scope']} | {item['evidence']} |")
        return "\n".join(lines) + "\n"


@dataclass
class BoundedTraffic:
    """At-most-N-packets traffic with an explicit byte ceiling."""
    payload_bytes: int
    interval_ms: int
    packets: int
    ceiling_bytes: int

    def __post_init__(self):
        if self.payload_bytes <= 0 or self.interval_ms <= 0 or self.packets <= 0:
            raise ValueError("traffic plan requires positive values")
        if self.payload_bytes * self.packets > self.ceiling_bytes:
            raise ValueError("plan exceeds its own byte ceiling")

    @property
    def offered_bytes(self) -> int:
        return self.payload_bytes * self.packets

    @property
    def duration_ms(self) -> int:
        return (self.packets - 1) * self.interval_ms

    def schedule_us(self, start_us: int) -> list[int]:
        return [start_us + i * self.interval_ms * 1000 for i in range(self.packets)]


@dataclass
class RunResult:
    scenario: str
    rat: str
    runs: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, run: dict) -> None:
        self.runs.append(run)

    def valid_runs(self, predicate) -> int:
        return sum(1 for run in self.runs if predicate(run))

    def as_dict(self) -> dict:
        return {"scenario": self.scenario, "rat": self.rat, "runs": self.runs,
                "errors": self.errors}
