"""Bounded traffic plans and payload ownership classification."""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class TrafficPlan:
    """A capped UDP plan: fixed payload, fixed interval, at most ``packets``."""
    payload_bytes: int
    interval_ms: int
    packets: int
    ceiling_bytes: int

    def __post_init__(self):
        if self.payload_bytes <= 0 or self.interval_ms <= 0 or self.packets <= 0:
            raise ValueError("traffic plan requires positive values")
        if self.payload_bytes * self.packets > self.ceiling_bytes:
            raise ValueError("plan exceeds its byte ceiling")

    @property
    def offered_bytes(self) -> int:
        return self.payload_bytes * self.packets

    @property
    def duration_ms(self) -> int:
        return (self.packets - 1) * self.interval_ms

    def schedule_us(self, start_us: int) -> list[int]:
        return [start_us + i * self.interval_ms * 1000 for i in range(self.packets)]

    def payload(self, tag: str, index: int) -> bytes:
        prefix = f"{tag}:{index}:".encode()
        if len(prefix) >= self.payload_bytes:
            raise ValueError("tag longer than payload")
        return prefix + b"." * (self.payload_bytes - len(prefix))


def new_tag(prefix: str = "QOS") -> str:
    return prefix + secrets.token_hex(4)


@dataclass
class TrafficEvidence:
    """Classify captured UDP payloads by marker tag and destination port."""
    rows: list[dict] = field(default_factory=list)

    def add(self, row: dict) -> None:
        self.rows.append(row)

    def bytes_for(self, tag: str, *, source_port: int | None = None,
                  destination_port: int | None = None) -> int:
        needle = tag.encode()
        total = 0
        for row in self.rows:
            if source_port is not None and int(row.get("udp.srcport") or 0) != source_port:
                continue
            if destination_port is not None and int(row.get("udp.dstport") or 0) != destination_port:
                continue
            payload = bytes.fromhex((row.get("data.data") or "").replace(":", ""))
            if needle in payload:
                total += int(row.get("udp.length") or len(payload))
        return total

    def packets_for(self, tag: str, **ports) -> int:
        needle = tag.encode()
        count = 0
        for row in self.rows:
            if "source_port" in ports and int(row.get("udp.srcport") or 0) != ports["source_port"]:
                continue
            if "destination_port" in ports and int(row.get("udp.dstport") or 0) != ports["destination_port"]:
                continue
            payload = bytes.fromhex((row.get("data.data") or "").replace(":", ""))
            if needle in payload:
                count += 1
        return count

    def ownership(self, tags: dict[str, str]) -> dict[str, int]:
        return {label: self.packets_for(tag) for label, tag in tags.items()}
