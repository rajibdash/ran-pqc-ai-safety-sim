#!/usr/bin/env python3

"""
Tamper-Evident SHA-256 Audit Ledger & OpenTelemetry Metrics Exporter
Implements Microsoft 'AI Safety Can't Wait' verifiable evidence & observability controls.

Author: Rajib Dash
"""

from __future__ import annotations

import hashlib
import json
import math
from bisect import bisect_left
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple


GENESIS_HASH = "0" * 64


@dataclass
class AuditRecord:
    sequence: int
    timestamp_utc: str
    event_type: str
    agent_id: str
    interface: str
    decision: str
    payload: Dict[str, Any]
    prev_hash: str
    record_hash: str = ""

    def compute_hash(self) -> str:
        canonical = json.dumps(
            {
                "sequence": self.sequence,
                "timestamp_utc": self.timestamp_utc,
                "event_type": self.event_type,
                "agent_id": self.agent_id,
                "interface": self.interface,
                "decision": self.decision,
                "payload": self.payload,
                "prev_hash": self.prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TamperEvidentLedger:
    """Append-only SHA-256 hash-chained audit ledger for RAN AI agent actions.

    The chain is unkeyed. A live instance also compares the file with its in-memory head, so it
    detects truncation and full rewrites. A freshly opened ledger cannot: to detect those across
    restarts, store ``last_hash`` somewhere the ledger's writer cannot modify.
    """

    def __init__(self, ledger_path: str | Path = "artifacts/ran_safety_audit_ledger.jsonl") -> None:
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self._records: List[AuditRecord] = []
        if self.ledger_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        with self.ledger_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                self._records.append(AuditRecord(**raw))

    @property
    def last_hash(self) -> str:
        return self._records[-1].record_hash if self._records else GENESIS_HASH

    @property
    def count(self) -> int:
        return len(self._records)

    def append(
        self,
        event_type: str,
        agent_id: str,
        interface: str,
        decision: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> AuditRecord:
        record = AuditRecord(
            sequence=len(self._records) + 1,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            agent_id=agent_id,
            interface=interface,
            decision=decision,
            payload=payload or {},
            prev_hash=self.last_hash,
        )
        record.record_hash = record.compute_hash()
        self._records.append(record)

        with self.ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(record), sort_keys=True) + "\n")

        return record

    def verify_integrity(self) -> tuple[bool, str]:
        """Verifies full cryptographic chain from genesis block to latest record."""
        if not self.ledger_path.exists():
            if self._records:
                return False, "Ledger file missing"
            return True, "Ledger empty (valid genesis state)"

        expected_prev = GENESIS_HASH
        expected_seq = 1

        with self.ledger_path.open("r", encoding="utf-8") as fh:
            for line_num, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                    rec = AuditRecord(**raw)
                except Exception as exc:
                    return False, f"Corrupted JSON at line {line_num}: {exc}"

                if rec.sequence != expected_seq:
                    return (
                        False,
                        f"Sequence gap/reordering at line {line_num}: expected {expected_seq}, got {rec.sequence}",
                    )

                if rec.prev_hash != expected_prev:
                    return False, f"Broken hash link at seq {rec.sequence}: prev_hash mismatch"

                recomputed = rec.compute_hash()
                if rec.record_hash != recomputed:
                    return False, f"Payload tampering detected at seq {rec.sequence}: hash mismatch"

                expected_prev = rec.record_hash
                expected_seq += 1

        if expected_seq - 1 != self.count or expected_prev != self.last_hash:
            return False, "Ledger file does not match the in-memory chain head (truncated or rewritten)"

        return True, f"Verified {expected_seq - 1} immutable records"


LATENCY_BUCKETS_MS = (2.0, 4.0, 6.0, 8.0, 10.0, 15.0, 20.0, 50.0, 100.0)


def _label(value: str) -> str:
    """Escape a Prometheus label value; agent IDs are untrusted input."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@dataclass
class RANMetricsCollector:
    """In-process telemetry collector that renders the Prometheus text format."""

    brake_active: int = 0
    brake_triggers_total: int = 0
    downgrade_blocked_total: int = 0
    rbac_blocked_total: int = 0
    rekey_oscillation_blocked_total: int = 0
    sla_violation_blocked_total: int = 0
    proposals_evaluated_total: int = 0
    proposals_approved_total: int = 0
    handshakes_total: int = 0
    quantum_safe_handshakes_total: int = 0
    # Recent samples for the P99 gauge; bounded so long-running simulations stay flat.
    handshake_latencies_ms: Deque[float] = field(default_factory=lambda: deque(maxlen=10_000))
    last_isolation_latency_ms: float = 0.0
    brake_triggers_by_reason: Dict[str, int] = field(default_factory=dict)
    agent_suspended: Dict[str, bool] = field(default_factory=dict)
    # interface -> [per-bucket counts..., overflow], and interface -> sum
    _latency_buckets: Dict[str, List[int]] = field(default_factory=dict)
    _latency_sums: Dict[str, float] = field(default_factory=dict)
    _fragments: Dict[str, int] = field(default_factory=dict)
    _channel: Dict[str, Tuple[float, float]] = field(default_factory=dict)

    def record_handshake(
        self, latency_ms: float, interface: str = "UNKNOWN", quantum_safe: bool = True
    ) -> None:
        self.handshakes_total += 1
        self.quantum_safe_handshakes_total += int(quantum_safe)
        self.handshake_latencies_ms.append(latency_ms)
        counts = self._latency_buckets.setdefault(interface, [0] * (len(LATENCY_BUCKETS_MS) + 1))
        counts[bisect_left(LATENCY_BUCKETS_MS, latency_ms)] += 1
        self._latency_sums[interface] = self._latency_sums.get(interface, 0.0) + latency_ms

    def record_phy_state(self, interface: str, snr_db: float, bler: float, mtu_fragments: int) -> None:
        self._channel[interface] = (snr_db, bler)
        self._fragments[interface] = self._fragments.get(interface, 0) + mtu_fragments

    def set_agent_state(self, agent_id: str, suspended: bool) -> None:
        self.agent_suspended[agent_id] = suspended

    def record_brake_trigger(self, reason: str, isolation_ms: float) -> None:
        self.brake_active = 1
        self.brake_triggers_total += 1
        self.last_isolation_latency_ms = isolation_ms
        self.brake_triggers_by_reason[reason] = self.brake_triggers_by_reason.get(reason, 0) + 1
        if "DOWNGRADE" in reason:
            self.downgrade_blocked_total += 1
        elif "RBAC" in reason:
            self.rbac_blocked_total += 1
        elif "OSCILLATION" in reason:
            self.rekey_oscillation_blocked_total += 1

    @property
    def handshake_p99_ms(self) -> float:
        """Nearest-rank P99 over the recent sample window."""
        if not self.handshake_latencies_ms:
            return 0.0
        ordered = sorted(self.handshake_latencies_ms)
        return ordered[math.ceil(0.99 * len(ordered)) - 1]

    def export_prometheus_text(self, ledger_valid: bool = True) -> str:
        compliance = (
            self.quantum_safe_handshakes_total / self.handshakes_total if self.handshakes_total else 1.0
        )
        lines: List[str] = []

        def emit(name: str, kind: str, samples: Dict[str, Any]) -> None:
            if samples:
                lines.append(f"# TYPE {name} {kind}")
                lines.extend(f"{name}{labels} {value}" for labels, value in samples.items())

        for name, kind, value in (
            ("ran_safety_brake_active_state", "gauge", self.brake_active),
            ("ran_safety_brake_triggers_total", "counter", self.brake_triggers_total),
            ("ran_safety_brake_isolation_ms", "gauge", f"{self.last_isolation_latency_ms:.4f}"),
            ("ran_policy_downgrade_blocked_total", "counter", self.downgrade_blocked_total),
            ("ran_policy_rbac_blocked_total", "counter", self.rbac_blocked_total),
            ("ran_policy_rekey_oscillation_blocked_total", "counter", self.rekey_oscillation_blocked_total),
            ("ran_policy_sla_blocked_total", "counter", self.sla_violation_blocked_total),
            ("ran_proposals_evaluated_total", "counter", self.proposals_evaluated_total),
            ("ran_proposals_approved_total", "counter", self.proposals_approved_total),
            ("ran_quantum_safe_compliance_ratio", "gauge", f"{compliance:.4f}"),
            ("ran_pqc_handshake_p99_ms", "gauge", f"{self.handshake_p99_ms:.3f}"),
            ("ran_audit_ledger_integrity_valid", "gauge", 1 if ledger_valid else 0),
        ):
            emit(name, kind, {"": value})

        emit(
            "ran_safety_brake_triggers_by_reason_total",
            "counter",
            {f'{{reason="{_label(r)}"}}': n for r, n in self.brake_triggers_by_reason.items()},
        )
        emit(
            "ran_agent_suspended",
            "gauge",
            {f'{{agent_id="{_label(a)}"}}': int(s) for a, s in self.agent_suspended.items()},
        )
        emit(
            "ran_pqc_mtu_fragments_total",
            "counter",
            {f'{{interface="{_label(i)}"}}': n for i, n in self._fragments.items()},
        )
        emit(
            "ran_phy_snr_db",
            "gauge",
            {f'{{interface="{_label(i)}"}}': snr for i, (snr, _) in self._channel.items()},
        )
        emit(
            "ran_phy_bler",
            "gauge",
            {f'{{interface="{_label(i)}"}}': bler for i, (_, bler) in self._channel.items()},
        )

        if self._latency_buckets:
            lines.append("# TYPE ran_pqc_handshake_latency_ms histogram")
        for interface, counts in self._latency_buckets.items():
            iface = _label(interface)
            cumulative = 0
            for bound, count in zip([*map(str, LATENCY_BUCKETS_MS), "+Inf"], counts):
                cumulative += count
                lines.append(
                    f'ran_pqc_handshake_latency_ms_bucket{{interface="{iface}",le="{bound}"}} {cumulative}'
                )
            lines.append(
                f'ran_pqc_handshake_latency_ms_sum{{interface="{iface}"}} {self._latency_sums[interface]:.3f}'
            )
            lines.append(f'ran_pqc_handshake_latency_ms_count{{interface="{iface}"}} {cumulative}')

        return "\n".join(lines) + "\n"
