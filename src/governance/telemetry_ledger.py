#!/usr/bin/env python3

"""
Tamper-Evident SHA-256 Audit Ledger & OpenTelemetry Metrics Exporter
Implements Microsoft 'AI Safety Can't Wait' verifiable evidence & observability controls.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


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
    """Append-only SHA-256 hash-chained audit ledger for RAN AI agent actions."""

    def __init__(self, ledger_path: str | Path = "data/audit/ran_governance_ledger.jsonl") -> None:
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
                    return False, f"Sequence gap/reordering at line {line_num}: expected {expected_seq}, got {rec.sequence}"

                if rec.prev_hash != expected_prev:
                    return False, f"Broken hash link at seq {rec.sequence}: prev_hash mismatch"

                recomputed = rec.compute_hash()
                if rec.record_hash != recomputed:
                    return False, f"Payload tampering detected at seq {rec.sequence}: hash mismatch"

                expected_prev = rec.record_hash
                expected_seq += 1

        return True, f"Verified {expected_seq - 1} immutable records"


@dataclass
class RANMetricsCollector:
    """In-process Prometheus-compatible telemetry metrics collector."""

    brake_active: int = 0
    brake_triggers_total: int = 0
    downgrade_blocked_total: int = 0
    rbac_blocked_total: int = 0
    rekey_oscillation_blocked_total: int = 0
    sla_violation_blocked_total: int = 0
    proposals_evaluated_total: int = 0
    proposals_approved_total: int = 0
    handshake_latencies_ms: List[float] = field(default_factory=list)
    isolation_latencies_ms: List[float] = field(default_factory=list)

    def record_handshake(self, latency_ms: float) -> None:
        self.handshake_latencies_ms.append(latency_ms)

    def record_brake_trigger(self, reason: str, isolation_ms: float) -> None:
        self.brake_active = 1
        self.brake_triggers_total += 1
        self.isolation_latencies_ms.append(isolation_ms)
        if "DOWNGRADE" in reason:
            self.downgrade_blocked_total += 1
        elif "RBAC" in reason:
            self.rbac_blocked_total += 1
        elif "OSCILLATION" in reason:
            self.rekey_oscillation_blocked_total += 1
        elif "SLA" in reason:
            self.sla_violation_blocked_total += 1

    def export_prometheus_text(self, ledger_valid: bool = True) -> str:
        p99 = 0.0
        if self.handshake_latencies_ms:
            sorted_lat = sorted(self.handshake_latencies_ms)
            idx = min(int(0.99 * len(sorted_lat)), len(sorted_lat) - 1)
            p99 = sorted_lat[idx]

        lines = [
            f"ran_safety_brake_active_state {self.brake_active}",
            f"ran_safety_brake_triggers_total {self.brake_triggers_total}",
            f"ran_policy_downgrade_blocked_total {self.downgrade_blocked_total}",
            f"ran_policy_rbac_blocked_total {self.rbac_blocked_total}",
            f"ran_proposals_evaluated_total {self.proposals_evaluated_total}",
            f"ran_proposals_approved_total {self.proposals_approved_total}",
            f"ran_pqc_handshake_p99_ms {p99:.3f}",
            f"ran_audit_ledger_integrity_valid {1 if ledger_valid else 0}",
        ]
        return "\n".join(lines) + "\n"
