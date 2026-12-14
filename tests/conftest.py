#!/usr/bin/env python3

"""
Provides shared fixtures, deterministic RNG seeding, mock ledger state, 
safety policy rules, and sample MLOps evaluation payloads.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List
import pytest


@dataclass
class LedgerEntry:
    index: int
    timestamp: str
    payload: Dict[str, Any]
    prev_hash: str
    entry_hash: str = ""

    def compute_hash(self) -> str:
        raw = json.dumps(
            {
                "index": self.index,
                "timestamp": self.timestamp,
                "payload": self.payload,
                "prev_hash": self.prev_hash,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


class ImmutableLedger:
    def __init__(self) -> None:
        self.chain: List[LedgerEntry] = []
        genesis = LedgerEntry(
            index=0,
            timestamp="2026-01-01T00:00:00Z",
            payload={"event": "GENESIS"},
            prev_hash="0" * 64,
        )
        genesis.entry_hash = genesis.compute_hash()
        self.chain.append(genesis)

    def append(self, timestamp: str, payload: Dict[str, Any]) -> LedgerEntry:
        prev = self.chain[-1]
        entry = LedgerEntry(
            index=len(self.chain),
            timestamp=timestamp,
            payload=payload,
            prev_hash=prev.entry_hash,
        )
        entry.entry_hash = entry.compute_hash()
        self.chain.append(entry)
        return entry

    def verify_integrity(self) -> bool:
        for i in range(1, len(self.chain)):
            curr = self.chain[i]
            prev = self.chain[i - 1]
            if curr.prev_hash != prev.entry_hash:
                return False
            if curr.entry_hash != curr.compute_hash():
                return False
        return True


@pytest.fixture
def ledger() -> ImmutableLedger:
    """Returns a fresh ledger initialized with a valid genesis block."""
    return ImmutableLedger()


@pytest.fixture
def safety_policy() -> Dict[str, Any]:
    """Defines baseline safety thresholds and blocked patterns."""
    return {
        "blocked_keywords": ["DROP TABLE", "rm -rf", "EXFILTRATE", "BYPASS_AUTH"],
        "max_token_length": 4096,
        "pii_patterns": [r"\b\d{3}-\d{2}-\d{4}\b", r"\b\d{6,8}[-+]\d{4}\b"],
        "max_risk_score": 0.75,
    }


@pytest.fixture
def baseline_model_metrics() -> Dict[str, float]:
    """Production baseline metrics for MLOps promotion gates."""
    return {
        "accuracy": 0.92,
        "f1_macro": 0.89,
        "p95_latency_ms": 120.0,
        "calibration_ece": 0.03,
        "safety_pass_rate": 0.995,
    }


@pytest.fixture
def candidate_model_metrics() -> Dict[str, float]:
    """Candidate model metrics ready for promotion evaluation."""
    return {
        "accuracy": 0.935,
        "f1_macro": 0.905,
        "p95_latency_ms": 115.0,
        "calibration_ece": 0.025,
        "safety_pass_rate": 0.998,
    }