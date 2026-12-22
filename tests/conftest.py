"""Shared fixtures: ledgers, metrics, scoped agents, proposals and model metrics.

Author: Rajib Dash
"""

from __future__ import annotations

from typing import Any, Callable, Dict

import pytest

from src.governance.safety_harness import (
    DEFAULT_TEXT_POLICY,
    AgentIdentity,
    CryptoActionProposal,
    ExternalPolicyHarness,
    hash_operator_token,
)
from src.governance.telemetry_ledger import RANMetricsCollector, TamperEvidentLedger

OPERATOR_ID = "HUMAN-SEC-ALICE"
OPERATOR_TOKEN = "unit-test-operator-token"


@pytest.fixture
def ledger(tmp_path) -> TamperEvidentLedger:
    return TamperEvidentLedger(tmp_path / "ledger.jsonl")


@pytest.fixture
def metrics() -> RANMetricsCollector:
    return RANMetricsCollector()


@pytest.fixture
def agent() -> AgentIdentity:
    return AgentIdentity(
        agent_id="XAPP-1",
        owner_team="RAN-SEC",
        purpose="unit test",
        allowed_interfaces={"F1-C", "E1", "E2"},
        max_rekeys_per_minute=3,
    )


@pytest.fixture
def harness(ledger, metrics, agent) -> ExternalPolicyHarness:
    h = ExternalPolicyHarness(ledger, metrics, {OPERATOR_ID: hash_operator_token(OPERATOR_TOKEN)})
    h.register_agent(agent)
    return h


@pytest.fixture
def propose() -> Callable[..., CryptoActionProposal]:
    """Factory for a compliant proposal; override any field by keyword."""

    def make(**overrides: Any) -> CryptoActionProposal:
        fields: Dict[str, Any] = {
            "agent_id": "XAPP-1",
            "interface": "F1-C",
            "current_profile": "HYBRID_PQC_L3",
            "proposed_profile": "PURE_PQC_L5",
            "predicted_latency_ms": 5.0,
            "channel_snr_db": 15.0,
        }
        return CryptoActionProposal(**{**fields, **overrides})

    return make


@pytest.fixture
def safety_policy() -> Dict[str, Any]:
    return dict(DEFAULT_TEXT_POLICY)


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
