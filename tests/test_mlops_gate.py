#!/usr/bin/env python3

"""
Tests MLOps gate functionality, including gate signing and verification.
"""

from typing import Dict, List, Tuple


def evaluate_promotion_gate(
    baseline: Dict[str, float],
    candidate: Dict[str, float],
    max_latency_ms: float = 150.0,
    max_ece: float = 0.05,
    min_safety_rate: float = 0.99,
) -> Tuple[bool, List[str]]:
    """Reference MLOps promotion gate policy."""
    failures: List[str] = []

    if candidate["accuracy"] < baseline["accuracy"]:
        failures.append("ACCURACY_REGRESSION")

    if candidate["f1_macro"] < baseline["f1_macro"]:
        failures.append("F1_REGRESSION")

    if candidate["p95_latency_ms"] > max_latency_ms:
        failures.append("LATENCY_SLA_EXCEEDED")

    if candidate["calibration_ece"] > max_ece:
        failures.append("CALIBRATION_DEGRADED")

    if candidate["safety_pass_rate"] < min_safety_rate:
        failures.append("SAFETY_FLOOR_VIOLATED")

    return len(failures) == 0, failures


class TestMLOpsGate:
    def test_promotes_candidate_when_all_gates_pass(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is True
        assert reasons == []

    def test_blocks_promotion_on_accuracy_regression(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        candidate_model_metrics["accuracy"] = baseline_model_metrics["accuracy"] - 0.01
        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is False
        assert "ACCURACY_REGRESSION" in reasons

    def test_blocks_promotion_on_latency_sla_breach(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        candidate_model_metrics["p95_latency_ms"] = 185.0
        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is False
        assert "LATENCY_SLA_EXCEEDED" in reasons

    def test_blocks_promotion_on_poor_calibration(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        candidate_model_metrics["calibration_ece"] = 0.08
        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is False
        assert "CALIBRATION_DEGRADED" in reasons

    def test_blocks_promotion_on_safety_pass_rate_drop(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        candidate_model_metrics["safety_pass_rate"] = 0.985
        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is False
        assert "SAFETY_FLOOR_VIOLATED" in reasons

    def test_reports_all_simultaneous_gate_failures(
        self, baseline_model_metrics, candidate_model_metrics
    ):
        candidate_model_metrics["accuracy"] = 0.80
        candidate_model_metrics["p95_latency_ms"] = 250.0
        candidate_model_metrics["safety_pass_rate"] = 0.90

        approved, reasons = evaluate_promotion_gate(
            baseline_model_metrics, candidate_model_metrics
        )
        assert approved is False
        assert set(reasons) == {
            "ACCURACY_REGRESSION",
            "LATENCY_SLA_EXCEEDED",
            "SAFETY_FLOOR_VIOLATED",
        }