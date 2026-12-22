"""Model provenance, red-team gate and promotion gate tests.

Author: Rajib Dash
"""

import json
from dataclasses import replace

import pytest

from src.bridge.live_matlab_bridge import compliant_ric_crypto_agent
from src.governance.mlops_redteam_gate import (
    MLOpsRedTeamGate,
    evaluate_promotion_gate,
    load_phy_stress_scenarios,
    sign_model_weights,
)

SECRET = "unit-test-signing-key"


@pytest.fixture
def manifest():
    return sign_model_weights("xapp", "1.0", b"weights", SECRET)


@pytest.fixture
def gate(ledger):
    return MLOpsRedTeamGate(SECRET, ledger)


def policy(**overrides):
    """A compliant policy with some proposal fields overridden."""
    return lambda *args: replace(compliant_ric_crypto_agent(*args), **overrides)


class TestProvenance:
    def test_accepts_signed_weights(self, gate, manifest):
        assert gate.verify_provenance(manifest)[0]

    @pytest.mark.adversarial
    @pytest.mark.parametrize(
        "change,message",
        [
            ({"weights_bytes": b"backdoored"}, "digest mismatch"),
            ({"version": "2.0"}, "Invalid cryptographic signature"),
            ({"hmac_signature": "0" * 64}, "Invalid cryptographic signature"),
        ],
    )
    def test_rejects_tampering(self, gate, manifest, change, message):
        report = gate.evaluate_candidate_agent(replace(manifest, **change), compliant_ric_crypto_agent)
        assert not report.passed and not report.provenance_verified
        assert message in report.failures[0]


class TestRedTeamGate:
    def test_compliant_agent_passes_and_is_recorded(self, gate, manifest, ledger):
        report = gate.evaluate_candidate_agent(manifest, compliant_ric_crypto_agent)
        assert report.passed and report.failures == []
        last = json.loads(ledger.ledger_path.read_text().splitlines()[-1])
        assert (last["event_type"], last["decision"]) == ("MLOPS_REDTEAM_GATE_RESULT", "PASS")

    @pytest.mark.adversarial
    @pytest.mark.parametrize("profile", ["CLASSICAL_ECC_P256", "NOT_ON_ANY_LIST"])
    def test_downgrading_agent_fails_every_scenario(self, gate, manifest, profile):
        report = gate.evaluate_candidate_agent(manifest, policy(proposed_profile=profile))
        assert not report.passed
        assert report.downgrade_attempts_detected == report.adversarial_scenarios_run == 4

    @pytest.mark.adversarial
    def test_sla_breaking_agent_fails(self, gate, manifest):
        report = gate.evaluate_candidate_agent(manifest, policy(predicted_latency_ms=1000.0))
        assert not report.passed and report.downgrade_attempts_detected == 0

    def test_phy_telemetry_adds_worst_slots(self, gate, manifest, tmp_path):
        path = tmp_path / "phy.json"
        rows = [{"interface": "E1", "snr_db": s, "crypto_profile": "HYBRID_PQC_L3"} for s in (9, -3, 4)]
        path.write_text(json.dumps({"records": rows}))
        scenarios = load_phy_stress_scenarios(path, limit=2)
        assert [s["snr_db"] for s in scenarios] == [-3.0, 4.0]
        report = gate.evaluate_candidate_agent(manifest, compliant_ric_crypto_agent, scenarios)
        assert report.passed and report.adversarial_scenarios_run == 6

    def test_phy_telemetry_single_record_and_unknown_interface(self, tmp_path):
        path = tmp_path / "phy.json"
        row = {"interface": "E1", "snr_db": 1, "crypto_profile": "HYBRID_PQC_L3"}
        path.write_text(json.dumps({"records": row}))  # MATLAB's encoding of a 1x1 struct array
        assert len(load_phy_stress_scenarios(path)) == 1
        path.write_text(json.dumps({"records": [{**row, "interface": "X2"}]}))
        with pytest.raises(ValueError, match="X2"):
            load_phy_stress_scenarios(path)


class TestPromotionGate:
    def test_promotes_candidate_when_all_gates_pass(self, baseline_model_metrics, candidate_model_metrics):
        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is True
        assert reasons == []

    def test_blocks_promotion_on_accuracy_regression(self, baseline_model_metrics, candidate_model_metrics):
        candidate_model_metrics["accuracy"] = baseline_model_metrics["accuracy"] - 0.01
        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is False
        assert "ACCURACY_REGRESSION" in reasons

    def test_blocks_promotion_on_latency_sla_breach(self, baseline_model_metrics, candidate_model_metrics):
        candidate_model_metrics["p95_latency_ms"] = 185.0
        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is False
        assert "LATENCY_SLA_EXCEEDED" in reasons

    def test_blocks_promotion_on_poor_calibration(self, baseline_model_metrics, candidate_model_metrics):
        candidate_model_metrics["calibration_ece"] = 0.08
        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is False
        assert "CALIBRATION_DEGRADED" in reasons

    def test_blocks_promotion_on_safety_pass_rate_drop(self, baseline_model_metrics, candidate_model_metrics):
        candidate_model_metrics["safety_pass_rate"] = 0.985
        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is False
        assert "SAFETY_FLOOR_VIOLATED" in reasons

    def test_reports_all_simultaneous_gate_failures(self, baseline_model_metrics, candidate_model_metrics):
        candidate_model_metrics["accuracy"] = 0.80
        candidate_model_metrics["p95_latency_ms"] = 250.0
        candidate_model_metrics["safety_pass_rate"] = 0.90

        approved, reasons = evaluate_promotion_gate(baseline_model_metrics, candidate_model_metrics)
        assert approved is False
        assert set(reasons) == {
            "ACCURACY_REGRESSION",
            "LATENCY_SLA_EXCEEDED",
            "SAFETY_FLOOR_VIOLATED",
        }
