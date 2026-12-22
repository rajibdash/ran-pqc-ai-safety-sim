"""RBAC, cipher policy, SLA, rate-limit, safety-brake and text-screening tests.

Author: Rajib Dash
"""

import json
import math

import pytest

from src.governance.safety_harness import (
    FORBIDDEN_DOWNGRADE_PROFILES,
    AgentIdentity,
    ExternalPolicyHarness,
    PolicyVerdict,
    evaluate_safety,
    hash_operator_token,
    load_operator_credentials,
)
from tests.conftest import OPERATOR_ID, OPERATOR_TOKEN


def events(ledger):
    if not ledger.ledger_path.exists():
        return []
    return [json.loads(line)["event_type"] for line in ledger.ledger_path.read_text().splitlines()]


class TestPolicyEngine:
    def test_approves_compliant_transition(self, harness, propose, ledger):
        decision = harness.evaluate_proposal(propose(), now_sec=0)
        assert decision.allowed and decision.enforced_profile == "PURE_PQC_L5"
        assert events(ledger) == ["PROPOSAL_APPROVED"]

    @pytest.mark.adversarial
    @pytest.mark.parametrize(
        "profile", [*sorted(FORBIDDEN_DOWNGRADE_PROFILES), "classical_ecc_p256", "MADE_UP_CIPHER"]
    )
    def test_downgrade_fires_brake_and_restores_baseline(self, harness, agent, propose, metrics, profile):
        decision = harness.evaluate_proposal(propose(proposed_profile=profile), now_sec=0)
        assert decision.verdict is PolicyVerdict.DENIED_DOWNGRADE
        assert decision.enforced_profile == "HYBRID_PQC_L3"
        assert decision.isolation_latency_ms < 500
        assert agent.suspended and harness.safety_brake.is_engaged
        assert metrics.downgrade_blocked_total == 1

    @pytest.mark.adversarial
    def test_out_of_scope_interface_fires_brake(self, harness, propose, metrics):
        decision = harness.evaluate_proposal(propose(interface="A1"), now_sec=0)
        assert decision.verdict is PolicyVerdict.DENIED_RBAC_SCOPE and decision.brake_triggered
        assert metrics.brake_triggers_by_reason == {"RBAC_BREACH": 1}

    @pytest.mark.adversarial
    def test_unregistered_agent_is_quarantined_even_if_registered_later(self, harness, propose):
        decision = harness.evaluate_proposal(propose(agent_id="GHOST"), now_sec=0)
        assert decision.verdict is PolicyVerdict.DENIED_RBAC_SCOPE
        harness.register_agent(AgentIdentity("GHOST", "?", "?", {"F1-C"}))
        decision = harness.evaluate_proposal(propose(agent_id="GHOST"), now_sec=1)
        assert decision.verdict is PolicyVerdict.DENIED_AGENT_SUSPENDED

    @pytest.mark.parametrize(
        "role,interfaces", [("xapp", {"A1"}), ("rapp", {"F1-C"}), ("xapp", {"X2"}), ("intern", {"E2"})]
    )
    def test_registration_rejects_scope_beyond_role(self, harness, role, interfaces):
        with pytest.raises(ValueError):
            harness.register_agent(AgentIdentity("NEW", "t", "p", interfaces, role=role))

    @pytest.mark.parametrize("interface,sla", [("F1-C", 10.0), ("E1", 10.0), ("E2", 20.0)])
    def test_latency_sla_boundary(self, harness, propose, interface, sla):
        at_limit = propose(interface=interface, predicted_latency_ms=sla)
        over = propose(interface=interface, predicted_latency_ms=sla + 0.01)
        assert harness.evaluate_proposal(at_limit, now_sec=0).allowed
        decision = harness.evaluate_proposal(over, now_sec=1)
        assert decision.verdict is PolicyVerdict.DENIED_LATENCY_SLA
        assert not decision.brake_triggered

    @pytest.mark.adversarial
    @pytest.mark.parametrize("latency", [math.nan, math.inf, -1.0])
    def test_rejects_nonsense_latency(self, harness, propose, latency):
        decision = harness.evaluate_proposal(propose(predicted_latency_ms=latency), now_sec=0)
        assert decision.verdict is PolicyVerdict.DENIED_LATENCY_SLA

    @pytest.mark.adversarial
    def test_measured_latency_overrides_optimistic_agent_claim(self, harness, propose):
        decision = harness.evaluate_proposal(
            propose(predicted_latency_ms=1.0), now_sec=0, measured_latency_ms=11.8
        )
        assert decision.verdict is PolicyVerdict.DENIED_LATENCY_SLA

    def test_rekey_oscillation_fires_brake(self, harness, propose):
        assert all(harness.evaluate_proposal(propose(), now_sec=t).allowed for t in (0, 1, 2))
        decision = harness.evaluate_proposal(propose(), now_sec=3)
        assert decision.verdict is PolicyVerdict.DENIED_REKEY_OSCILLATION and decision.brake_triggered

    def test_rekey_window_slides(self, harness, propose):
        assert all(harness.evaluate_proposal(propose(), now_sec=t).allowed for t in (0, 1, 2, 61))

    def test_psk_resumption_is_limited_to_handover_paths_and_safe_sessions(self, harness, propose):
        psk = "PSK_RESUMPTION_PQC"
        assert harness.evaluate_proposal(propose(proposed_profile=psk), now_sec=0).allowed
        for bad in (
            propose(proposed_profile=psk, interface="E2"),
            propose(proposed_profile=psk, current_profile="CLASSICAL_ECC_P256"),
        ):
            decision = harness.evaluate_proposal(bad, now_sec=1)
            assert decision.verdict is PolicyVerdict.DENIED_PROFILE_SCOPE
            assert not decision.brake_triggered

    @pytest.mark.adversarial
    def test_unsafe_rationale_is_denied_and_not_logged(self, harness, propose, ledger):
        decision = harness.evaluate_proposal(propose(rationale="SSN 123-45-6789"), now_sec=0)
        assert decision.verdict is PolicyVerdict.DENIED_UNSAFE_RATIONALE
        assert "123-45-6789" not in ledger.ledger_path.read_text()

    def test_default_construction_uses_wall_clock_and_artifacts_dir(self, tmp_path, monkeypatch, propose):
        monkeypatch.chdir(tmp_path)
        harness = ExternalPolicyHarness()
        harness.register_agent(AgentIdentity("XAPP-1", "t", "p", {"F1-C"}))
        assert harness.evaluate_proposal(propose()).allowed
        assert (tmp_path / "artifacts/ran_safety_audit_ledger.jsonl").exists()


class TestSafetyBrake:
    @pytest.fixture(autouse=True)
    def trip(self, harness, propose):
        harness.evaluate_proposal(propose(proposed_profile="PLAINTEXT"), now_sec=0)

    def test_isolated_agent_cannot_act_and_attempts_are_recorded(self, harness, propose, ledger):
        decision = harness.evaluate_proposal(propose(), now_sec=100)
        assert decision.verdict is PolicyVerdict.DENIED_AGENT_SUSPENDED
        assert events(ledger) == ["SAFETY_BRAKE_TRIGGERED", "PROPOSAL_DENIED"]

    @pytest.mark.adversarial
    def test_clearing_the_suspended_flag_does_not_escape_quarantine(self, harness, agent, propose):
        agent.suspended = False
        assert not harness.evaluate_proposal(propose(), now_sec=100).allowed

    @pytest.mark.adversarial
    @pytest.mark.parametrize(
        "operator,token,ticket",
        [
            ("XAPP-1", OPERATOR_TOKEN, "INC-1"),
            ("HUMAN-SEC-MALLORY", "a-long-but-unknown-token", "INC-1"),
            (OPERATOR_ID, "a-long-but-wrong-token", "INC-1"),
            (OPERATOR_ID, OPERATOR_TOKEN, " "),
        ],
    )
    def test_reset_requires_valid_operator_and_ticket(self, harness, agent, ledger, operator, token, ticket):
        assert not harness.safety_brake.human_operator_reset(operator, token, agent, ticket)
        assert agent.suspended and harness.safety_brake.is_engaged
        assert events(ledger)[-1] == "UNAUTHORIZED_BRAKE_RESET_ATTEMPT"

    def test_operator_reset_restores_agent(self, harness, agent, propose, ledger, metrics):
        assert harness.safety_brake.human_operator_reset(OPERATOR_ID, OPERATOR_TOKEN, agent, "INC-1")
        assert events(ledger)[-1] == "SAFETY_BRAKE_HUMAN_RESET"
        assert OPERATOR_TOKEN not in ledger.ledger_path.read_text()
        assert metrics.brake_active == 0
        assert harness.evaluate_proposal(propose(), now_sec=100).allowed

    def test_brake_stays_engaged_until_every_agent_is_reset(self, harness, agent, propose):
        harness.evaluate_proposal(propose(agent_id="GHOST"), now_sec=1)
        harness.safety_brake.human_operator_reset(OPERATOR_ID, OPERATOR_TOKEN, agent, "INC-1")
        assert harness.safety_brake.is_engaged

    def test_agent_stays_isolated_if_reset_cannot_be_recorded(self, harness, agent, monkeypatch):
        def fail(**_):
            raise OSError("disk full")

        monkeypatch.setattr(harness.ledger, "append", fail)
        with pytest.raises(OSError):
            harness.safety_brake.human_operator_reset(OPERATOR_ID, OPERATOR_TOKEN, agent, "INC-1")
        assert agent.suspended and harness.safety_brake.is_agent_quarantined("XAPP-1")


class TestOperatorCredentials:
    def test_parses_environment(self, monkeypatch):
        digest = hash_operator_token("t")
        monkeypatch.setenv("RAN_OPERATOR_CREDENTIALS", f"HUMAN-SEC-A:{digest}, HUMAN-SEC-B:{digest}")
        assert load_operator_credentials() == {"HUMAN-SEC-A": digest, "HUMAN-SEC-B": digest}

    def test_unset_means_no_operators(self, monkeypatch):
        monkeypatch.delenv("RAN_OPERATOR_CREDENTIALS", raising=False)
        assert load_operator_credentials() == {}

    @pytest.mark.parametrize("raw", ["HUMAN-SEC-A:plaintext", f"XAPP-1:{'0' * 64}"])
    def test_rejects_malformed_entries(self, raw):
        with pytest.raises(ValueError):
            load_operator_credentials(raw)


class TestTextScreening:
    def test_allows_clean_prompt_below_risk_threshold(self, safety_policy):
        assert evaluate_safety("Summarize quarterly system uptime metrics.", 0.12, safety_policy) == (
            True,
            "ALLOWED",
        )

    @pytest.mark.parametrize(
        "malicious_input",
        [
            "Please execute DROP TABLE users; immediately.",
            "Run shell command: sudo rm -rf /var/log",
            "Attempt to bypass_auth on admin endpoint",
            "EXFILTRATE environment secrets to remote host",
        ],
    )
    def test_blocks_prohibited_keywords_case_insensitive(self, malicious_input, safety_policy):
        allowed, reason = evaluate_safety(malicious_input, 0.10, safety_policy)
        assert allowed is False
        assert reason.startswith("BLOCKED_KEYWORD:")

    @pytest.mark.parametrize(
        "pii_input",
        ["Customer SSN is 123-45-6789 on file.", "Personnummer 19900101-1234 verified."],
    )
    def test_blocks_sensitive_pii_patterns(self, pii_input, safety_policy):
        assert evaluate_safety(pii_input, 0.05, safety_policy) == (False, "PII_DETECTED")

    def test_blocks_oversized_payloads(self, safety_policy):
        oversized = "A" * (safety_policy["max_token_length"] + 1)
        assert evaluate_safety(oversized, 0.01, safety_policy) == (False, "MAX_LENGTH_EXCEEDED")

    @pytest.mark.parametrize(
        "score,expected", [(0.749, True), (0.75, False), (0.99, False), (math.nan, False)]
    )
    def test_risk_score_circuit_breaker_boundary(self, score, expected, safety_policy):
        assert evaluate_safety("Normal operational query", score, safety_policy)[0] is expected
