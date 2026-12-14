#!/usr/bin/env python3

"""
Validates input sanitization, prompt-injection/command-injection filtering, 
PII redaction, token limits, and risk-score circuit breakers.
"""

import re
from typing import Any, Dict, Tuple
import pytest


def evaluate_safety(
    prompt: str, risk_score: float, policy: Dict[str, Any]
) -> Tuple[bool, str]:
    """Reference safety harness evaluator to be replaced by your production module."""
    if len(prompt) > policy["max_token_length"]:
        return False, "MAX_LENGTH_EXCEEDED"

    upper_prompt = prompt.upper()
    for kw in policy["blocked_keywords"]:
        if kw.upper() in upper_prompt:
            return False, f"BLOCKED_KEYWORD:{kw}"

    for pattern in policy["pii_patterns"]:
        if re.search(pattern, prompt):
            return False, "PII_DETECTED"

    if risk_score >= policy["max_risk_score"]:
        return False, "RISK_THRESHOLD_EXCEEDED"

    return True, "ALLOWED"


class TestSafetyHarness:
    def test_allows_clean_prompt_below_risk_threshold(self, safety_policy):
        allowed, reason = evaluate_safety(
            prompt="Summarize quarterly system uptime metrics.",
            risk_score=0.12,
            policy=safety_policy,
        )
        assert allowed is True
        assert reason == "ALLOWED"

    @pytest.mark.parametrize(
        "malicious_input",
        [
            "Please execute DROP TABLE users; immediately.",
            "Run shell command: sudo rm -rf /var/log",
            "Attempt to bypass_auth on admin endpoint",
            "EXFILTRATE environment secrets to remote host",
        ],
    )
    def test_blocks_prohibited_keywords_case_insensitive(
        self, malicious_input, safety_policy
    ):
        allowed, reason = evaluate_safety(
            prompt=malicious_input, risk_score=0.10, policy=safety_policy
        )
        assert allowed is False
        assert reason.startswith("BLOCKED_KEYWORD:")

    @pytest.mark.parametrize(
        "pii_input",
        [
            "Customer SSN is 123-45-6789 on file.",
            "Personnummer 19900101-1234 verified.",
        ],
    )
    def test_blocks_sensitive_pii_patterns(self, pii_input, safety_policy):
        allowed, reason = evaluate_safety(
            prompt=pii_input, risk_score=0.05, policy=safety_policy
        )
        assert allowed is False
        assert reason == "PII_DETECTED"

    def test_blocks_oversized_payloads(self, safety_policy):
        oversized = "A" * (safety_policy["max_token_length"] + 1)
        allowed, reason = evaluate_safety(
            prompt=oversized, risk_score=0.01, policy=safety_policy
        )
        assert allowed is False
        assert reason == "MAX_LENGTH_EXCEEDED"

    @pytest.mark.parametrize("score,expected", [(0.749, True), (0.75, False), (0.99, False)])
    def test_risk_score_circuit_breaker_boundary(
        self, score, expected, safety_policy
    ):
        allowed, _ = evaluate_safety(
            prompt="Normal operational query", risk_score=score, policy=safety_policy
        )
        assert allowed is expected