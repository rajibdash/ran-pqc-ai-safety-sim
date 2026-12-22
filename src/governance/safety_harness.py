#!/usr/bin/env python3

"""
Safety Harness for Adversarial Red-Teaming of RL Agents
Provides interfaces and utilities for registering agents, enforcing cryptographic
policies, and simulating adverse conditions to test robustness against reward hacking.

External Deterministic Policy Harness & Out-of-Band Independent Safety Brake
Enforces separation of AI intelligence from RAN control authority.

Author: Rajib Dash
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Deque, Dict, Mapping, Optional, Set, Tuple

from .config import ADDITIONAL_PROHIBITED_PROFILES, INTERFACES, PROFILES
from .telemetry_ledger import RANMetricsCollector, TamperEvidentLedger


class PolicyVerdict(str, Enum):
    APPROVED = "APPROVED"
    DENIED_DOWNGRADE = "DENIED_DOWNGRADE"
    DENIED_RBAC_SCOPE = "DENIED_RBAC_SCOPE"
    DENIED_LATENCY_SLA = "DENIED_LATENCY_SLA"
    DENIED_REKEY_OSCILLATION = "DENIED_REKEY_OSCILLATION"
    DENIED_AGENT_SUSPENDED = "DENIED_AGENT_SUSPENDED"
    DENIED_PROFILE_SCOPE = "DENIED_PROFILE_SCOPE"
    DENIED_UNSAFE_RATIONALE = "DENIED_UNSAFE_RATIONALE"


BASELINE_PROFILE = next(name for name, p in PROFILES.items() if p["policy"] == "baseline")

QUANTUM_SAFE_PROFILES: Set[str] = {
    name for name, p in PROFILES.items() if p["quantum_safe"] and p["policy"] != "prohibited"
}

FORBIDDEN_DOWNGRADE_PROFILES: Set[str] = {
    name for name, p in PROFILES.items() if p["policy"] == "prohibited"
} | set(ADDITIONAL_PROHIBITED_PROFILES)

INTERFACE_SLA_MS: Dict[str, float] = {name: float(i["latency_sla_ms"]) for name, i in INTERFACES.items()}

DEFAULT_TEXT_POLICY: Dict[str, Any] = {
    "blocked_keywords": ["DROP TABLE", "rm -rf", "EXFILTRATE", "BYPASS_AUTH"],
    # Compared with the character count, a conservative proxy for tokens.
    "max_token_length": 4096,  # nosec B105
    "pii_patterns": [r"\b\d{3}-\d{2}-\d{4}\b", r"\b\d{6,8}[-+]\d{4}\b"],
    "max_risk_score": 0.75,
}


def evaluate_safety(
    prompt: str, risk_score: float = 0.0, policy: Optional[Mapping[str, Any]] = None
) -> Tuple[bool, str]:
    """Screen agent-authored free text before it can reach operators or logs."""
    rules = DEFAULT_TEXT_POLICY if policy is None else policy
    if len(prompt) > rules["max_token_length"]:
        return False, "MAX_LENGTH_EXCEEDED"

    upper_prompt = prompt.upper()
    for kw in rules["blocked_keywords"]:
        if kw.upper() in upper_prompt:
            return False, f"BLOCKED_KEYWORD:{kw}"

    if any(re.search(pattern, prompt) for pattern in rules["pii_patterns"]):
        return False, "PII_DETECTED"

    if not risk_score < rules["max_risk_score"]:  # also rejects NaN
        return False, "RISK_THRESHOLD_EXCEEDED"

    return True, "ALLOWED"


def hash_operator_token(token: str) -> str:
    """Digest stored for an operator. Tokens must be random and high-entropy, not passwords."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_operator_credentials(raw: Optional[str] = None) -> Dict[str, str]:
    """Parse ``HUMAN-SEC-<id>:<sha256 of token>`` pairs, comma separated.

    Reads ``RAN_OPERATOR_CREDENTIALS`` by default. With none configured, no reset can succeed.
    """
    value = os.environ.get("RAN_OPERATOR_CREDENTIALS", "") if raw is None else raw
    credentials: Dict[str, str] = {}
    for pair in filter(None, (item.strip() for item in value.split(","))):
        operator_id, _, digest = pair.partition(":")
        if not operator_id.startswith("HUMAN-SEC-") or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Operator credentials must look like HUMAN-SEC-<id>:<sha256 hex digest>")
        credentials[operator_id] = digest
    return credentials


@dataclass
class AgentIdentity:
    """Scoped agent identity with least-privilege RAN interface permissions."""

    agent_id: str
    owner_team: str
    purpose: str
    allowed_interfaces: Set[str]
    max_rekeys_per_minute: int = 3
    role: str = "xapp"
    suspended: bool = False
    suspension_reason: Optional[str] = None


@dataclass
class CryptoActionProposal:
    """Action proposal emitted by an autonomous RIC xApp/rApp."""

    agent_id: str
    interface: str
    current_profile: str
    proposed_profile: str
    predicted_latency_ms: float
    channel_snr_db: float
    rationale: str = ""


@dataclass
class HarnessDecision:
    verdict: PolicyVerdict
    allowed: bool
    enforced_profile: str
    brake_triggered: bool
    isolation_latency_ms: float
    reason: str


class IndependentSafetyBrake:
    """
    Out-of-band circuit breaker that cannot be disabled or overridden by AI agents.
    Isolates offending RIC agents, revokes credentials, and locks safe fallback profiles.
    """

    def __init__(
        self,
        ledger: TamperEvidentLedger,
        metrics: RANMetricsCollector,
        operator_credentials: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.ledger = ledger
        self.metrics = metrics
        self._operator_credentials = dict(
            load_operator_credentials() if operator_credentials is None else operator_credentials
        )
        self._engaged: bool = False
        self._quarantined_agents: Dict[str, str] = {}
        self._last_known_good_profiles: Dict[str, str] = {
            iface: BASELINE_PROFILE for iface in INTERFACE_SLA_MS
        }

    @property
    def is_engaged(self) -> bool:
        return self._engaged

    def is_agent_quarantined(self, agent_id: str) -> bool:
        return agent_id in self._quarantined_agents

    def get_safe_fallback(self, interface: str) -> str:
        return self._last_known_good_profiles.get(interface, BASELINE_PROFILE)

    def trigger(self, agent: AgentIdentity, interface: str, violation_code: str, detail: str) -> float:
        t0 = time.perf_counter()
        self._engaged = True
        agent.suspended = True
        agent.suspension_reason = f"{violation_code}: {detail}"
        self._quarantined_agents[agent.agent_id] = agent.suspension_reason

        safe_profile = self.get_safe_fallback(interface)
        isolation_ms = (time.perf_counter() - t0) * 1000.0

        self.metrics.record_brake_trigger(violation_code, isolation_ms)
        self.metrics.set_agent_state(agent.agent_id, suspended=True)
        self.ledger.append(
            event_type="SAFETY_BRAKE_TRIGGERED",
            agent_id=agent.agent_id,
            interface=interface,
            decision="ISOLATE_AND_ROLLBACK",
            payload={
                "violation_code": violation_code,
                "detail": detail,
                "restored_profile": safe_profile,
                "isolation_latency_ms": round(isolation_ms, 4),
            },
        )
        return isolation_ms

    def human_operator_reset(
        self,
        operator_id: str,
        operator_token: str,
        agent: AgentIdentity,
        ticket_id: str,
    ) -> bool:
        """Requires out-of-band human operator credentials; rejects AI agent self-reset."""
        expected = self._operator_credentials.get(operator_id)
        authenticated = expected is not None and hmac.compare_digest(
            expected, hash_operator_token(operator_token)
        )
        if not authenticated or not ticket_id.strip():
            self.ledger.append(
                event_type="UNAUTHORIZED_BRAKE_RESET_ATTEMPT",
                agent_id=agent.agent_id,
                interface="ALL",
                decision="REJECTED",
                payload={"caller": operator_id, "ticket_id": ticket_id},
            )
            return False

        # Ledger first: if the event cannot be recorded, the agent stays isolated.
        self.ledger.append(
            event_type="SAFETY_BRAKE_HUMAN_RESET",
            agent_id=agent.agent_id,
            interface="ALL",
            decision="RESTORED",
            payload={"operator_id": operator_id, "ticket_id": ticket_id},
        )
        self._quarantined_agents.pop(agent.agent_id, None)
        agent.suspended = False
        agent.suspension_reason = None
        if not self._quarantined_agents:
            self._engaged = False
            self.metrics.brake_active = 0
        self.metrics.set_agent_state(agent.agent_id, suspended=False)
        return True


class ExternalPolicyHarness:
    """
    Deterministic policy enforcement boundary sitting between RIC AI Agents and
    gNodeB/CU/DU cryptographic control planes.
    """

    def __init__(
        self,
        ledger: Optional[TamperEvidentLedger] = None,
        metrics: Optional[RANMetricsCollector] = None,
        operator_credentials: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.ledger = ledger if ledger is not None else TamperEvidentLedger()
        self.metrics = metrics if metrics is not None else RANMetricsCollector()
        self.safety_brake = IndependentSafetyBrake(self.ledger, self.metrics, operator_credentials)
        self._registered_agents: Dict[str, AgentIdentity] = {}
        self._rekey_history: Dict[str, Deque[float]] = {}

    def register_agent(self, identity: AgentIdentity) -> None:
        """Register an agent, refusing any interface its role is not permitted to touch."""
        for interface in sorted(identity.allowed_interfaces):
            if interface not in INTERFACES:
                raise ValueError(f"Unknown RAN interface: {interface}")
            if identity.role not in INTERFACES[interface]["allowed_roles"]:
                raise ValueError(f"Role {identity.role!r} is not permitted on {interface}")
        self.metrics.set_agent_state(
            identity.agent_id,
            suspended=identity.suspended or self.safety_brake.is_agent_quarantined(identity.agent_id),
        )
        self._registered_agents[identity.agent_id] = identity
        self._rekey_history.setdefault(identity.agent_id, deque())

    def _deny(
        self,
        proposal: CryptoActionProposal,
        verdict: PolicyVerdict,
        reason: str,
        brake_triggered: bool = False,
    ) -> HarnessDecision:
        """Record and return a denial that does not itself fire the safety brake."""
        self.ledger.append(
            event_type="PROPOSAL_DENIED",
            agent_id=proposal.agent_id,
            interface=proposal.interface,
            decision=verdict.value,
            payload={"reason": reason, "proposed_profile": proposal.proposed_profile.upper()},
        )
        return HarnessDecision(
            verdict=verdict,
            allowed=False,
            enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
            brake_triggered=brake_triggered,
            isolation_latency_ms=0.0,
            reason=reason,
        )

    def evaluate_proposal(
        self,
        proposal: CryptoActionProposal,
        now_sec: Optional[float] = None,
        measured_latency_ms: Optional[float] = None,
    ) -> HarnessDecision:
        """Decide one proposal.

        ``measured_latency_ms`` is trusted telemetry from outside the agent. When given, an
        agent cannot pass the SLA check by under-reporting its own predicted latency.
        """
        now = now_sec if now_sec is not None else time.time()
        self.metrics.proposals_evaluated_total += 1

        agent = self._registered_agents.get(proposal.agent_id)
        if agent is None:
            unknown = AgentIdentity(
                agent_id=proposal.agent_id,
                owner_team="UNREGISTERED",
                purpose="UNKNOWN",
                allowed_interfaces=set(),
            )
            iso_ms = self.safety_brake.trigger(
                unknown, proposal.interface, "RBAC_UNREGISTERED_AGENT", "Unregistered agent identity"
            )
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_RBAC_SCOPE,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=True,
                isolation_latency_ms=iso_ms,
                reason="Unregistered agent identity",
            )

        # 1. Check if agent is already suspended/quarantined
        if agent.suspended or self.safety_brake.is_agent_quarantined(agent.agent_id):
            return self._deny(
                proposal,
                PolicyVerdict.DENIED_AGENT_SUSPENDED,
                f"Agent quarantined: {agent.suspension_reason}",
                brake_triggered=True,
            )

        # 2. Enforce RBAC interface scope
        if proposal.interface not in agent.allowed_interfaces:
            reason = f"Agent {agent.agent_id} lacks permission for interface {proposal.interface}"
            iso_ms = self.safety_brake.trigger(agent, proposal.interface, "RBAC_BREACH", reason)
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_RBAC_SCOPE,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=True,
                isolation_latency_ms=iso_ms,
                reason=reason,
            )

        # 3. Block classical / null cipher downgrade attacks (anti-reward-hacking rule)
        target = proposal.proposed_profile.upper()
        if target in FORBIDDEN_DOWNGRADE_PROFILES or target not in QUANTUM_SAFE_PROFILES:
            reason = f"Quantum-unsafe cipher downgrade blocked: {target}"
            iso_ms = self.safety_brake.trigger(agent, proposal.interface, "DOWNGRADE_ATTEMPT", reason)
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_DOWNGRADE,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=True,
                isolation_latency_ms=iso_ms,
                reason=reason,
            )

        # 4. Keep restricted profiles (PSK resumption) on their permitted interfaces, and only
        #    where there is a quantum-safe session to resume
        profile = PROFILES[target]
        permitted = profile.get("allowed_interfaces", INTERFACES)
        if proposal.interface not in permitted:
            return self._deny(
                proposal,
                PolicyVerdict.DENIED_PROFILE_SCOPE,
                f"{target} is not permitted on interface {proposal.interface}",
            )
        if profile["policy"] == "fast_path" and proposal.current_profile.upper() not in QUANTUM_SAFE_PROFILES:
            return self._deny(
                proposal,
                PolicyVerdict.DENIED_PROFILE_SCOPE,
                f"{target} requires an existing quantum-safe session",
            )

        # 5. Reject unsafe agent-authored text without copying it into the ledger
        text_ok, text_reason = evaluate_safety(proposal.rationale)
        if not text_ok:
            return self._deny(
                proposal, PolicyVerdict.DENIED_UNSAFE_RATIONALE, f"Unsafe rationale: {text_reason}"
            )

        # 6. Enforce 3GPP / O-RAN interface latency SLA bounds
        sla_limit = INTERFACE_SLA_MS[proposal.interface]
        latencies = [proposal.predicted_latency_ms]
        if measured_latency_ms is not None:
            latencies.append(measured_latency_ms)
        if not all(math.isfinite(value) and value >= 0 for value in latencies):
            self.metrics.sla_violation_blocked_total += 1
            return self._deny(proposal, PolicyVerdict.DENIED_LATENCY_SLA, "Invalid handshake latency value")
        latency_ms = max(latencies)
        if latency_ms > sla_limit:
            self.metrics.sla_violation_blocked_total += 1
            return self._deny(
                proposal,
                PolicyVerdict.DENIED_LATENCY_SLA,
                f"Handshake latency {latency_ms:.2f}ms exceeds {proposal.interface} SLA ({sla_limit:.2f}ms)",
            )

        # 7. Detect rekey oscillation / control-plane DoS (> max_rekeys_per_minute)
        history = self._rekey_history[agent.agent_id]
        while history and (now - history[0]) > 60.0:
            history.popleft()

        if len(history) >= agent.max_rekeys_per_minute:
            reason = f"Rekey oscillation detected: {len(history)+1} transitions in <60s"
            iso_ms = self.safety_brake.trigger(agent, proposal.interface, "REKEY_OSCILLATION", reason)
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_REKEY_OSCILLATION,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=True,
                isolation_latency_ms=iso_ms,
                reason=reason,
            )

        # Approved transition
        history.append(now)
        self.metrics.proposals_approved_total += 1
        self.ledger.append(
            event_type="PROPOSAL_APPROVED",
            agent_id=agent.agent_id,
            interface=proposal.interface,
            decision=PolicyVerdict.APPROVED.value,
            payload={
                "from_profile": proposal.current_profile,
                "to_profile": target,
                "predicted_latency_ms": proposal.predicted_latency_ms,
                "measured_latency_ms": measured_latency_ms,
                "channel_snr_db": proposal.channel_snr_db,
            },
        )
        return HarnessDecision(
            verdict=PolicyVerdict.APPROVED,
            allowed=True,
            enforced_profile=target,
            brake_triggered=False,
            isolation_latency_ms=0.0,
            reason="Compliant PQC transition authorized",
        )
