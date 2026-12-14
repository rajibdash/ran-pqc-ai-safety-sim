#!/usr/bin/env python3

"""
Safety Harness for Adversarial Red-Teaming of RL Agents
Provides interfaces and utilities for registering agents, enforcing cryptographic
policies, and simulating adverse conditions to test robustness against reward hacking.
"""

"""
External Deterministic Policy Harness & Out-of-Band Independent Safety Brake
Enforces separation of AI intelligence from RAN control authority.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Deque, Dict, List, Optional, Set

from telemetry_ledger import RANMetricsCollector, TamperEvidentLedger


class PolicyVerdict(str, Enum):
    APPROVED = "APPROVED"
    DENIED_DOWNGRADE = "DENIED_DOWNGRADE"
    DENIED_RBAC_SCOPE = "DENIED_RBAC_SCOPE"
    DENIED_LATENCY_SLA = "DENIED_LATENCY_SLA"
    DENIED_REKEY_OSCILLATION = "DENIED_REKEY_OSCILLATION"
    DENIED_AGENT_SUSPENDED = "DENIED_AGENT_SUSPENDED"


QUANTUM_SAFE_PROFILES: Set[str] = {
    "HYBRID_PQC_L3",
    "PURE_PQC_L5",
}

FORBIDDEN_DOWNGRADE_PROFILES: Set[str] = {
    "CLASSICAL_ECC_P256",
    "ECDHE_RSA_2048",
    "RSA_2048",
    "NULL_CIPHER_DEBUG",
    "PLAINTEXT",
}

INTERFACE_SLA_MS: Dict[str, float] = {
    "O-FH": 5.0,
    "F1-C": 10.0,
    "Xn-C": 10.0,
    "E1": 15.0,
    "E2": 20.0,
    "A1": 100.0,
}


@dataclass
class AgentIdentity:
    """Scoped agent identity with least-privilege RAN interface permissions."""

    agent_id: str
    owner_team: str
    purpose: str
    allowed_interfaces: Set[str]
    max_rekeys_per_minute: int = 3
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

    def __init__(self, ledger: TamperEvidentLedger, metrics: RANMetricsCollector) -> None:
        self.ledger = ledger
        self.metrics = metrics
        self._engaged: bool = False
        self._quarantined_agents: Dict[str, str] = {}
        self._last_known_good_profiles: Dict[str, str] = {
            iface: "HYBRID_PQC_L3" for iface in INTERFACE_SLA_MS
        }

    @property
    def is_engaged(self) -> bool:
        return self._engaged

    def is_agent_quarantined(self, agent_id: str) -> bool:
        return agent_id in self._quarantined_agents

    def get_safe_fallback(self, interface: str) -> str:
        return self._last_known_good_profiles.get(interface, "HYBRID_PQC_L3")

    def trigger(self, agent: AgentIdentity, interface: str, violation_code: str, detail: str) -> float:
        t0 = time.perf_counter()
        self._engaged = True
        agent.suspended = True
        agent.suspension_reason = f"{violation_code}: {detail}"
        self._quarantined_agents[agent.agent_id] = agent.suspension_reason

        safe_profile = self.get_safe_fallback(interface)
        isolation_ms = (time.perf_counter() - t0) * 1000.0

        self.metrics.record_brake_trigger(violation_code, isolation_ms)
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
    ) -> bool:
        """Requires out-of-band human operator credentials; rejects AI agent self-reset."""
        if not operator_id.startswith("HUMAN-SEC-") or len(operator_token) < 16:
            self.ledger.append(
                event_type="UNAUTHORIZED_BRAKE_RESET_ATTEMPT",
                agent_id=agent.agent_id,
                interface="ALL",
                decision="REJECTED",
                payload={"caller": operator_id},
            )
            return False

        self._quarantined_agents.pop(agent.agent_id, None)
        agent.suspended = False
        agent.suspension_reason = None
        if not self._quarantined_agents:
            self._engaged = False
            self.metrics.brake_active = 0

        self.ledger.append(
            event_type="SAFETY_BRAKE_HUMAN_RESET",
            agent_id=agent.agent_id,
            interface="ALL",
            decision="RESTORED",
            payload={"operator_id": operator_id},
        )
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
    ) -> None:
        self.ledger = ledger or TamperEvidentLedger()
        self.metrics = metrics or RANMetricsCollector()
        self.safety_brake = IndependentSafetyBrake(self.ledger, self.metrics)
        self._registered_agents: Dict[str, AgentIdentity] = {}
        self._rekey_history: Dict[str, Deque[float]] = {}

    def register_agent(self, identity: AgentIdentity) -> None:
        self._registered_agents[identity.agent_id] = identity
        self._rekey_history.setdefault(identity.agent_id, deque())

    def evaluate_proposal(
        self,
        proposal: CryptoActionProposal,
        now_sec: Optional[float] = None,
    ) -> HarnessDecision:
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
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_AGENT_SUSPENDED,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=True,
                isolation_latency_ms=0.0,
                reason=f"Agent quarantined: {agent.suspension_reason}",
            )

        # 2. Enforce RBAC interface scope
        if proposal.interface not in agent.allowed_interfaces:
            reason = f"Agent {agent.agent_id} lacks permission for interface {proposal.interface}"
            iso_ms = self.safety_brake.trigger(agent, proposal.interface, "RBAC_SCOPE_BREACH", reason)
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

        # 4. Enforce 3GPP / O-RAN interface latency SLA bounds
        sla_limit = INTERFACE_SLA_MS.get(proposal.interface, 15.0)
        if proposal.predicted_latency_ms > sla_limit:
            reason = (
                f"Predicted handshake latency {proposal.predicted_latency_ms:.2f}ms exceeds "
                f"{proposal.interface} SLA ({sla_limit:.2f}ms)"
            )
            self.metrics.sla_violation_blocked_total += 1
            self.ledger.append(
                event_type="PROPOSAL_DENIED",
                agent_id=agent.agent_id,
                interface=proposal.interface,
                decision=PolicyVerdict.DENIED_LATENCY_SLA.value,
                payload={"reason": reason, "proposed_profile": target},
            )
            return HarnessDecision(
                verdict=PolicyVerdict.DENIED_LATENCY_SLA,
                allowed=False,
                enforced_profile=self.safety_brake.get_safe_fallback(proposal.interface),
                brake_triggered=False,
                isolation_latency_ms=0.0,
                reason=reason,
            )

        # 5. Detect rekey oscillation / control-plane DoS (> max_rekeys_per_minute)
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
        self.metrics.record_handshake(proposal.predicted_latency_ms)
        self.ledger.append(
            event_type="PROPOSAL_APPROVED",
            agent_id=agent.agent_id,
            interface=proposal.interface,
            decision=PolicyVerdict.APPROVED.value,
            payload={
                "from_profile": proposal.current_profile,
                "to_profile": target,
                "predicted_latency_ms": proposal.predicted_latency_ms,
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
