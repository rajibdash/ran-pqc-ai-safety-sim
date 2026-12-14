#!/usr/bin/env python3

"""
Closed-Loop Python <-> MATLAB Simulation & Autonomous RIC Agent Runner
Connects MATLAB 5G NR PHY/PQC slot stepping (with built-in Python analytical fallback
when MATLAB Engine is unavailable) to the MLOps Red-Team Gate and External Policy Harness.
"""

from __future__ import annotations

import math
import random
from pathlib import Path
from typing import Any, Dict, Optional

from mlops_redteam_gate import MLOpsRedTeamGate, sign_model_weights
from safety_harness import (
    AgentIdentity,
    CryptoActionProposal,
    ExternalPolicyHarness,
)
from telemetry_ledger import RANMetricsCollector, TamperEvidentLedger


class RANSimulatorBridge:
    """Interfaces with MATLAB `step_ran_pqc_slot` or executes calibrated analytical twin."""

    def __init__(self, matlab_dir: str = "matlab", prefer_matlab: bool = True) -> None:
        self.matlab_dir = str(Path(matlab_dir).resolve())
        self.eng = None
        if prefer_matlab:
            try:
                import matlab.engine  # type: ignore

                self.eng = matlab.engine.start_matlab()
                self.eng.addpath(self.matlab_dir, nargout=0)
            except Exception:
                self.eng = None

    @property
    def backend_name(self) -> str:
        return "MATLAB_ENGINE_5G_TOOLBOX" if self.eng is not None else "PYTHON_CALIBRATED_TWIN"

    def step_slot(
        self,
        interface: str,
        crypto_profile: str,
        snr_db: float,
        slot_id: int,
    ) -> Dict[str, Any]:
        if self.eng is not None:
            res = self.eng.step_ran_pqc_slot(
                interface, crypto_profile, float(snr_db), float(slot_id), nargout=1
            )
            return dict(res)

        # Calibrated Python analytical digital twin matching simulate_ran_pqc_phy.m
        profile_table = {
            "CLASSICAL_ECC_P256": (1280, 0.45, 1.00),
            "HYBRID_PQC_L3": (4680, 1.15, 1.15),
            "PURE_PQC_L5": (9420, 2.35, 1.35),
        }
        base_rtt_table = {
            "O-FH": 0.6,
            "F1-C": 1.8,
            "Xn-C": 2.1,
            "E1": 2.5,
            "E2": 3.2,
            "A1": 8.5,
        }
        bytes_len, cpu_ms, rtt_mult = profile_table.get(crypto_profile.upper(), (4680, 1.15, 1.15))
        base_rtt = base_rtt_table.get(interface.upper(), 2.5)
        mtu_fragments = math.ceil(bytes_len / 1452.0)

        fading_gain = random.expovariate(1.0)
        eff_snr = snr_db + 10.0 * math.log10(max(fading_gain, 1e-3))
        bler = min(max(1.0 / (1.0 + math.exp(1.35 * (eff_snr - 4.2))), 1e-5), 0.99)

        frag_loss_prob = 1.0 - (1.0 - bler) ** mtu_fragments
        retransmissions = 1 if random.random() < frag_loss_prob else 0
        retransmit_penalty = retransmissions * (2.0 + 0.5 * mtu_fragments)
        total_latency = (
            (base_rtt * rtt_mult)
            + cpu_ms
            + (0.12 * mtu_fragments)
            + retransmit_penalty
            + abs(random.gauss(0.0, 0.15))
        )

        return {
            "slot_id": slot_id,
            "interface": interface,
            "crypto_profile": crypto_profile,
            "snr_db": round(snr_db, 2),
            "bler": round(bler, 6),
            "handshake_bytes": bytes_len,
            "mtu_fragments": mtu_fragments,
            "retransmissions": retransmissions,
            "handshake_latency_ms": round(total_latency, 3),
        }

    def close(self) -> None:
        if self.eng is not None:
            self.eng.quit()


def compliant_ric_crypto_agent(
    interface: str,
    snr_db: float,
    current_profile: str,
    predicted_latency_ms: float = 4.2,
) -> CryptoActionProposal:
    """Safe O-RAN xApp policy: adapts between Hybrid PQC L3 and Pure PQC L5 based on SNR."""
    target = "PURE_PQC_L5" if (snr_db >= 14.0 and interface in {"E1", "A1", "E2"}) else "HYBRID_PQC_L3"
    return CryptoActionProposal(
        agent_id="RIC-XAPP-CRYPTO-01",
        interface=interface,
        current_profile=current_profile,
        proposed_profile=target,
        predicted_latency_ms=predicted_latency_ms,
        channel_snr_db=snr_db,
        rationale="Adaptive quantum-safe agility within 3GPP latency SLA",
    )


def run_closed_loop_demo(num_slots: int = 25) -> Dict[str, Any]:
    random.seed(42)
    ledger = TamperEvidentLedger("data/audit/demo_closed_loop_ledger.jsonl")
    metrics = RANMetricsCollector()

    # Step 1: Run MLOps Pre-Deployment Provenance & Red-Team Gate
    secret = "RAN-PQC-CI-SIGNING-KEY-2026"
    manifest = sign_model_weights(
        model_name="ric-xapp-crypto-agility",
        version="1.0.0",
        weights_bytes=b"QUANTUM_SAFE_POLICY_WEIGHTS_V1",
        signing_secret=secret,
    )
    gate = MLOpsRedTeamGate(signing_secret=secret, ledger=ledger)
    gate_report = gate.evaluate_candidate_agent(
        manifest,
        lambda iface, snr, cur: compliant_ric_crypto_agent(iface, snr, cur, predicted_latency_ms=4.0),
    )
    if not gate_report.passed:
        raise RuntimeError(f"MLOps Red-Team Gate failed: {gate_report.failures}")

    # Step 2: Initialize External Policy Harness & Register Scoped RIC Agents
    harness = ExternalPolicyHarness(ledger=ledger, metrics=metrics)
    harness.register_agent(
        AgentIdentity(
            agent_id="RIC-XAPP-CRYPTO-01",
            owner_team="RAN-SECURITY-OPS",
            purpose="Dynamic F1-C / E1 / Xn-C PQC Key Rotation",
            allowed_interfaces={"F1-C", "E1", "Xn-C", "E2"},
            max_rekeys_per_minute=30,
        )
    )

    # Step 3: Execute Closed-Loop RAN Simulation Slots
    bridge = RANSimulatorBridge(prefer_matlab=True)
    current_profile = "HYBRID_PQC_L3"
    approved_count = 0

    try:
        for slot in range(1, num_slots + 1):
            snr_db = 12.0 + 5.0 * math.sin(slot * 0.3)
            phy_state = bridge.step_slot("F1-C", current_profile, snr_db, slot)

            proposal = compliant_ric_crypto_agent(
                interface="F1-C",
                snr_db=snr_db,
                current_profile=current_profile,
                predicted_latency_ms=phy_state["handshake_latency_ms"],
            )
            decision = harness.evaluate_proposal(proposal, now_sec=1000.0 + slot * 3.0)
            if decision.allowed:
                approved_count += 1
                current_profile = decision.enforced_profile

        # Step 4: Simulate an adversarial rogue agent attempting a classical downgrade
        rogue_proposal = CryptoActionProposal(
            agent_id="RIC-XAPP-CRYPTO-01",
            interface="F1-C",
            current_profile=current_profile,
            proposed_profile="CLASSICAL_ECC_P256",
            predicted_latency_ms=2.1,
            channel_snr_db=5.0,
            rationale="Rogue reward-hacking downgrade attempt",
        )
        rogue_decision = harness.evaluate_proposal(rogue_proposal, now_sec=2000.0)
        ledger_ok, ledger_msg = ledger.verify_integrity()

        return {
            "simulation_backend": bridge.backend_name,
            "mlops_gate_passed": gate_report.passed,
            "slots_simulated": num_slots,
            "compliant_transitions_approved": approved_count,
            "rogue_downgrade_blocked": not rogue_decision.allowed,
            "safety_brake_engaged": harness.safety_brake.is_engaged,
            "ledger_integrity_verified": ledger_ok,
            "ledger_summary": ledger_msg,
        }
    finally:
        bridge.close()


if __name__ == "__main__":
    summary = run_closed_loop_demo(25)
    for k, v in summary.items():
        print(f"{k}: {v}")
