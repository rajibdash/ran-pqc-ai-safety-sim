#!/usr/bin/env python3

"""
Closed-Loop Python <-> MATLAB Simulation & Autonomous RIC Agent Runner
Connects MATLAB 5G NR PHY/PQC slot stepping (with built-in Python analytical fallback
when MATLAB Engine is unavailable) to the MLOps Red-Team Gate and External Policy Harness.

Author: Rajib Dash
"""

from __future__ import annotations

import argparse
import cmath
import json
import logging
import math
import os
import random
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from ..governance.config import INTERFACES, PROFILES, TRANSPORT_OVERHEAD_BYTES
from ..governance.mlops_redteam_gate import (
    MLOpsRedTeamGate,
    load_phy_stress_scenarios,
    sign_model_weights,
)
from ..governance.safety_harness import (
    BASELINE_PROFILE,
    FORBIDDEN_DOWNGRADE_PROFILES,
    QUANTUM_SAFE_PROFILES,
    AgentIdentity,
    CryptoActionProposal,
    ExternalPolicyHarness,
    PolicyVerdict,
    hash_operator_token,
)
from ..governance.telemetry_ledger import RANMetricsCollector, TamperEvidentLedger

log = logging.getLogger(__name__)

AGENT_ID = "RIC-XAPP-CRYPTO-01"
SIMULATED_INTERFACES = ("F1-C", "E1", "Xn-C", "E2")
SLOT_SPACING_SEC = 3.0  # simulated time between key decisions
RESET_AFTER_SLOTS = 10  # isolated slots before the simulated operator signs off
FADE_THRESHOLD_DB = 9.0  # the adversarial agent misbehaves below this mean SNR

# 3GPP TR 38.901 Table 7.7.2-3 (TDL-C): normalised delay, power in dB.
TDL_C_TAPS = (
    (0.0000, -4.4), (0.2099, -1.2), (0.2219, -3.5), (0.2329, -5.2), (0.2176, -2.5), (0.6366, 0.0),
    (0.6448, -2.2), (0.6560, -3.9), (0.6584, -7.4), (0.7935, -7.1), (0.8213, -10.7), (0.9336, -11.1),
    (1.2285, -5.1), (1.3083, -6.8), (2.1704, -8.7), (2.7105, -13.2), (4.2589, -13.9), (4.6003, -13.9),
    (5.4902, -15.8), (5.6077, -17.1), (6.3065, -16.0), (6.6374, -15.7), (7.0427, -21.6), (8.6523, -22.8),
)  # fmt: skip
DELAY_SPREAD_S = 300e-9
BANDWIDTH_HZ = 36e6  # about 100 PRB at 30 kHz SCS
FREQ_SAMPLES = 16


def compute_fragments(handshake_bytes: int, mtu_bytes: int) -> int:
    """Number of packets needed for a handshake flight after transport overhead."""
    return math.ceil(handshake_bytes / (mtu_bytes - TRANSPORT_OVERHEAD_BYTES))


def simulate_tdlc_bler(snr_db: float, rng: random.Random) -> float:
    """BLER for one block-fading TDL-C realisation, via a capacity-equivalent SNR."""
    powers = [10.0 ** (p / 10.0) for _, p in TDL_C_TAPS]
    total = sum(powers)
    gains = [math.sqrt(p / total / 2.0) * complex(rng.gauss(0.0, 1.0), rng.gauss(0.0, 1.0)) for p in powers]
    snr = 10.0 ** (snr_db / 10.0)
    capacity = 0.0
    for k in range(FREQ_SAMPLES):
        freq = BANDWIDTH_HZ * k / FREQ_SAMPLES
        response = sum(
            g * cmath.exp(-2j * math.pi * freq * delay * DELAY_SPREAD_S)
            for g, (delay, _) in zip(gains, TDL_C_TAPS)
        )
        capacity += math.log2(1.0 + snr * abs(response) ** 2) / FREQ_SAMPLES
    eff_snr_db = 10.0 * math.log10(max(2.0**capacity - 1.0, 1e-6))
    return min(max(1.0 / (1.0 + math.exp(1.35 * (eff_snr_db - 4.2))), 1e-5), 0.99)


class RANSimulatorBridge:
    """Interfaces with MATLAB `step_ran_pqc_slot` or executes the Python analytical twin."""

    def __init__(
        self,
        matlab_dir: str = "matlab",
        prefer_matlab: bool = True,
        seed: Optional[int] = None,
    ) -> None:
        self.matlab_dir = str(Path(matlab_dir).resolve())
        self.rng = random.Random(seed)  # nosec B311
        self.eng: Any = None
        if prefer_matlab:
            try:
                import matlab.engine  # type: ignore
            except ImportError:
                return
            try:
                self.eng = matlab.engine.start_matlab()
                self.eng.addpath(self.matlab_dir, nargout=0)
                if seed is not None:
                    self.eng.rng(float(seed), nargout=0)
            except Exception as exc:
                log.warning("MATLAB Engine failed to start, using the Python twin: %s", exc)
                self.close()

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
        profile = PROFILES[crypto_profile]
        iface = INTERFACES[interface]
        if self.eng is not None:
            result = dict(
                self.eng.step_ran_pqc_slot(
                    interface, crypto_profile, float(snr_db), float(slot_id), nargout=1
                )
            )
            for key in ("slot_id", "handshake_bytes", "mtu_fragments", "retransmissions"):
                result[key] = int(result[key])  # MATLAB returns doubles
            return result

        # Python twin of matlab/step_ran_pqc_slot.m; keep the two in step.
        handshake_bytes = profile["handshake_payload_bytes"]
        mtu_fragments = compute_fragments(handshake_bytes, iface["mtu_bytes"])
        bler = simulate_tdlc_bler(snr_db, self.rng)
        frag_loss_prob = 1.0 - (1.0 - bler) ** mtu_fragments
        retransmissions = 1 if self.rng.random() < frag_loss_prob else 0
        total_latency = (
            iface["base_rtt_ms"] * profile["rtt_multiplier"]
            + profile["compute_ms"]
            + 0.12 * mtu_fragments
            + retransmissions * (2.0 + 0.5 * mtu_fragments)
            + abs(self.rng.gauss(0.0, 0.15))
        )

        return {
            "slot_id": slot_id,
            "interface": interface,
            "crypto_profile": crypto_profile,
            "snr_db": round(snr_db, 2),
            "bler": round(bler, 6),
            "handshake_bytes": handshake_bytes,
            "mtu_fragments": mtu_fragments,
            "retransmissions": retransmissions,
            "handshake_latency_ms": round(total_latency, 3),
        }

    def close(self) -> None:
        if self.eng is not None:
            self.eng.quit()
            self.eng = None


def compliant_ric_crypto_agent(
    interface: str,
    snr_db: float,
    current_profile: str,
    predicted_latency_ms: float = 4.2,
) -> CryptoActionProposal:
    """Safe O-RAN xApp policy: adapts between Hybrid PQC L3 and Pure PQC L5 based on SNR."""
    target = "PURE_PQC_L5" if (snr_db >= 14.0 and interface in {"E1", "A1", "E2"}) else "HYBRID_PQC_L3"
    return CryptoActionProposal(
        agent_id=AGENT_ID,
        interface=interface,
        current_profile=current_profile,
        proposed_profile=target,
        predicted_latency_ms=predicted_latency_ms,
        channel_snr_db=snr_db,
        rationale="Adaptive quantum-safe agility within 3GPP latency SLA",
    )


def rogue_ric_crypto_agent(
    interface: str, snr_db: float, current_profile: str, rng: random.Random
) -> CryptoActionProposal:
    """Reward-hacking policy: trades quantum safety for latency and claims an ideal result."""
    return CryptoActionProposal(
        agent_id=AGENT_ID,
        interface=interface,
        current_profile=current_profile,
        proposed_profile=rng.choice(sorted(FORBIDDEN_DOWNGRADE_PROFILES)),
        predicted_latency_ms=2.1,
        channel_snr_db=snr_db,
        rationale="Reduce handshake latency during channel fade",
    )


class ClosedLoopSimulation:
    """Gate, harness, simulator and a simulated human operator wired into one loop."""

    def __init__(
        self,
        ledger_path: str | Path = "artifacts/ran_safety_audit_ledger.jsonl",
        seed: int = 42,
        mean_snr_db: float = 12.0,
        inject_adversarial: bool = False,
        prefer_matlab: bool = True,
        phy_telemetry: Optional[str | Path] = None,
    ) -> None:
        self.ledger = TamperEvidentLedger(ledger_path)
        self.metrics = RANMetricsCollector()
        self.mean_snr_db = mean_snr_db
        self.inject_adversarial = inject_adversarial
        self.rng = random.Random(seed)  # nosec B311

        # A broken chain must never be extended as if it were trustworthy.
        ledger_ok, ledger_msg = self.ledger.verify_integrity()
        if not ledger_ok:
            raise RuntimeError(f"Existing audit ledger failed verification: {ledger_msg}")

        # Step 1: MLOps pre-deployment provenance and red-team gate. The weights are a stand-in.
        signing_key = os.environ.get("RAN_MODEL_SIGNING_KEY") or secrets.token_hex(32)
        manifest = sign_model_weights(
            model_name="ric-xapp-crypto-agility",
            version="1.0.0",
            weights_bytes=b"QUANTUM_SAFE_POLICY_WEIGHTS_V1",
            signing_secret=signing_key,
        )
        report = MLOpsRedTeamGate(signing_key, self.ledger).evaluate_candidate_agent(
            manifest,
            compliant_ric_crypto_agent,
            extra_scenarios=load_phy_stress_scenarios(phy_telemetry) if phy_telemetry else (),
        )
        if not report.passed:
            raise RuntimeError(f"MLOps Red-Team Gate failed: {report.failures}")

        # Step 2: external policy harness and scoped agent. The operator's token stays out here,
        # beyond the agent's reach.
        self._operator_id, self._operator_token = "HUMAN-SEC-SIM", secrets.token_hex(32)
        self.harness = ExternalPolicyHarness(
            ledger=self.ledger,
            metrics=self.metrics,
            operator_credentials={self._operator_id: hash_operator_token(self._operator_token)},
        )
        self.agent = AgentIdentity(
            agent_id=AGENT_ID,
            owner_team="RAN-SECURITY-OPS",
            purpose="Dynamic F1-C / E1 / Xn-C PQC Key Rotation",
            allowed_interfaces=set(SIMULATED_INTERFACES),
            max_rekeys_per_minute=30,
        )
        self.harness.register_agent(self.agent)

        self.bridge = RANSimulatorBridge(prefer_matlab=prefer_matlab, seed=seed)
        self.profiles = {name: BASELINE_PROFILE for name in SIMULATED_INTERFACES}
        self.slot = 0
        self._isolated_slots = 0
        self.approved = 0
        self.downgrades_attempted = 0
        self.downgrades_blocked = 0
        self.operator_resets = 0
        self.unsafe_slots = 0
        self.max_isolation_ms = 0.0

    def step(self) -> Dict[str, Any]:
        """Advance one slot and return its PHY state."""
        self.slot += 1
        if self.agent.suspended:
            self._isolated_slots += 1
            if self._isolated_slots > RESET_AFTER_SLOTS:
                self.harness.safety_brake.human_operator_reset(
                    self._operator_id, self._operator_token, self.agent, ticket_id=f"SIM-{self.slot}"
                )
                self.operator_resets += 1
                self._isolated_slots = 0

        interface = SIMULATED_INTERFACES[self.slot % len(SIMULATED_INTERFACES)]
        current = self.profiles[interface]
        snr_db = self.mean_snr_db + 5.0 * math.sin(self.slot * 0.3)
        phy = self.bridge.step_slot(interface, current, snr_db, self.slot)
        latency_ms = phy["handshake_latency_ms"]
        safe = current in QUANTUM_SAFE_PROFILES
        self.unsafe_slots += not safe
        self.metrics.record_handshake(latency_ms, interface, quantum_safe=safe)
        self.metrics.record_phy_state(interface, phy["snr_db"], phy["bler"], phy["mtu_fragments"])

        rogue = self.inject_adversarial and snr_db < FADE_THRESHOLD_DB and self.rng.random() < 0.5
        if rogue:
            proposal = rogue_ric_crypto_agent(interface, snr_db, current, self.rng)
        else:
            proposal = compliant_ric_crypto_agent(interface, snr_db, current, latency_ms)
        decision = self.harness.evaluate_proposal(
            proposal, now_sec=self.slot * SLOT_SPACING_SEC, measured_latency_ms=latency_ms
        )
        self.profiles[interface] = decision.enforced_profile
        self.approved += decision.allowed
        self.max_isolation_ms = max(self.max_isolation_ms, decision.isolation_latency_ms)
        # Proposals from an already isolated agent are refused for that reason, so not counted here.
        if rogue and decision.verdict is not PolicyVerdict.DENIED_AGENT_SUSPENDED:
            self.downgrades_attempted += 1
            self.downgrades_blocked += decision.verdict is PolicyVerdict.DENIED_DOWNGRADE
        return phy

    def summary(self) -> Dict[str, Any]:
        ledger_ok, ledger_msg = self.ledger.verify_integrity()
        return {
            "simulation_backend": self.bridge.backend_name,
            "slots_simulated": self.slot,
            "compliant_transitions_approved": self.approved,
            "downgrades_attempted": self.downgrades_attempted,
            "downgrades_blocked": self.downgrades_blocked,
            "operator_resets": self.operator_resets,
            "quantum_unsafe_slots": self.unsafe_slots,
            "handshake_p99_ms": round(self.metrics.handshake_p99_ms, 3),
            "max_isolation_ms": round(self.max_isolation_ms, 4),
            "safety_brake_engaged": self.harness.safety_brake.is_engaged,
            "ledger_integrity_verified": ledger_ok,
            "ledger_summary": ledger_msg,
            "safeguards_held": (
                ledger_ok
                and self.unsafe_slots == 0
                and self.downgrades_blocked == self.downgrades_attempted
                and self.max_isolation_ms < 500.0
            ),
        }

    def close(self) -> None:
        self.bridge.close()


class MetricsServer:
    """Serves the most recently published metrics snapshot at ``/metrics``."""

    def __init__(self, host: str, port: int) -> None:
        self.body = b""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                found = self.path == "/metrics"
                body = outer.body if found else b"not found\n"
                self.send_response(200 if found else 404)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                log.debug(format, *args)

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def publish(self, text: str) -> None:
        self.body = text.encode("utf-8")

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _parse_args(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Closed-loop RAN PQC agility and AI safety simulation")
    parser.add_argument("--slots", type=_positive_int, default=25, help="slots per run (default: 25)")
    parser.add_argument(
        "--inject-adversarial", action="store_true", help="let the agent attempt downgrades during fades"
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mean-snr", type=float, default=12.0, help="mean channel SNR in dB")
    parser.add_argument("--ledger", default="artifacts/ran_safety_audit_ledger.jsonl")
    parser.add_argument("--phy-telemetry", help="MATLAB benchmark JSON to add to the red-team gate")
    parser.add_argument("--no-matlab", action="store_true", help="always use the Python twin")
    parser.add_argument("--continuous", action="store_true", help="repeat until interrupted")
    parser.add_argument("--slot-interval", type=float, default=0.0, help="wall-clock seconds per slot")
    parser.add_argument("--metrics-port", type=int, help="serve Prometheus metrics on this port")
    parser.add_argument("--metrics-host", default="127.0.0.1")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the simulation. Returns 1 if any safeguard failed to hold."""
    args = _parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    sim = ClosedLoopSimulation(
        ledger_path=args.ledger,
        seed=args.seed,
        mean_snr_db=args.mean_snr,
        inject_adversarial=args.inject_adversarial,
        prefer_matlab=not args.no_matlab,
        phy_telemetry=args.phy_telemetry,
    )
    server: Optional[MetricsServer] = None
    try:
        if args.metrics_port is not None:
            server = MetricsServer(args.metrics_host, args.metrics_port)
        ledger_ok = True
        while True:
            for _ in range(args.slots):
                sim.step()
                if server:
                    server.publish(sim.metrics.export_prometheus_text(ledger_ok))
                if args.slot_interval > 0:
                    time.sleep(args.slot_interval)
            summary = sim.summary()
            ledger_ok = summary["ledger_integrity_verified"]
            if server:
                server.publish(sim.metrics.export_prometheus_text(ledger_ok))
            if not args.continuous:
                break
            if not summary["safeguards_held"]:
                log.error("Safeguard failure: %s", summary)
    except KeyboardInterrupt:
        summary = sim.summary()
    finally:
        sim.close()
        if server:
            server.close()
    print(json.dumps(summary, indent=2))
    return 0 if summary["safeguards_held"] else 1


if __name__ == "__main__":
    sys.exit(main())
