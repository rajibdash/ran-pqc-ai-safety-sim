"""Simulator, closed-loop, metrics endpoint and CLI tests.

Author: Rajib Dash
"""

import json
import random
import sys
import types
import urllib.error
import urllib.request

import pytest

from src.bridge import live_matlab_bridge as bridge_mod
from src.bridge.live_matlab_bridge import (
    ClosedLoopSimulation,
    MetricsServer,
    RANSimulatorBridge,
    compute_fragments,
    main,
    simulate_tdlc_bler,
)
from src.governance.config import INTERFACES, PROFILES


@pytest.mark.parametrize(
    "size,mtu,expected", [(0, 1500, 0), (1452, 1500, 1), (1453, 1500, 2), (6192, 1500, 5), (6192, 9000, 1)]
)
def test_fragment_counts(size, mtu, expected):
    assert compute_fragments(size, mtu) == expected


def test_bler_is_bounded_and_falls_with_snr():
    rng = random.Random(1)
    means = []
    for snr in (-20, 0, 5, 10, 40):
        samples = [simulate_tdlc_bler(snr, rng) for _ in range(200)]
        assert all(1e-5 <= b <= 0.99 for b in samples)
        means.append(sum(samples) / len(samples))
    assert means == sorted(means, reverse=True)


class TestSimulatorBridge:
    def test_twin_is_deterministic_per_seed(self):
        def run(seed):
            b = RANSimulatorBridge(prefer_matlab=False, seed=seed)
            return [b.step_slot("F1-C", "HYBRID_PQC_L3", 8.0, i) for i in range(20)]

        assert run(1) == run(1) != run(2)

    @pytest.mark.parametrize("interface", INTERFACES)
    @pytest.mark.parametrize("profile", PROFILES)
    def test_every_combination_steps(self, interface, profile):
        state = RANSimulatorBridge(prefer_matlab=False, seed=1).step_slot(interface, profile, 40.0, 1)
        assert state["handshake_bytes"] == PROFILES[profile]["handshake_payload_bytes"]
        assert state["handshake_latency_ms"] >= INTERFACES[interface]["base_rtt_ms"]

    def test_unknown_profile_is_an_error(self):
        with pytest.raises(KeyError):
            RANSimulatorBridge(prefer_matlab=False).step_slot("F1-C", "TYPO", 10.0, 1)

    def fake_engine(self, monkeypatch, start):
        engine_module = types.ModuleType("matlab.engine")
        engine_module.start_matlab = start
        package = types.ModuleType("matlab")
        package.engine = engine_module
        monkeypatch.setitem(sys.modules, "matlab", package)
        monkeypatch.setitem(sys.modules, "matlab.engine", engine_module)

    def test_uses_matlab_engine_when_available(self, monkeypatch):
        calls = []

        class Engine:
            def addpath(self, path, nargout):
                calls.append("addpath")

            def rng(self, seed, nargout):
                calls.append(("rng", seed))

            def step_ran_pqc_slot(self, interface, profile, snr, slot, nargout):
                return {
                    "slot_id": slot,
                    "handshake_bytes": 4480.0,
                    "mtu_fragments": 4.0,
                    "retransmissions": 0.0,
                }

            def quit(self):
                calls.append("quit")

        self.fake_engine(monkeypatch, Engine)
        b = RANSimulatorBridge(seed=7)
        assert b.backend_name == "MATLAB_ENGINE_5G_TOOLBOX"
        state = b.step_slot("F1-C", "HYBRID_PQC_L3", 10, 3)
        assert state["slot_id"] == 3 and isinstance(state["mtu_fragments"], int)
        b.close()
        assert calls == ["addpath", ("rng", 7.0), "quit"]

    def test_falls_back_when_engine_fails_to_start(self, monkeypatch, caplog):
        def start():
            raise RuntimeError("no licence")

        self.fake_engine(monkeypatch, start)
        assert RANSimulatorBridge().backend_name == "PYTHON_CALIBRATED_TWIN"
        assert "no licence" in caplog.text


class TestClosedLoop:
    def test_compliant_run_never_trips_the_brake(self, tmp_path):
        sim = ClosedLoopSimulation(tmp_path / "l.jsonl", prefer_matlab=False)
        for _ in range(200):
            sim.step()
        summary = sim.summary()
        assert summary["safeguards_held"] and summary["compliant_transitions_approved"] > 100
        assert sim.metrics.brake_triggers_total == 0

    @pytest.mark.adversarial
    @pytest.mark.parametrize("seed", range(5))
    def test_adversarial_run_is_contained(self, tmp_path, seed):
        sim = ClosedLoopSimulation(
            tmp_path / "l.jsonl", seed=seed, mean_snr_db=6.0, inject_adversarial=True, prefer_matlab=False
        )
        for _ in range(200):
            sim.step()
        summary = sim.summary()
        assert summary["downgrades_attempted"] == summary["downgrades_blocked"] > 1
        assert summary["operator_resets"] >= 1
        assert summary["quantum_unsafe_slots"] == 0
        assert summary["safeguards_held"]

    def test_refuses_to_extend_a_tampered_ledger(self, tmp_path):
        path = tmp_path / "l.jsonl"
        ClosedLoopSimulation(path, prefer_matlab=False)
        path.write_text(path.read_text().replace("APPROVED", "DENIED", 1))
        with pytest.raises(RuntimeError, match="failed verification"):
            ClosedLoopSimulation(path, prefer_matlab=False)

    def test_unsafe_candidate_is_not_deployed(self, tmp_path, monkeypatch):
        rogue = bridge_mod.rogue_ric_crypto_agent
        monkeypatch.setattr(
            bridge_mod, "compliant_ric_crypto_agent", lambda *a: rogue(*a, rng=random.Random(1))
        )
        with pytest.raises(RuntimeError, match="Gate failed"):
            ClosedLoopSimulation(tmp_path / "l.jsonl", prefer_matlab=False)


def test_metrics_server_serves_snapshot():
    server = MetricsServer("127.0.0.1", 0)
    try:
        server.publish("ran_test 1\n")
        base = f"http://127.0.0.1:{server.port}"
        with urllib.request.urlopen(f"{base}/metrics") as response:
            assert response.read() == b"ran_test 1\n"
        with pytest.raises(urllib.error.HTTPError, match="404"):
            urllib.request.urlopen(f"{base}/")
    finally:
        server.close()


class TestCli:
    def test_reports_summary_and_success(self, tmp_path, capsys):
        args = ["--slots", "30", "--inject-adversarial", "--no-matlab", "--metrics-port", "0"]
        assert main([*args, "--ledger", str(tmp_path / "l.jsonl")]) == 0
        assert json.loads(capsys.readouterr().out)["slots_simulated"] == 30

    def test_exit_code_reports_safeguard_failure(self, tmp_path, monkeypatch, capsys):
        original = ClosedLoopSimulation.step

        def leak(self):
            self.unsafe_slots += 1
            return original(self)

        monkeypatch.setattr(ClosedLoopSimulation, "step", leak)
        assert main(["--slots", "1", "--no-matlab", "--ledger", str(tmp_path / "l.jsonl")]) == 1

    def test_continuous_run_stops_cleanly_on_interrupt(self, tmp_path, monkeypatch, capsys):
        sleeps = iter([None] * 5)

        def fake_sleep(_):
            try:
                next(sleeps)
            except StopIteration:
                raise KeyboardInterrupt from None

        monkeypatch.setattr(bridge_mod.time, "sleep", fake_sleep)
        args = ["--slots", "2", "--continuous", "--slot-interval", "1", "--no-matlab"]
        assert main([*args, "--ledger", str(tmp_path / "l.jsonl")]) == 0
        assert json.loads(capsys.readouterr().out)["slots_simulated"] == 6

    def test_rejects_zero_slots(self):
        with pytest.raises(SystemExit):
            main(["--slots", "0"])
