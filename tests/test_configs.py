"""Configuration, README, MATLAB and dashboard consistency checks.

Author: Rajib Dash
"""

import json
import re
from pathlib import Path

import pytest
import yaml

from src.bridge.live_matlab_bridge import TDL_C_TAPS
from src.governance.config import INTERFACES, PROFILES, TRANSPORT_OVERHEAD_BYTES, config_dir
from src.governance.telemetry_ledger import RANMetricsCollector

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
FRAGMENTS_M = (ROOT / "matlab/compute_pqc_fragments.m").read_text()
STEP_M = (ROOT / "matlab/step_ran_pqc_slot.m").read_text()


def cases(source, variable):
    """Map each one-line MATLAB ``case`` label to the value it assigns to ``variable``."""
    pattern = rf"case '([^']+)',.*?\b{variable} = ([\d.]+);"
    return {name: float(value) for name, value in re.findall(pattern, source)}


def test_matlab_constants_match_config():
    assert cases(FRAGMENTS_M, "handshakeBytes") == {
        n: p["handshake_payload_bytes"] for n, p in PROFILES.items()
    }
    assert cases(FRAGMENTS_M, "mtuBytes") == {n: i["mtu_bytes"] for n, i in INTERFACES.items()}
    assert cases(STEP_M, "computeMs") == {n: p["compute_ms"] for n, p in PROFILES.items()}
    assert cases(STEP_M, "rttMultiplier") == {n: p["rtt_multiplier"] for n, p in PROFILES.items()}
    assert cases(STEP_M, "baseRttMs") == {n: i["base_rtt_ms"] for n, i in INTERFACES.items()}
    assert f"TRANSPORT_OVERHEAD_BYTES = {TRANSPORT_OVERHEAD_BYTES};" in FRAGMENTS_M


def test_matlab_tdlc_taps_match_python():
    source = (ROOT / "matlab/simulate_tdlc_bler.m").read_text()

    def vector(name):
        body = re.search(rf"{name} = \[(.*?)\];", source, re.S).group(1)
        return [float(x) for x in body.replace("...", " ").split()]

    assert list(zip(vector("delays"), vector("powersDb"))) == list(TDL_C_TAPS)


@pytest.mark.parametrize("name", PROFILES)
def test_readme_profile_table_matches_config(name):
    row = next(line for line in README.splitlines() if line.startswith(f"| `{name}`"))
    payload = int(re.search(r"`~?([\d,]+) B`", row).group(1).replace(",", ""))
    assert payload == PROFILES[name]["handshake_payload_bytes"]
    assert ("Prohibited" in row) == (PROFILES[name]["policy"] == "prohibited")


@pytest.mark.parametrize("name", INTERFACES)
def test_readme_interface_table_matches_config(name):
    row = next(line for line in README.splitlines() if line.startswith(f"| **`{name}`**"))
    assert f"`<= {INTERFACES[name]['latency_sla_ms']} ms`" in row
    assert f"`{INTERFACES[name]['mtu_bytes']} B`" in row


def test_config_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("RAN_PQC_CONFIG_DIR", str(tmp_path))
    assert config_dir() == tmp_path


def test_all_yaml_files_parse():
    files = [f for d in ("config", "docker", "observability", ".github") for f in (ROOT / d).rglob("*.y*ml")]
    assert len(files) >= 8
    for path in files:
        assert yaml.safe_load(path.read_text(encoding="utf-8")), path


def test_dashboard_only_queries_exported_metrics():
    metrics = RANMetricsCollector()
    metrics.record_handshake(1.0, "F1-C")
    metrics.record_phy_state("F1-C", 1.0, 0.1, 1)
    metrics.record_brake_trigger("DOWNGRADE_ATTEMPT", 0.1)
    metrics.set_agent_state("A", suspended=False)
    exported = set(re.findall(r"^(ran_\w+)", metrics.export_prometheus_text(), re.M))

    dashboard = (ROOT / "observability/grafana-ran-pqc-safety-dashboard.json").read_text()
    json.loads(dashboard)
    queried = set(re.findall(r"\bran_\w+", dashboard))
    assert queried and queried <= exported


def test_source_and_test_files_name_the_author():
    files = [*ROOT.glob("src/**/*.py"), *ROOT.glob("tests/**/*.py"), *ROOT.glob("matlab/*.m")]
    assert [str(f) for f in files if "Author: Rajib Dash" not in f.read_text(encoding="utf-8")] == []
