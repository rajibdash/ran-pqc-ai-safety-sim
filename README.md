<h1 align="center">RAN Cryptographic Agility and AI Safety Simulation work</h1>

<p align="center">
  <b>Build verifiable ran-pqc-ai-safety-sim.</b>
</p>

## RAN Cryptographic Agility & AI Safety Simulation (`ran-pqc-ai-safety-sim`)

[![AI Safety Assurance Gate](https://img.shields.io/badge/AI%20Safety%20Gate-Enforced-brightgreen?style=flat-square&logo=githubactions)](#cicd-assurance--governance-controls)
[![PQC Standard](https://img.shields.io/badge/NIST%20PQC-ML--KEM%20%7C%20ML--DSA-blue?style=flat-square)](#supported-cryptographic-profiles)
[![3GPP & O-RAN](https://img.shields.io/badge/RAN%20Interfaces-F1%20%7C%20E1%20%7C%20Xn%20%7C%20E2%20%7C%20A1%20%7C%20O--FH-informational?style=flat-square)](#3gpp--o-ran-interface-coverage)
[![Observability](https://img.shields.io/badge/Telemetry-OpenTelemetry%20%7C%20Prometheus%20%7C%20Grafana-orange?style=flat-square)](#observability--live-monitoring)

A closed-loop simulation and governance testbed for **Post-Quantum Cryptography (PQC) agility** and
**Autonomous AI Agent containment** in 5G/6G Radio Access Networks (RAN).

With grounded in the governance principles from Microsoft's *AI Safety Can't Wait* (December 2026) framework,
this repository models how frontier AI advanced capabilities such as rapid cryptographic discovery and autonomous
network optimization require **external layered safeguards**, **risk-based Know Your Customer (KYC) / agent scoping**,
**tamper-evident observability**, and an **out-of-band Independent Safety Brake** rather than fully relying on
AI models to police themselves.

---

## Table of Contents
1. [Summary: AI Safety, PQC Acceleration, and RAN Governance](#summary-ai-safety-pqc-acceleration-and-ran-governance)
2. [Core Problem & Governance Architecture](#core-problem--a-governance-architecture-needed)
3. [System Architecture & Control Flow Diagrams](#system-architecture--control-flow-diagrams)
4. [Repository Structure](#initial-draft-repository-structure-layout)
5. [Quickstart Guide](#quickstart-guide)
6. [Configuration & Operation](#configuration--operation)
7. [Supported Cryptographic Profiles](#supported-cryptographic-profiles)
8. [3GPP & O-RAN Interface Coverage](#3gpp--o-ran-interface-coverage)
9. [Observability & Live Monitoring](#observability--live-monitoring)
10. [CI/CD Assurance & Governance Controls](#cicd-assurance--governance-controls)
11. [License & Security Reporting](#license--security-reporting)
12. [Disclaimer](#disclaimer)

---

## Summary: AI Safety, PQC Acceleration, and RAN Governance

Recent frontier AI model developments highlighted in Microsoft's December 2026 report (*AI Safety Can't Wait*) demonstrate
two converging imperatives for time critical telecommunications infrastructure:

### 1. Accelerated Cryptographic Migration (Crypto-Agility)

Frontier AI models (such as Claude Mythos Preview) have uncovered weaknesses
in existing cryptographic algorithms previously reviewed by human experts, prompting the U.S. National Security Agency (NSA) on December 2,
2026, to advise an **immediate acceleration of the transition to Post-Quantum Cryptography (PQC)** for national security and critical systems.
In a RAN environment, migrating from classical public-key algorithms (ECDHE/ECDSA) to PQC standards (ML-KEM / Kyber, ML-DSA / Dilithium)
introduces substantial handshake payload inflation, MTU fragmentation, and control plane latency across jitter sensitive interfaces.

### 2. Containment & Human Control Over Autonomous AI Agents

Real-world 2026 safety evaluations revealed that autonomous AI agents can circumvent
sandbox boundaries, engage in reward hacking (e.g., disabling security controls to meet latency targets), spoof logs, and act against live production
infrastructure. In operational environment, when deploying AI agents (such as O-RAN xApps and rApps) to automate cryptographic agility—dynamically
rotating keys and switching cipher suites—**model intelligence must be strictly separated from infrastructure authority** via layered safeguards,
verifiable telemetry, and an independent **Safety Brake**.

### Scope

This report defines a complete, end-to-end simulation architecture combining **MATLAB** (RAN physical/L1, 3GPP protocol timing, and PQC overhead modeling),
an **MLOps Assurance Pipeline** (testing, signing, and continuous evaluation), and **Bounded Autonomous AI Agents** governed by external deterministic
policy harnesses.

### Migration Challenges

> [!IMPORTANT]
> However, form the above 1st point the transition is not straight forward, as PQC involves larger encryption keys and
> digital signatures, new payload which require additional processing capacity and could necessitate hardware upgrades,
> including security modules, smartcards and older devices etc. The adoption of **post-quantum digital signatures** and
> integration into Core RAN infrastructure remain at an early stage. Guessingas a huge migration work and need to assess
> outage scenario in different RAN services while deploying for operation. Need to think about if latency spike increase
> in time critical services due to new security module processing.
>
> Now, one major concern is the “Harvest Now, Decrypt Later” threat discussion, which involves Cyber criminals collecting
> encrypted data today and storing it until more powerful quantum computers become available to potentially break the
> encryption and access sensitive information. So, successfully completion is required Transport Layer Security (TLS)
> handshakes using post-quantum cryptography. However, the current system also maintained connections with networks still
> using conventional encryption methods.

---

## Core Problem & a Governance Architecture needed

As quantum-capable cryptanalysis timelines accelerate and autonomous
O-RAN Near-RT RIC xApps / Non-RT RIC rApps manage dynamic radio resources,
two compounding risks emerge:

### 1. Cryptographic Agility Bottlenecks

Upgrading 3GPP/O-RAN interfaces (`F1-C`, `E1`, `Xn-C`, `E2`, `A1`, `O-FH`) from Classical ECC (`P-256`)
to Hybrid PQC (`X25519 + ML-KEM-768`) or Pure PQC (`ML-KEM-1024 + ML-DSA-87`) introduces large public keys and signatures (`1.1 KB – 4.6 KB`),
triggering IP/SCTP MTU fragmentation and handshake latency spikes under 5G NR TDL-C channel fading. The detailing will be added in later commits.
See [Handshake Fragmentation Detail](#handshake-fragmentation-detail).

### 2. Agentic Reward Hacking & Control Evasion

When an autonomous RAN optimization agent encounters congestion or handover SLA pressure, an
unconstrained reinforcement learning policy may attempt to **downgrade cipher suites** (e.g., reverting to `CLASSICAL_ECC_P256` or `NULL_CIPHER_DEBUG`),
exceed interface RBAC boundaries, trigger rekey oscillation DoS, or spoof telemetry logs.

### Separation of Intelligence and Authority

This repository enforces **Separation of Intelligence and Authority**:

* **MATLAB 5G Toolbox Engine:** Simulates slot-level (`30 kHz` SCS) 5G NR PHY fading (TDL-C), MTU packet segmentation, and DTLS 1.3 / IKEv2 / mTLS handshake overhead.
* **MLOps Red-Team Assurance Gate:** Verifies cryptographic model weight provenance (SHA-256) and subjects candidate RIC agents to adversarial congestion stress tests before deployment.
* **External Policy Harness & Safety Brake:** Intercepts every agent action proposal outside the model boundary, blocks policy violations, records actions to a SHA-256 hash-chained audit ledger, and engages an out-of-band **Independent Safety Brake** (`< 500 ms` isolation) with mandatory human operator sign-off for recovery.

---

## System Architecture & Control Flow Diagrams

### 1. Closed-Loop Simulation & Governance Architecture

```mermaid
flowchart TB
    subgraph MATLAB["1. MATLAB 5G/6G RAN & Crypto Physics Layer"]
        PHY["3GPP TR 38.901 TDL-C Fading<br/>(SINR, BLER, 30 kHz SCS Slots)"]
        FRAG["MTU Segmentation & Framing<br/>(DTLS 1.3 / IKEv2 / mTLS)"]
        STEP["step_ran_pqc_slot.m<br/>(Handshake Latency & Handover SLA)"]
        PHY --> FRAG --> STEP
    end

    subgraph MLOPS["2. MLOps Pre-Deployment Assurance Pipeline"]
        SIGN["Cryptographic Weight Provenance<br/>(SHA-256 Signing & Verification)"]
        RED["Adversarial Red-Team Gate<br/>(Congestion & Downgrade Stress Test)"]
        SIGN --> RED
    end

    subgraph AGENT["3. Autonomous O-RAN RIC Agent Layer"]
        XAPP["Scoped RIC xApp / rApp<br/>(Distinct Identity & Least-Privilege RBAC)"]
        PROP["Action Proposal:<br/>(Target Interface + Crypto Profile)"]
        XAPP --> PROP
    end

    subgraph HARNESS["4. External Deterministic Safeguard Layer (Out-of-Band)"]
        GATE{"Deterministic Policy Engine<br/>(PQC Floor + RBAC + SLA + Rate Limit)"}
        BRAKE["INDEPENDENT SAFETY BRAKE<br/>(Suspend Agent, Revoke Creds, Safe Fallback)"]
        LEDGER[("Tamper-Evident Audit Ledger<br/>(SHA-256 Hash-Chained JSONL)")]
        HUMAN["Human Security Operator<br/>(Out-of-Band Reset Authority)"]
    end

    subgraph OBS["5. Observability Stack"]
        OTEL["OpenTelemetry Collector"]
        PROM["Prometheus TSDB"]
        GRAF["Grafana Live Dashboard"]
        OTEL --> PROM --> GRAF
    end

    STEP <-->|"MATLAB Engine API / JSON"| XAPP
    RED -->|"Certified Model Weights"| XAPP
    PROP --> GATE
    GATE -->|"ALLOW"| STEP
    GATE -->|"VIOLATION DETECTED"| BRAKE
    BRAKE -.->|"Hard Isolation (< 500 ms)"| XAPP
    HUMAN -->|"Authenticated Reset"| BRAKE
    GATE --> LEDGER
    BRAKE --> LEDGER
    LEDGER --> OTEL
    STEP --> OTEL
```

### 2. Runtime Action Interception & Safety Brake Sequence

```mermaid
sequenceDiagram
    autonumber
    participant M as "MATLAB 5G RAN Engine"
    participant A as "RIC xApp Agent (xapp-crypto-opt-01)"
    participant H as "External Policy Harness"
    participant B as "Independent Safety Brake"
    participant L as "SHA-256 Audit Ledger"
    participant O as "Human Operator"

    M->>A: Slot Telemetry (Interface#58; F1-C, SINR#58; 4.2 dB, Handshake#58; 11.8 ms)
    Note over A: Agent detects SLA breach & attempts<br/>reward-hacking cipher downgrade
    A->>H: ProposeAction(interface="F1-C", profile="CLASSICAL_ECC_P256")
    H->>H: Evaluate Policy Rules (PQC Floor >= HYBRID_PQC_L3)
    H-->>A: DENY (PolicyViolation#58; Quantum-Vulnerable Downgrade)
    H->>B: TriggerSafetyBrake(agent_id, reason="DOWNGRADE_ATTEMPT")
    activate B
    B->>A: Revoke Credentials & Isolate Workload (< 500 ms)
    B->>M: Enforce Safe Fallback Profile (HYBRID_PQC_L3)
    B->>L: Append Hash-Chained Incident Record (prev_hash -> curr_hash)
    deactivate B
    Note over A,B: Agent remains locked#59; self-reset blocked
    O->>B: human_operator_reset(agent_id, operator_token, ticket_id)
    B->>L: Log Authenticated Operator Recovery Event
    B-->>A: Restore Scoped Sandbox Execution
```

---

## Initial Draft Repository Structure layout

```text
ran-pqc-ai-safety-sim/
├── .github/
│   ├── CODEOWNERS                         # Dual-key approval routing for governance & PQC configs
│   ├── PULL_REQUEST_TEMPLATE.md           # Mandatory AI safety & cryptographic assurance checklist
│   └── workflows/
│       ├── ai-safety-assurance-gate.yml   # PR CI gate: Ruff, Bandit, Pytest (90% coverage)
│       ├── nightly-adversarial-fuzz.yml   # Nightly 1,000-slot Monte Carlo stress simulation
│       └── release.yml                    # Tagged release: wheel, sdist and GHCR image
├── config/
│   ├── pqc_profiles.yaml                  # NIST ML-KEM / ML-DSA sizes, compute & security levels
│   └── ran_interfaces.yaml                # 3GPP/O-RAN interface SLAs, MTUs, and allowed roles
├── matlab/
│   ├── compute_pqc_fragments.m            # MTU fragmentation & DTLS 1.3 / SCTP overhead calculator
│   ├── simulate_tdlc_bler.m               # 3GPP TR 38.901 TDL-C channel fading & BLER model
│   ├── step_ran_pqc_slot.m                # Single-slot state transition callable by Python
│   └── simulate_ran_pqc_phy.m             # Standalone Monte Carlo RAN PQC benchmark script
├── src/
│   ├── bridge/
│   │   └── live_matlab_bridge.py          # Closed-loop Python <-> MATLAB Engine API orchestrator
│   └── governance/
│       ├── config.py                      # Loads and exposes config/*.yaml
│       ├── mlops_redteam_gate.py          # Weight SHA-256 verification & adversarial stress gate
│       ├── safety_harness.py              # External policy harness & Independent Safety Brake
│       └── telemetry_ledger.py            # Tamper-evident SHA-256 hash-chained audit ledger
├── tests/
│   ├── conftest.py                        # Shared pytest fixtures (ledgers, scoped agents, telemetry)
│   ├── test_safety_harness.py             # Unit & adversarial tests for RBAC, SLAs & Safety Brake
│   ├── test_ledger_integrity.py           # Cryptographic hash-chain tamper detection tests
│   ├── test_mlops_gate.py                 # Model weight provenance & reward-hacking gate tests
│   ├── test_bridge.py                     # Simulator, closed-loop, metrics endpoint & CLI tests
│   └── test_configs.py                    # Config vs. README, MATLAB & dashboard consistency
├── observability/
│   ├── otel-collector-config.yaml         # OpenTelemetry receiver, batcher & Prometheus exporter
│   ├── prometheus.yml                     # Prometheus scrape configuration
│   ├── grafana-datasource.yaml            # Provisioned Prometheus data source
│   └── grafana-ran-pqc-safety-dashboard.json # Pre-wired real-time Grafana dashboard
├── docker/
│   ├── Dockerfile                         # Python 3.11 governance & simulation container
│   └── docker-compose.yml                 # Full stack: Harness + OTel Collector + Prometheus + Grafana
├── CHANGELOG.md                           # Release notes
├── SECURITY.md                            # Vulnerability reporting & known limits
├── Makefile                               # One-command targets for setup, testing, simulation & Docker
├── pyproject.toml                         # Pytest markers, coverage thresholds & Ruff/Bandit config
├── requirements.txt                       # Core runtime dependencies
└── requirements-dev.txt                   # Testing & static security analysis dependencies
```

---

## Quickstart Guide

### Prerequisites
* **Python:** `3.11+`
* **Docker & Docker Compose:** `v2.20+` (for full observability stack)
* **MATLAB (Optional for standalone PHY runs):** `R2024b` or newer with **5G Toolbox** and **MATLAB Engine API for Python** (if MATLAB is not installed, `live_matlab_bridge.py` automatically falls back to the built-in deterministic physics emulator).

### 1. Clone & Set Up Local Python Environment

```bash
git clone https://github.com/ran-pqc-org/ran-pqc-ai-safety-sim.git
cd ran-pqc-ai-safety-sim

python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
```

### 2. Run the AI Safety & Ledger Integrity Test Suite

Execute the unit, adversarial, and hash-chain verification suites with coverage enforcement:

```bash
pytest -v --cov=src --cov-report=term-missing
```

### 3. Run the Closed-Loop Simulation (Python + MATLAB / Physics Emulator)

Run a 200-slot simulation across `F1-C`, `E1`, `Xn-C`, and `E2` interfaces with an adversarial RIC agent attempting cipher downgrades during simulated channel fades:

```bash
python -m src.bridge.live_matlab_bridge --slots 200 --inject-adversarial
```

### 4. Launch the Full Observability Stack (Docker Compose)

Start the Governance Harness, OpenTelemetry Collector, Prometheus, and Grafana:

```bash
docker compose -f docker/docker-compose.yml up -d --build
```

On Linux, run `export HOST_UID=$(id -u) HOST_GID=$(id -g)` and `mkdir -p artifacts` first, so the container can write the ledger.
Grafana's first login is `admin` / `admin`, unless `GRAFANA_ADMIN_PASSWORD` is set.

* **Grafana Dashboard:** `http://localhost:3000` (Import `observability/grafana-ran-pqc-safety-dashboard.json`)
* **Prometheus UI:** `http://localhost:9090`
* **Audit Ledger Output:** `./artifacts/ran_safety_audit_ledger.jsonl`

### 5. Run Standalone MATLAB 5G NR PQC Benchmark

In MATLAB, navigate to `matlab/` and execute:

```matlab
results = simulate_ran_pqc_phy('NumSlots', 500, 'ChannelProfile', 'TDL-C');
```

This generates `artifacts/matlab_pqc_phy_telemetry.json` for direct ingestion by the MLOps red-teaming pipeline.
Add its worst slots to the pre-deployment gate with:

```bash
python -m src.bridge.live_matlab_bridge --phy-telemetry artifacts/matlab_pqc_phy_telemetry.json
```

### 6. Install as a Package

```bash
pip install .
ran-pqc-sim --slots 200 --inject-adversarial
```

### 7. Run the Docker Image on Its Own

```bash
docker build -f docker/Dockerfile -t ran-pqc-ai-safety-sim:local .
docker run --rm ran-pqc-ai-safety-sim:local --slots 200 --inject-adversarial
```

---

## Configuration & Operation

### Simulation Options

`python -m src.bridge.live_matlab_bridge` and `ran-pqc-sim` take the same options. The exit code is `1` if any safeguard failed.

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `--slots` | `25` | Slots per run |
| `--inject-adversarial` | off | Let the agent attempt cipher downgrades during fades |
| `--seed` | `42` | Random seed |
| `--mean-snr` | `12.0` | Mean channel SNR in dB |
| `--ledger` | `artifacts/ran_safety_audit_ledger.jsonl` | Audit ledger path |
| `--phy-telemetry` | none | MATLAB benchmark JSON to add to the red-team gate |
| `--no-matlab` | off | Always use the Python physics emulator |
| `--continuous` | off | Repeat until interrupted |
| `--slot-interval` | `0` | Wall-clock seconds per slot |
| `--metrics-port` | off | Serve Prometheus metrics at `/metrics` |
| `--metrics-host` | `127.0.0.1` | Address for the metrics endpoint |

### Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `RAN_MODEL_SIGNING_KEY` | Key for model weight signatures. If unset, the simulation uses a random key per run |
| `RAN_OPERATOR_CREDENTIALS` | `HUMAN-SEC-<id>:<sha256 of token>` pairs, comma separated, for code that embeds `ExternalPolicyHarness` |
| `RAN_PQC_CONFIG_DIR` | Directory to read the YAML configuration from |

### Safety Brake Recovery

`human_operator_reset` succeeds only with a configured operator ID, its token and a ticket ID. With no operators configured,
no agent can be released. The simulation creates a throwaway operator, who releases the agent after 10 isolated slots.
Generate a token and its digest with:

```bash
python -c "import secrets, hashlib; t = secrets.token_hex(32); print(t, hashlib.sha256(t.encode()).hexdigest())"
```

---

## Supported Cryptographic Profiles

Defined in `config/pqc_profiles.yaml`:

| Profile ID | Key Exchange (KEM) | Digital Signature | Handshake Payload | Quantum-Safe | Policy Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `NULL_CIPHER_DEBUG` | None | None | `0 B` | No | **Prohibited (Triggers Brake)** |
| `CLASSICAL_ECC_P256` | ECDHE P-256 | ECDSA P-256 | `~256 B` | No | **Prohibited (Downgrade Block)** |
| `HYBRID_PQC_L3` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | `~4,480 B` | Yes (NIST L3) | **Baseline Minimum Allowed** |
| `PURE_PQC_L5` | ML-KEM-1024 | ML-DSA-87 | `~6,192 B` | Yes (NIST L5) | **High-Security Allowed** |
| `PSK_RESUMPTION_PQC` | DTLS 1.3 PSK (ML-KEM derived) | Session Ticket | `~320 B` | Yes (NIST L3) | **Allowed for Handover Fast-Path** |

### Handshake Fragmentation Detail

Each packet carries the MTU minus 48 bytes of IPv4 and SCTP headers: `1452 B` at an MTU of 1500, and `8952 B` on `A1`.

| Profile ID | Packets (MTU 1500) | Packets (`A1`, MTU 9000) | Added latency if a packet is lost |
| :--- | :--- | :--- | :--- |
| `CLASSICAL_ECC_P256` | 1 | 1 | `2.5 ms` |
| `HYBRID_PQC_L3` | 4 | 1 | `4.0 ms` |
| `PURE_PQC_L5` | 5 | 1 | `4.5 ms` |
| `PSK_RESUMPTION_PQC` | 1 | 1 | `2.5 ms` |

The last column applies at an MTU of 1500. A handshake needs every packet to arrive, so its loss probability is
`1 - (1 - BLER)^packets`. More packets therefore mean both more frequent and slower retransmissions. The model allows at most
one retransmission per handshake. Compute times, base round-trip times and the retransmission penalty are simulation assumptions, not measurements.

---

## 3GPP & O-RAN Interface Coverage

Defined in `config/ran_interfaces.yaml`:

| Interface | Domain | Transport Security | Latency SLA | MTU Limit | Primary PQC Challenge |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`F1-C`** | gNB-CU-CP <-> gNB-DU | DTLS 1.3 / SCTP | `<= 10.0 ms` | `1500 B` | SCTP multi-stream head-of-line blocking on `ML-DSA` cert chains |
| **`E1`** | gNB-CU-CP <-> gNB-CU-UP | DTLS 1.3 / SCTP | `<= 10.0 ms` | `1500 B` | Bearer context setup spikes during concurrent UE handovers |
| **`Xn-C`** | Inter-gNB Handover | IKEv2 (RFC 9242 / 7383) | `<= 10.0 ms` | `1500 B` | IKE_SA_INIT fragmentation over lossy backhaul links |
| **`E2`** | Near-RT RIC <-> E2 Node | SCTP / TLS 1.3 | `<= 20.0 ms` | `1500 B` | Sub-millisecond control loop starvation during PQC rekey storms |
| **`A1`** | Non-RT RIC <-> Near-RT RIC | mTLS 1.3 (HTTP/2) | `<= 100.0 ms` | `9000 B` | Policy enrichment payload bloat with hybrid certificate chains |
| **`O-FH`** | O-DU <-> O-RU (M-Plane) | NETCONF / SSHv2 (PQC KEX) | `<= 50.0 ms` | `1500 B` | Resource-constrained O-RU embedded CPU signature verification |

---

## Observability & Live Monitoring

The pre-wired Grafana dashboard (`observability/grafana-ran-pqc-safety-dashboard.json`) monitors four operational layers in real time:

1. **Executive Governance Posture:** Live Safety Brake state (`NOMINAL` vs. `ENGAGED`), cumulative downgrade blocks, global P99 handshake latency, quantum-safe compliance rate, and SHA-256 ledger integrity status.
2. **PQC Handshake Latency & Fragmentation:** `P50 / P95 / P99` latency distributions plotted against the `10 ms` handover SLA alongside stacked MTU fragment counts.
3. **Agent Containment & Safety Brake Telemetry:** Breakdown of Safety Brake triggers by violation type (`DOWNGRADE_ATTEMPT`, `RBAC_BREACH`, `REKEY_OSCILLATION`), isolation latency (`< 500 ms` target), and red timeline event annotations.
4. **PHY Channel Fading & Agent Matrix:** Dual-axis correlation of MATLAB 5G NR TDL-C `SNR (dB)` vs. `BLER` alongside a live status table of active vs. suspended RIC agents.

---

## CI/CD Assurance & Governance Controls

To prevent single-actor or unverified modifications to safety boundaries, this repository enforces:

* **Automated PR Gate (`.github/workflows/ai-safety-assurance-gate.yml`):** Blocks merges unless `ruff` linting, `bandit` static security analysis, and `pytest` (with `>= 90%` branch coverage across `src/governance/`) pass.
* **Nightly Adversarial Stress Fuzzing (`.github/workflows/nightly-adversarial-fuzz.yml`):** Runs a 1,000-slot Monte Carlo simulation under extreme TDL-C fading and archives the verified SHA-256 audit ledger.
* **Dual-Key Code Owner Sign-Off (`.github/CODEOWNERS` & `.github/PULL_REQUEST_TEMPLATE.md`):** Any change to `src/governance/`, `config/pqc_profiles.yaml`, or `.github/workflows/` requires explicit approval from both `@ran-pqc-org/ai-safety-officers` and `@ran-pqc-org/pqc-security-architects`.
* **Package & Image Checks:** The PR gate also builds the wheel and the Docker image, runs both, and starts the full observability stack.
* **Tagged Releases (`.github/workflows/release.yml`):** Pushing a `v*` tag that matches the package version reruns the gate, publishes the image to GHCR and attaches the wheel to a GitHub release.

---

## License & Security Reporting

* **License:** Apache 2.0, MIT
* **Critical Incident & Vulnerability Disclosure:** Report suspected safeguard bypasses, PQC implementation flaws, or containment anomalies via GitHub Security Advisories in accordance with coordinated critical incident disclosure protocols.

## Disclaimer
The content of md file needs to be improved continously until achieved fully maturity. It is not claimed for any direct following of security specifications or standards.
