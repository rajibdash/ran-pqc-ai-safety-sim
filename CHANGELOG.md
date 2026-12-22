# Changelog

## 0.1.0 (2026-12-22)

First complete version of the testbed.

- Policy harness, safety brake, audit ledger and red-team gate, driven by `config/*.yaml`
- Closed-loop simulation CLI with a Python twin of the MATLAB model
- MATLAB sources, installable wheel, container image and observability stack
- CI gate, nightly adversarial run and tagged releases

Not yet verified: the MATLAB sources and the Grafana dashboard have not been run. The simulation
results come from the Python twin.
