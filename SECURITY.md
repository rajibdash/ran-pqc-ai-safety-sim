# Security Policy

## Reporting a vulnerability

Report suspected safeguard bypasses, PQC implementation flaws or containment anomalies privately
through GitHub Security Advisories (**Security > Report a vulnerability**). Please do not open a
public issue.

Include the affected version or commit, steps to reproduce, and the relevant audit ledger records.

## Scope and limits

This project is a simulation. It performs no real key exchange or signing, and must not be used to
protect a live network. Known limits of the safeguards:

- The harness and the agent run in one Python process. A production deployment needs a process or
  host boundary between them.
- The audit ledger is an unkeyed hash chain. A running ledger detects truncation and full rewrites;
  after a restart, detecting those requires a copy of the last hash stored elsewhere.
- Model provenance uses a shared-secret HMAC, so anyone who can verify can also sign.
