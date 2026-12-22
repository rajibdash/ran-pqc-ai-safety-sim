## Summary

<!-- What changes, and why? -->

## AI safety checklist

- [ ] No agent can approve, bypass or reset its own safeguards as a result of this change
- [ ] New or changed policy rules fail closed and have an adversarial test
- [ ] Every new decision path writes to the audit ledger
- [ ] No secrets or operator tokens appear in code, logs or the ledger

## Cryptographic assurance checklist

- [ ] No quantum-vulnerable profile becomes reachable
- [ ] Changes to `config/` are mirrored in `matlab/` and the README tables

## Verification

- [ ] `make lint` passes
- [ ] `make test-cov` passes (at least 90% branch coverage)

## Sign-off

Changes to `src/governance/`, `config/pqc_profiles.yaml` or `.github/workflows/` need approval from both:

- [ ] AI safety officers
- [ ] PQC security architects
