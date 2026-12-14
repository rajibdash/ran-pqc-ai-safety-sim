#!/usr/bin/env python3

"""
Tests append-only hash chaining, tamper detection (payload mutation, timestamp mutation, broken prev_hash links), 
and deterministic hash verification.
"""

import copy

class TestLedgerIntegrity:
    def test_genesis_block_is_valid(self, ledger):
        assert len(ledger.chain) == 1
        assert ledger.chain[0].index == 0
        assert ledger.chain[0].prev_hash == "0" * 64
        assert ledger.verify_integrity() is True

    def test_append_multiple_entries_maintains_chain_links(self, ledger):
        e1 = ledger.append("2026-12-14T10:00:00Z", {"action": "DEPLOY", "model": "v1.2"})
        e2 = ledger.append("2026-12-14T10:05:00Z", {"action": "AUDIT", "status": "PASS"})

        assert e1.prev_hash == ledger.chain[0].entry_hash
        assert e2.prev_hash == e1.entry_hash
        assert ledger.verify_integrity() is True

    def test_detects_payload_tampering(self, ledger):
        ledger.append("2026-12-14T10:00:00Z", {"amount": 100, "approved_by": "alice"})
        ledger.append("2026-12-14T10:01:00Z", {"amount": 250, "approved_by": "bob"})

        # Mutate historical payload without recomputing hash
        ledger.chain[1].payload["amount"] = 999999
        assert ledger.verify_integrity() is False

    def test_detects_recomputed_hash_without_relinking_subsequent_blocks(self, ledger):
        ledger.append("2026-12-14T10:00:00Z", {"event": "STEP_1"})
        ledger.append("2026-12-14T10:01:00Z", {"event": "STEP_2"})

        # Attacker modifies block 1 and updates block 1's own hash, leaving block 2 stale
        ledger.chain[1].payload["event"] = "TAMPERED_STEP_1"
        ledger.chain[1].entry_hash = ledger.chain[1].compute_hash()

        assert ledger.verify_integrity() is False

    def test_detects_timestamp_rollback_or_alteration(self, ledger):
        ledger.append("2026-12-14T10:00:00Z", {"event": "GATE_SIGNED"})
        ledger.chain[1].timestamp = "2026-12-13T00:00:00Z"

        assert ledger.verify_integrity() is False

    def test_hash_determinism_regardless_of_dict_key_insertion_order(self, ledger):
        ledger_a = copy.deepcopy(ledger)
        ledger_b = copy.deepcopy(ledger)

        e_a = ledger_a.append("2026-12-14T12:00:00Z", {"a": 1, "b": 2})
        e_b = ledger_b.append("2026-12-14T12:00:00Z", {"b": 2, "a": 1})

        assert e_a.entry_hash == e_b.entry_hash