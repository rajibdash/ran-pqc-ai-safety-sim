"""Hash-chain, tamper-detection and metrics-export tests for the telemetry ledger.

Author: Rajib Dash
"""

import json

import pytest

from src.governance.telemetry_ledger import GENESIS_HASH, AuditRecord, TamperEvidentLedger


def add(ledger, event="EVENT", **payload):
    return ledger.append(event, "XAPP-1", "F1-C", "APPROVED", payload)


def rewrite(ledger, mutate):
    """Apply ``mutate`` to the parsed records on disk, as an attacker with file access would."""
    records = [json.loads(line) for line in ledger.ledger_path.read_text().splitlines()]
    records = mutate(records) or records
    ledger.ledger_path.write_text("".join(json.dumps(r) + "\n" for r in records))


def rehash(raw):
    raw["record_hash"] = AuditRecord(**raw).compute_hash()


class TestLedgerIntegrity:
    def test_empty_ledger_is_valid(self, ledger):
        assert ledger.count == 0
        assert ledger.last_hash == GENESIS_HASH
        assert ledger.verify_integrity()[0]

    def test_append_multiple_entries_maintains_chain_links(self, ledger):
        e1, e2 = add(ledger, action="DEPLOY"), add(ledger, action="AUDIT")
        assert e1.prev_hash == GENESIS_HASH
        assert e2.prev_hash == e1.record_hash
        assert ledger.verify_integrity() == (True, "Verified 2 immutable records")

    def test_chain_continues_after_reopening(self, ledger):
        first = add(ledger)
        with ledger.ledger_path.open("a") as fh:
            fh.write("\n")  # blank lines are ignored
        reopened = TamperEvidentLedger(ledger.ledger_path)
        assert add(reopened).prev_hash == first.record_hash
        assert reopened.verify_integrity()[0]

    @pytest.mark.parametrize(
        "field,value",
        [
            ("payload", {"amount": 999999}),
            ("timestamp_utc", "2020-01-01T00:00:00+00:00"),
            ("decision", "DENIED"),
            ("agent_id", "SOMEONE-ELSE"),
        ],
    )
    def test_detects_field_tampering(self, ledger, field, value):
        add(ledger, amount=100)
        add(ledger, amount=250)
        rewrite(ledger, lambda records: records[0].update({field: value}))
        ok, message = ledger.verify_integrity()
        assert not ok and "tampering detected at seq 1" in message

    def test_detects_recomputed_hash_without_relinking_subsequent_records(self, ledger):
        add(ledger, step=1)
        add(ledger, step=2)

        def forge(records):
            records[0]["payload"] = {"step": "TAMPERED"}
            rehash(records[0])

        rewrite(ledger, forge)
        ok, message = ledger.verify_integrity()
        assert not ok and "Broken hash link at seq 2" in message

    def test_detects_deleted_record(self, ledger):
        for _ in range(3):
            add(ledger)
        rewrite(ledger, lambda records: [records[0], records[2]])
        ok, message = ledger.verify_integrity()
        assert not ok and "Sequence gap" in message

    def test_live_ledger_detects_truncation(self, ledger):
        add(ledger)
        add(ledger)
        rewrite(ledger, lambda records: records[:1])
        ok, message = ledger.verify_integrity()
        assert not ok and "chain head" in message

    def test_live_ledger_detects_fully_rewritten_chain(self, ledger):
        add(ledger, step=1)

        def forge(records):
            records[0]["payload"] = {"step": "TAMPERED"}
            rehash(records[0])

        rewrite(ledger, forge)
        assert not ledger.verify_integrity()[0]

    def test_detects_missing_file_and_corrupt_json(self, ledger):
        add(ledger)
        ledger.ledger_path.write_text("{not json\n")
        assert "Corrupted JSON at line 1" in ledger.verify_integrity()[1]
        ledger.ledger_path.unlink()
        assert ledger.verify_integrity() == (False, "Ledger file missing")

    def test_hash_is_independent_of_payload_key_order(self):
        common = (1, "2026-12-14T12:00:00Z", "E", "A", "F1-C", "OK")
        a = AuditRecord(*common, {"a": 1, "b": 2}, GENESIS_HASH)
        b = AuditRecord(*common, {"b": 2, "a": 1}, GENESIS_HASH)
        assert a.compute_hash() == b.compute_hash()


class TestMetricsExport:
    def test_empty_export_has_scalars_and_no_histogram(self, metrics):
        text = metrics.export_prometheus_text(ledger_valid=False)
        assert "ran_audit_ledger_integrity_valid 0\n" in text
        assert "ran_quantum_safe_compliance_ratio 1.0000\n" in text
        assert "_bucket" not in text

    def test_histogram_is_cumulative_with_inclusive_bounds(self, metrics):
        for latency in (2.0, 9.9, 10.0, 500.0):
            metrics.record_handshake(latency, "F1-C")
        text = metrics.export_prometheus_text()
        prefix = 'ran_pqc_handshake_latency_ms_bucket{interface="F1-C",le='
        assert f'{prefix}"2.0"}} 1\n' in text
        assert f'{prefix}"10.0"}} 3\n' in text
        assert f'{prefix}"+Inf"}} 4\n' in text
        assert 'ran_pqc_handshake_latency_ms_sum{interface="F1-C"} 521.900\n' in text

    def test_p99_uses_nearest_rank(self, metrics):
        for latency in range(1, 101):
            metrics.record_handshake(float(latency))
        assert metrics.handshake_p99_ms == 99.0

    def test_compliance_ratio_counts_unsafe_handshakes(self, metrics):
        metrics.record_handshake(1.0, quantum_safe=True)
        metrics.record_handshake(1.0, quantum_safe=False)
        assert "ran_quantum_safe_compliance_ratio 0.5000\n" in metrics.export_prometheus_text()

    def test_untrusted_labels_are_escaped(self, metrics):
        metrics.set_agent_state('evil"} 1\nfake_metric 1', suspended=True)
        text = metrics.export_prometheus_text()
        assert "\nfake_metric" not in text
        assert 'agent_id="evil\\"} 1\\nfake_metric 1"' in text
