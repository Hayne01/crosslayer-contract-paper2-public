from __future__ import annotations

import base64

import pytest

from crosslayer_contract.enumerate import CrashOutcome
from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace
from crosslayer_contract.leveldb_adapter import golden_log_at, outcome_to_dict, parse_golden_records, parse_scan
from crosslayer_contract.oracle import Classification, RecoveryOracle


def wal_write(seq: int) -> Event:
    return Event(f"w{seq}", seq, EventType.WRITE, fd=3, path="000003.log", data_b64=base64.b64encode(b"x").decode("ascii"))


def records() -> list[dict[str, object]]:
    return parse_golden_records(
        '{"seqno":1,"key":"a","value_hex":"31","acknowledged":true}\n'
        '{"seqno":2,"key":"b","value_hex":"32","acknowledged":true}\n'
    )


def test_golden_log_distinguishes_written_from_acknowledged() -> None:
    trace = Trace(
        (
            wal_write(1),
            Event("ack1", 2, EventType.ACK, metadata={"seqno": 1}),
            wal_write(3),
        )
    )
    log = golden_log_at(records(), trace, 3)
    assert [(mutation.key, mutation.acknowledged) for mutation in log.mutations] == [(b"a", True), (b"b", False)]
    result = RecoveryOracle().classify({b"a": b"1"}, log)
    assert result.classification == Classification.PASS
    assert [mutation.durable_required for mutation in log.mutations] == [True, False]


def test_async_acknowledgements_are_not_durable_requirements() -> None:
    trace = Trace((wal_write(1), Event("ack1", 2, EventType.ACK, metadata={"seqno": 1})))
    log = golden_log_at(records(), trace, 2, synchronous=False)
    assert log.mutations[0].acknowledged
    assert not log.mutations[0].durable_required
    assert RecoveryOracle().classify({}, log).classification == Classification.PASS


def test_golden_log_excludes_writes_after_cut() -> None:
    trace = Trace((wal_write(1), Event("ack1", 2, EventType.ACK, metadata={"seqno": 1}), wal_write(3)))
    log = golden_log_at(records(), trace, 2)
    assert [mutation.key for mutation in log.mutations] == [b"a"]


def test_scan_parser_decodes_hex() -> None:
    assert parse_scan('{"key_hex":"61","value_hex":"3132"}\n') == {b"a": b"12"}


def test_probe_outcomes_are_explicitly_materialized_with_unproven_reachability() -> None:
    outcome = CrashOutcome(0, 1, DurabilityVector())
    record = outcome_to_dict(outcome)
    assert record["evidence_origin"] == "materialized_crash_image"
    assert record["reachability"] == "unproven"


def test_golden_log_uses_each_records_sync_field() -> None:
    records = parse_golden_records(
        '{"seqno":1,"key":"a","value_hex":"31","acknowledged":true,"sync":false}\n'
        '{"seqno":2,"key":"b","value_hex":"32","acknowledged":true,"sync":true}\n'
    )
    trace = Trace((wal_write(1), Event("ack1", 2, EventType.ACK, metadata={"seqno": 1}), wal_write(3)))
    log = golden_log_at(records, trace, 3, synchronous=True)
    assert [mutation.durable_required for mutation in log.mutations] == [False, False]


def test_golden_log_rejects_noncontiguous_record_mapping() -> None:
    records = parse_golden_records('{"seqno":2,"key":"a","value_hex":"31","acknowledged":true}\n')
    with pytest.raises(ValueError, match="contiguous golden record sequence numbers"):
        golden_log_at(records, Trace((wal_write(1),)), 1)
