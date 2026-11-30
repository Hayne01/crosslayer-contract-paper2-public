from __future__ import annotations

import pytest

from crosslayer_contract.events import DurabilityVector
from crosslayer_contract.oracle import Classification, GoldenLog, Mutation, RecoveryOracle, check_idempotent, diagnostic_code, legal_recovery_states


def test_acknowledged_write_cannot_be_lost() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", True, True),))
    result = RecoveryOracle().classify({}, log)
    assert result.classification == Classification.TRUE_VIOLATION
    assert "durable state mismatch" in result.reasons[0]


def test_unacknowledged_write_may_or_may_not_survive() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", False, False),))
    assert legal_recovery_states(log) == [{}, {"a": b"1"}]
    oracle = RecoveryOracle()
    assert oracle.classify({}, log).passed
    assert oracle.classify({"a": b"1"}, log).passed


def test_acknowledged_async_write_is_not_durably_required() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", True, False),))
    assert legal_recovery_states(log) == [{}, {"a": b"1"}]
    assert RecoveryOracle().classify({}, log).passed


def test_later_durable_value_supersedes_earlier_optional_value() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"old", False, False), Mutation(2, "a", b"new", True, True)))
    assert legal_recovery_states(log) == [{"a": b"new"}]
    assert RecoveryOracle().classify({"a": b"old"}, log).classification == Classification.TRUE_VIOLATION


def test_unknown_key_is_a_true_violation() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", True, True),))
    result = RecoveryOracle().classify({"a": b"1", "ghost": b"x"}, log)
    assert result.classification == Classification.TRUE_VIOLATION


def test_seqno_and_orphan_checks_apply_even_when_state_is_legal() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", True, True),))
    oracle = RecoveryOracle(no_orphan_patterns=("*.tmp",))
    seqno_result = oracle.classify({"a": b"1"}, log, observed_seqnos=(2, 1))
    assert seqno_result.classification == Classification.TRUE_VIOLATION
    orphan_result = oracle.classify({"a": b"1"}, log, orphan_paths=("CURRENT.tmp",))
    assert orphan_result.classification == Classification.ORACLE_POLICY_MISMATCH


def test_legal_set_limit_and_trace_durability_rejection() -> None:
    log = GoldenLog({}, tuple(Mutation(index, f"k{index}", b"v", False, False) for index in range(20)))
    with pytest.raises(ValueError, match="too large"):
        legal_recovery_states(log, max_states=1024)
    with pytest.raises(ValueError, match="engine-replay oracle"):
        RecoveryOracle().classify({}, GoldenLog({}, ()), durability=DurabilityVector())


def test_duplicate_observed_seqnos_are_a_policy_violation() -> None:
    log = GoldenLog({}, (Mutation(1, "a", b"1", True, True), Mutation(2, "b", b"2", True, True)))
    result = RecoveryOracle().classify({"a": b"1", "b": b"2"}, log, observed_seqnos=(1, 1))
    assert result.classification == Classification.TRUE_VIOLATION
    assert "observed seqnos are not strictly increasing and unique" in result.reasons
    before = {"a": b"1"}
    assert check_idempotent(before, dict(before))
    assert not check_idempotent(before, {"a": b"2"})


def test_diagnostic_whitelist_normalizes_only_known_leveldb_errors() -> None:
    assert diagnostic_code("CURRENT does not exist") == "missing-current"
    assert diagnostic_code("Invalid argument: /db: does not exist (create_if_missing is false)") == "missing-current"
    assert diagnostic_code("Corruption: CURRENT points to a non-existent file: NotFound: /db/MANIFEST-000001") == "missing-current-target"
    assert diagnostic_code("Corruption: CURRENT file does not end with newline") == "corrupt-current-missing-newline"
    assert diagnostic_code("CURRENT file does not end with newline") == "corrupt-current-missing-newline"
    assert diagnostic_code("Corruption: no meta-nextfile entry in descriptor") == "corrupt-manifest-nextfile"
    assert diagnostic_code("no meta-nextfile entry in descriptor") == "corrupt-manifest-nextfile"
    assert diagnostic_code("MANIFEST is missing required metadata") == "corrupt-manifest-nextfile"
    assert diagnostic_code("Corruption: no meta-lognumber entry in descriptor") == "corrupt-manifest-lognumber"
    assert diagnostic_code("no meta-lognumber entry in descriptor") == "corrupt-manifest-lognumber"
    assert diagnostic_code("Corruption: no last-sequence-number entry in descriptor") == "corrupt-manifest-lastsequence"
    assert diagnostic_code("no last-sequence-number entry in descriptor") == "corrupt-manifest-lastsequence"
    assert diagnostic_code("Corruption: block checksum mismatch") == "corrupt-sst-block-checksum"
    assert diagnostic_code("SST data block: block checksum mismatch") == "corrupt-sst-block-checksum"
    assert diagnostic_code("SST index block: block checksum mismatch") == "corrupt-sst-block-checksum"
    assert diagnostic_code("Corruption: CURRENT file does not end with newline: extra context") is None
    assert diagnostic_code("Corruption: no meta-nextfile entry in descriptor: extra context") is None
    assert diagnostic_code("Corruption: no meta-lognumber entry in descriptor: extra context") is None
    assert diagnostic_code("Corruption: no last-sequence-number entry in descriptor: extra context") is None
    assert diagnostic_code("Corruption: block checksum mismatch: extra context") is None
    assert diagnostic_code("IO error: /db/MANIFEST-000001: does not exist (create_if_missing is false)") is None
    assert diagnostic_code("segmentation fault") is None
