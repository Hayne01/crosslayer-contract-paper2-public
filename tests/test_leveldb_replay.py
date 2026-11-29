from __future__ import annotations

import base64
from pathlib import Path
import struct
import subprocess

import pytest

from crosslayer_contract import leveldb_adapter
from crosslayer_contract.events import Event, EventType, Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL
from crosslayer_contract.leveldb_replay import (
    BLOCK_SIZE,
    CRC32C_DELTA,
    UnsupportedReplay,
    crc32c,
    replay_leveldb_files,
    replay_leveldb_wal,
)
from crosslayer_contract.oracle import Classification, GoldenLog, Mutation, OracleResult


def varint(value: int) -> bytes:
    result = bytearray()
    while value >= 0x80:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def physical(payload: bytes, record_type: int = 1) -> bytes:
    crc = crc32c(bytes([record_type]) + payload)
    masked = (((crc >> 15) | (crc << 17)) + CRC32C_DELTA) & 0xFFFFFFFF
    return struct.pack("<IHB", masked, len(payload), record_type) + payload


def batch(sequence: int, operations: list[tuple[bytes, bytes | None]]) -> bytes:
    payload = bytearray()
    for key, value in operations:
        if value is None:
            payload.append(0)
            payload.extend(varint(len(key)))
            payload.extend(key)
        else:
            payload.append(1)
            payload.extend(varint(len(key)))
            payload.extend(key)
            payload.extend(varint(len(value)))
            payload.extend(value)
    return struct.pack("<QI", sequence, len(operations)) + payload


def wal(*records: bytes) -> bytes:
    return b"".join(physical(record) for record in records)


def manifest(log_number: int = 3, comparator: bytes = b"leveldb.BytewiseComparator") -> bytes:
    payload = bytearray()
    payload.append(1)
    payload.extend(varint(len(comparator)))
    payload.extend(comparator)
    for tag, value in ((2, log_number), (3, 20), (4, 2)):
        payload.append(tag)
        payload.extend(varint(value))
    return physical(bytes(payload))


def files(wal_data: bytes | None = None) -> dict[str, bytes]:
    result = {"CURRENT": b"MANIFEST-000001\n", "MANIFEST-000001": manifest()}
    if wal_data is not None:
        result["000003.log"] = wal_data
    return result


def test_crc32c_known_vector() -> None:
    assert crc32c(b"123456789") == 0xE3069283


def test_wal_replay_applies_complete_batches_in_order() -> None:
    data = wal(batch(1, [(b"a", b"1")]), batch(2, [(b"b", b"2"), (b"a", b"3")]))
    replay = replay_leveldb_wal(data)
    assert replay.error is None
    assert replay.state == {b"a": b"3", b"b": b"2"}
    assert replay.seqnos == (1, 2, 3)
    assert replay.complete_batches == 2


def test_wal_replay_ignores_trailing_partial_record() -> None:
    first = physical(batch(1, [(b"a", b"1")]))
    second = physical(batch(2, [(b"b", b"2")]))
    replay = replay_leveldb_wal(first + second[:-3])
    assert replay.error is None
    assert replay.state == {b"a": b"1"}
    assert replay.seqnos == (1,)


def test_wal_replay_reassembles_fragmented_records() -> None:
    record = batch(1, [(b"a", b"1")])
    data = physical(record[:5], 2) + physical(record[5:10], 3) + physical(record[10:], 4)
    replay = replay_leveldb_wal(data)
    assert replay.error is None
    assert replay.state == {b"a": b"1"}


def test_wal_replay_reports_checksum_corruption() -> None:
    data = bytearray(physical(batch(1, [(b"a", b"1")])))
    data[-1] ^= 1
    replay = replay_leveldb_wal(bytes(data))
    assert replay.error is not None
    assert "checksum mismatch" in replay.error


def test_wal_replay_rejects_wrong_batch_count() -> None:
    record = bytearray(batch(1, [(b"a", b"1")]))
    record[8:12] = struct.pack("<I", 2)
    replay = replay_leveldb_wal(wal(bytes(record)))
    assert replay.error is not None
    assert "wrong count" in replay.error


def test_wal_replay_rejects_nonempty_zero_type_record() -> None:
    replay = replay_leveldb_wal(physical(b"x", 0))
    assert replay.error is not None
    assert "unknown record type 0" in replay.error


def test_wal_replay_keeps_highest_sequence_for_each_key() -> None:
    data = wal(batch(5, [(b"a", b"new")]), batch(2, [(b"a", b"old")]))
    replay = replay_leveldb_wal(data)
    assert replay.error is None
    assert replay.state == {b"a": b"new"}
    assert replay.seqnos == (5, 2)


def test_file_replay_uses_manifest_log_number() -> None:
    stale = wal(batch(1, [(b"stale", b"x")]))
    active = wal(batch(3, [(b"active", b"y")]))
    image = files(active)
    image["000002.log"] = stale
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"active": b"y"}
    assert replay.log_numbers == (3,)


def test_file_replay_reports_missing_current() -> None:
    replay = replay_leveldb_files({"MANIFEST-000001": manifest()})
    assert replay.error == "CURRENT does not exist"


def test_file_replay_rejects_sst_instead_of_guessing() -> None:
    image = files()
    image["000004.ldb"] = b"not parsed"
    with pytest.raises(UnsupportedReplay, match="SST"):
        replay_leveldb_files(image)


def test_block_trailer_is_skipped() -> None:
    record = batch(1, [(b"a", b"1")])
    first = physical(record)
    padding = b"\x00" * (BLOCK_SIZE - len(first))
    replay = replay_leveldb_wal(first + padding + physical(batch(2, [(b"b", b"2")])))
    assert replay.error is None
    assert replay.state == {b"a": b"1", b"b": b"2"}


def test_check_recovery_compares_worker_with_replay(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = files(wal(batch(1, [(b"a", b"1")])))
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def fake_run_worker(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fake_run_worker)
    check = leveldb_adapter.check_recovery("worker", tmp_path, log, expected_files=image)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.replay.state == {b"a": b"1"}


def test_check_recovery_rejects_worker_replay_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = files(wal(batch(1, [(b"a", b"1")])))
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def fake_run_worker(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"32"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fake_run_worker)
    with pytest.raises(leveldb_adapter.ReplayMismatch, match="differs"):
        leveldb_adapter.check_recovery("worker", tmp_path, log, expected_files=image)


def test_stable_failed_open_is_checked_twice_without_mutation(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = tmp_path / "image"
    image.mkdir()
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, False),))
    calls = []

    def fail(*args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args[0], 1, "", "CURRENT does not exist")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files={"MANIFEST-000001": manifest()})
    assert len(calls) == 2
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.diagnostic_code == "missing-current"
    assert check.diagnostic_policy_version == "leveldb-recovery-diagnostic-v1"
    assert check.pre_namespace_sha256 == check.first_namespace_sha256 == check.second_namespace_sha256
    assert check.second_returncode == 1


def test_failed_open_that_mutates_on_second_restart_is_not_idempotent(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = tmp_path / "image"
    image.mkdir()
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, False),))
    calls = 0

    def fail(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            (image / "unexpected").write_bytes(b"mutation")
        return subprocess.CompletedProcess(args[0], 1, "", "CURRENT does not exist")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files={"MANIFEST-000001": manifest()})
    assert calls == 2
    assert check.classification == Classification.ORACLE_POLICY_MISMATCH
    assert not check.idempotent
    assert check.first_namespace_sha256 != check.second_namespace_sha256


def test_unknown_failed_open_diagnostic_is_not_an_automatic_pass(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = tmp_path / "image"
    image.mkdir()
    log = GoldenLog({}, ())

    def fail(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, "", "unexpected engine failure")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files={"MANIFEST-000001": manifest()})
    assert check.classification == Classification.ORACLE_POLICY_MISMATCH
    assert check.diagnostic_code is None
    assert not check.idempotent


def test_first_restart_may_repair_if_second_restart_is_stable(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = tmp_path / "image"
    image.mkdir()
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))
    calls = 0

    def scan(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            (image / "repair-marker").write_bytes(b"repaired")
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=files(wal(batch(1, [(b"a", b"1")]))))
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.pre_namespace_sha256 != check.first_namespace_sha256
    assert check.first_namespace_sha256 == check.second_namespace_sha256


def test_second_restart_state_change_blocks_pass(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))
    outputs = iter(('{"key_hex":"61","value_hex":"31"}\n', '{"key_hex":"61","value_hex":"32"}\n'))

    def scan(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, next(outputs), "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", tmp_path, log, expected_files=files(wal(batch(1, [(b"a", b"1")]))))
    assert check.classification == Classification.ORACLE_POLICY_MISMATCH
    assert not check.idempotent


def test_supported_probe_gate_runs_before_enumeration() -> None:
    record = physical(batch(1, [(b"a", b"1")]))
    trace = Trace((Event("w1", 1, EventType.WRITE, path="000003.log", fd=3, data_b64=base64.b64encode(record).decode()),))
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))
    leveldb_adapter.validate_supported_probe(trace, log)
    sst = Trace((Event("o1", 1, EventType.OPEN, path="000004.ldb", fd=4),))
    with pytest.raises(ValueError, match="unsupported LevelDB path"):
        leveldb_adapter.validate_supported_probe(sst, GoldenLog({}, ()))
    fragmented = Trace((Event("w1", 1, EventType.WRITE, path="000003.log", fd=3, data_b64=base64.b64encode(record[:-1]).decode()),))
    with pytest.raises(ValueError, match="WAL record mapping"):
        leveldb_adapter.validate_supported_probe(fragmented, log)


def test_replay_rejects_non_bytewise_comparator() -> None:
    image = files()
    image["MANIFEST-000001"] = manifest(comparator=b"leveldb.ReverseComparator")
    with pytest.raises(UnsupportedReplay, match="bytewise comparator"):
        replay_leveldb_files(image)


def test_independent_verifier_recomputes_exhaustive_results(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    import importlib.util

    from scripts import run_leveldb_probe

    verifier_path = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-verify_results.py"
    spec = importlib.util.spec_from_file_location("qwen_new_verify_results", verifier_path)
    assert spec is not None and spec.loader is not None
    qwen_new_verify_results = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qwen_new_verify_results)

    def encoded(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    trace = Trace(
        (
            Event("o1", 1, EventType.OPEN, path="MANIFEST-000001", fd=4),
            Event("w1", 2, EventType.WRITE, path="MANIFEST-000001", fd=4, data_b64=encoded(manifest())),
            Event("s1", 3, EventType.FDATASYNC, fd=4),
            Event("o2", 4, EventType.OPEN, path="000001.dbtmp", fd=5),
            Event("w2", 5, EventType.WRITE, path="000001.dbtmp", fd=5, data_b64=encoded(b"MANIFEST-000001\n")),
            Event("s2", 6, EventType.FDATASYNC, fd=5),
            Event("r1", 7, EventType.RENAME, path="000001.dbtmp", metadata={"new_path": "CURRENT"}),
            Event("o3", 8, EventType.OPEN, path=".", fd=6),
            Event("s3", 9, EventType.FDATASYNC, fd=6),
        )
    )

    def fake_check(worker, image, log, *, expected_files, preload, timeout):
        replay = replay_leveldb_files(expected_files)
        digest = leveldb_adapter.namespace_digest(image)
        failed = replay.error is not None
        return leveldb_adapter.RecoveryCheck(
            Classification.PASS,
            OracleResult(Classification.PASS, (), 0 if failed else 1),
            {},
            None if failed else {},
            replay.error,
            True,
            replay,
            digest,
            digest,
            digest,
            leveldb_adapter.diagnostic_code(replay.error),
            leveldb_adapter.DIAGNOSTIC_POLICY_VERSION,
            replay.error,
            1 if failed else 0,
            1 if failed else 0,
        )

    monkeypatch.setattr(run_leveldb_probe, "check_recovery", fake_check)
    output = tmp_path / "run"
    run_leveldb_probe.evaluate_trace(
        output,
        output / "snapshot",
        trace,
        [],
        worker=tmp_path / "worker",
        preload=tmp_path / "preload",
        synchronous=False,
        profile=LINUX_SYNC_MINIMAL,
        max_cuts=32,
        max_outcomes=64,
        timeout=1,
    )
    verification = qwen_new_verify_results.verify_run(output)
    assert verification["status"] == "pass", verification["errors"]
    assert verification["outcomes_checked"] > 0

    results = output / "results.jsonl"
    first = results.read_text(encoding="utf-8").splitlines()[0]
    with results.open("a", encoding="utf-8") as handle:
        handle.write(first + "\n")
    tampered = qwen_new_verify_results.verify_run(output)
    assert tampered["status"] == "fail"
    assert any("duplicate durability vector" in error for error in tampered["errors"])
