from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

from crosslayer_contract import leveldb_adapter
from crosslayer_contract.events import Event, EventType, Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, UNCONSTRAINED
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


def materialized_image(tmp_path: Path, contents: dict[str, bytes]) -> Path:
    image = tmp_path / "image"
    image.mkdir()
    for name, data in contents.items():
        (image / name).write_bytes(data)
    return image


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
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def fake_run_worker(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fake_run_worker)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.replay.state == {b"a": b"1"}


def test_check_recovery_rejects_worker_replay_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def fake_run_worker(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"32"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fake_run_worker)
    with pytest.raises(leveldb_adapter.ReplayMismatch, match="differs"):
        leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)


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
    assert check.diagnostic_policy_version == "leveldb-recovery-diagnostic-v2"
    assert check.pre_namespace_sha256 == check.first_namespace_sha256 == check.second_namespace_sha256
    assert check.second_returncode == 1


def test_recognized_failed_open_allows_only_runtime_artifact_churn(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    image = tmp_path / "image"
    image.mkdir()
    expected = {"MANIFEST-000001": manifest()}
    (image / "MANIFEST-000001").write_bytes(expected["MANIFEST-000001"])
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, False),))
    calls = 0

    def fail(*args, **kwargs):
        nonlocal calls
        calls += 1
        (image / "LOCK").write_bytes(b"")
        with (image / "LOG").open("ab") as handle:
            handle.write(str(calls).encode())
        return subprocess.CompletedProcess(args[0], 1, "", "CURRENT does not exist")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.pre_namespace_sha256 != check.first_namespace_sha256 != check.second_namespace_sha256
    assert check.recovery_stability_policy_version == "leveldb-recovery-stability-v2"


@pytest.mark.parametrize(
    ("expected", "worker_error", "code"),
    (
        (
            {"CURRENT": b"", "MANIFEST-000001": manifest()},
            "Corruption: CURRENT file does not end with newline",
            "corrupt-current-missing-newline",
        ),
        (
            {"CURRENT": b"MANIFEST-000001\n", "MANIFEST-000001": b""},
            "Corruption: no meta-nextfile entry in descriptor",
            "corrupt-manifest-nextfile",
        ),
    ),
)
def test_stable_structural_corruption_matches_worker_and_replay_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    expected: dict[str, bytes],
    worker_error: str,
    code: str,
) -> None:
    image = materialized_image(tmp_path, expected)

    def fail(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, "", worker_error)

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, GoldenLog({}, ()), expected_files=expected)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.diagnostic_code == code
    assert check.diagnostic_policy_version == "leveldb-recovery-diagnostic-v2"
    assert check.pre_namespace_sha256 == check.first_namespace_sha256 == check.second_namespace_sha256


def test_failed_open_cannot_mutate_protected_files(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = {"MANIFEST-000001": manifest()}
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, False),))

    def fail(*args, **kwargs):
        (image / "MANIFEST-000001").write_bytes(b"changed")
        return subprocess.CompletedProcess(args[0], 1, "", "CURRENT does not exist")

    monkeypatch.setattr(leveldb_adapter, "run_worker", fail)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.ORACLE_POLICY_MISMATCH
    assert not check.idempotent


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


def test_successful_recovery_may_rotate_metadata_if_logical_state_is_stable(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))
    calls = 0

    def scan(*args, **kwargs):
        nonlocal calls
        calls += 1
        manifest_name = f"MANIFEST-{calls + 3:06d}"
        (image / manifest_name).write_bytes(manifest())
        (image / "CURRENT").write_bytes((manifest_name + "\n").encode("utf-8"))
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert check.pre_namespace_sha256 != check.first_namespace_sha256
    assert check.first_namespace_sha256 != check.second_namespace_sha256


def test_successful_recovery_allows_engine_sst_flush_with_stable_logical_state(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def scan(*args, **kwargs):
        (image / "000005.ldb").write_bytes(b"engine-produced table")
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.PASS
    assert check.idempotent
    assert (image / "000005.ldb").is_file()


def test_successful_recovery_rejects_unexpected_paths(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))

    def scan(*args, **kwargs):
        (image / "repair-marker").write_bytes(b"unexpected")
        return subprocess.CompletedProcess(args[0], 0, '{"key_hex":"61","value_hex":"31"}\n', "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
    assert check.classification == Classification.ORACLE_POLICY_MISMATCH
    assert not check.idempotent


def test_second_restart_state_change_blocks_pass(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    expected = files(wal(batch(1, [(b"a", b"1")])))
    image = materialized_image(tmp_path, expected)
    log = GoldenLog({}, (Mutation(1, b"a", b"1", True, True),))
    outputs = iter(('{"key_hex":"61","value_hex":"31"}\n', '{"key_hex":"61","value_hex":"32"}\n'))

    def scan(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, next(outputs), "")

    monkeypatch.setattr(leveldb_adapter, "run_worker", scan)
    check = leveldb_adapter.check_recovery("worker", image, log, expected_files=expected)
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

    def fake_check(worker, image, log, *, expected_files, preload, timeout, first_snapshot=None):
        replay = replay_leveldb_files(expected_files)
        digest = leveldb_adapter.namespace_digest(image)
        if first_snapshot is not None:
            shutil.copytree(image, first_snapshot, dirs_exist_ok=True)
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
    original_results = results.read_text(encoding="utf-8")
    first = original_results.splitlines()[0]
    with results.open("a", encoding="utf-8") as handle:
        handle.write(first + "\n")
    tampered = qwen_new_verify_results.verify_run(output)
    assert tampered["status"] == "fail"
    assert any("duplicate durability vector" in error for error in tampered["errors"])

    results.write_text(original_results, encoding="utf-8")
    summary_path = output / "summary.json"
    original_summary = summary_path.read_text(encoding="utf-8")
    summary = json.loads(original_summary)
    summary["crash_cuts"] = summary["crash_cuts"][1:]
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    tampered = qwen_new_verify_results.verify_run(output)
    assert any("deterministic selection" in error for error in tampered["errors"])
    summary_path.write_text(original_summary, encoding="utf-8")

    rows = [json.loads(line) for line in original_results.splitlines()]
    rows[0]["diagnostic_code"] = "missing-current-target"
    results.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    tampered = qwen_new_verify_results.verify_run(output)
    assert any("diagnostic code mismatch" in error for error in tampered["errors"])


def test_independent_verifier_counts_budget_failure_once(tmp_path) -> None:
    import importlib.util

    verifier_path = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-verify_results.py"
    spec = importlib.util.spec_from_file_location("qwen_new_verify_results_budget", verifier_path)
    assert spec is not None and spec.loader is not None
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)

    output = tmp_path / "budget-run"
    (output / "snapshot").mkdir(parents=True)
    trace = Trace((Event("w1", 1, EventType.WRITE, path="000003.log", data_b64=base64.b64encode(b"x").decode()),))
    trace.to_jsonl(output / "trace.jsonl")
    (output / "populate.stdout.jsonl").write_text("", encoding="utf-8")
    message = "crash outcome space too large at cut 1: exceeds 1"
    (output / "results.jsonl").write_text(json.dumps({"cut": 1, "evaluation_error": message}) + "\n", encoding="utf-8")
    summary = {
        "profile": UNCONSTRAINED.to_dict(),
        "synchronous": False,
        "trace_sha256": hashlib.sha256((output / "trace.jsonl").read_bytes()).hexdigest(),
        "trace_events": 1,
        "crash_cuts": [1],
        "max_cuts": 32,
        "max_outcomes": 1,
        "crash_cuts_total": 1,
        "crash_cuts_selected": 1,
        "crash_cuts_omitted": 0,
        "counts": {"enumeration_error": 1},
    }
    (output / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    verification = verifier.verify_run(output)
    assert verification["status"] == "pass", verification["errors"]
    assert verification["counts"] == {"enumeration_error": 1}
