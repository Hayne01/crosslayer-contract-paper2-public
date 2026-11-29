from __future__ import annotations

import struct
import subprocess

import pytest

from crosslayer_contract import leveldb_adapter
from crosslayer_contract.leveldb_replay import (
    BLOCK_SIZE,
    CRC32C_DELTA,
    UnsupportedReplay,
    crc32c,
    replay_leveldb_files,
    replay_leveldb_wal,
)
from crosslayer_contract.oracle import Classification, GoldenLog, Mutation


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


def manifest(log_number: int = 3) -> bytes:
    comparator = b"leveldb.BytewiseComparator"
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
