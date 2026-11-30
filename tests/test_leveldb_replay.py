from __future__ import annotations

import base64
import hashlib
import json
import sys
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
    BLOOM_FILTER_POLICY,
    CRC32C_DELTA,
    MAX_SEQUENCE,
    MAX_SNAPPY_BLOCK_SIZE,
    UnsupportedReplay,
    _snappy_uncompress,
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


def snappy_literal(data: bytes) -> bytes:
    if not data:
        return b"\x00"
    length_code = len(data) - 1
    if length_code < 60:
        header = bytes([length_code << 2])
    else:
        extra = max(1, (length_code.bit_length() + 7) // 8)
        header = bytes([(59 + extra) << 2]) + length_code.to_bytes(extra, "little")
    return varint(len(data)) + header + data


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


def manifest(
    log_number: int = 3,
    comparator: bytes | None = b"leveldb.BytewiseComparator",
    *,
    omit_tags: tuple[int, ...] = (),
) -> bytes:
    payload = bytearray()
    if comparator is not None and 1 not in omit_tags:
        payload.append(1)
        payload.extend(varint(len(comparator)))
        payload.extend(comparator)
    for tag, value in ((2, log_number), (3, 20), (4, 2)):
        if tag not in omit_tags:
            payload.append(tag)
            payload.extend(varint(value))
    return physical(bytes(payload))


def files(wal_data: bytes | None = None) -> dict[str, bytes]:
    result = {"CURRENT": b"MANIFEST-000001\n", "MANIFEST-000001": manifest()}
    if wal_data is not None:
        result["000003.log"] = wal_data
    return result


def internal_key(key: bytes, sequence: int, value_type: int = 1) -> bytes:
    return key + struct.pack("<Q", (sequence << 8) | value_type)


def leveldb_hash(data: bytes) -> int:
    mask = 0xFFFFFFFF
    multiplier = 0xC6A4A793
    value = (0xBC9F1D34 ^ (len(data) * multiplier)) & mask
    offset = 0
    while offset + 4 <= len(data):
        value = (value + int.from_bytes(data[offset : offset + 4], "little")) & mask
        value = (value * multiplier) & mask
        value ^= value >> 16
        offset += 4
    for index in range(offset, len(data)):
        value = (value + (data[index] << (8 * (index - offset)))) & mask
    if offset != len(data):
        value = (value * multiplier) & mask
        value ^= value >> 24
    return value & mask


def bloom_filter(keys: list[bytes], bits_per_key: int = 10) -> bytes:
    bit_count = max(len(keys) * bits_per_key, 64)
    byte_count = (bit_count + 7) // 8
    bit_count = byte_count * 8
    array = bytearray(byte_count)
    probe_count = max(1, min(30, int(bits_per_key * 0.69)))
    for key in keys:
        value = leveldb_hash(key)
        delta = ((value >> 17) | (value << 15)) & 0xFFFFFFFF
        for _ in range(probe_count):
            position = value % bit_count
            array[position // 8] |= 1 << (position % 8)
            value = (value + delta) & 0xFFFFFFFF
    return bytes(array) + bytes([probe_count])


def bloom_filter_block(filters: list[bytes]) -> bytes:
    offsets = []
    payload = bytearray()
    for filter_data in filters:
        offsets.append(len(payload))
        payload.extend(filter_data)
    array_offset = len(payload)
    for offset in offsets:
        payload.extend(struct.pack("<I", offset))
    payload.extend(struct.pack("<I", array_offset))
    payload.append(11)
    return bytes(payload)


def raw_block(payload: bytes, *, compression: int = 0) -> bytes:
    if compression == 1:
        payload = snappy_literal(payload)
    crc = crc32c(payload + bytes([compression]))
    masked = (((crc >> 15) | (crc << 17)) + CRC32C_DELTA) & 0xFFFFFFFF
    return payload + bytes([compression]) + struct.pack("<I", masked)


def encoded_block(
    entries: list[tuple[bytes, bytes]],
    *,
    compression: int = 0,
    restart_count: int | None = None,
    restart_offsets: list[int] | None = None,
    shared_keys: bool = False,
) -> bytes:
    body = bytearray()
    previous = b""
    for key, value in entries:
        shared = 0
        if shared_keys:
            for left, right in zip(previous, key):
                if left != right:
                    break
                shared += 1
        body.extend(varint(shared))
        body.extend(varint(len(key) - shared))
        body.extend(varint(len(value)))
        body.extend(key[shared:])
        body.extend(value)
        previous = key
    if restart_offsets is None:
        offsets = [0]
    else:
        offsets = restart_offsets
    count = len(offsets) if restart_count is None else restart_count
    payload = bytes(body) + b"".join(struct.pack("<I", offset) for offset in offsets) + struct.pack("<I", count)
    return raw_block(payload, compression=compression)


def sst(
    entries: list[tuple[bytes, bytes]],
    *,
    group_size: int = 2,
    compression: int = 0,
    restart_count: int | None = None,
    restart_offsets: list[int] | None = None,
    metaindex_entries: list[tuple[bytes, bytes]] | None = None,
    filter_contents: bytes | None = None,
    filter_compression: int = 0,
    index_separators: list[bytes] | None = None,
    index_handle_suffix: bytes = b"",
    footer_padding_byte: int = 0,
    shared_keys: bool = False,
    sort_metaindex_entries: bool = True,
    magic: int = 0xDB4775248B80FB57,
) -> bytes:
    body = bytearray()
    index_entries: list[tuple[bytes, bytes]] = []
    for start in range(0, len(entries), group_size):
        group = entries[start : start + group_size]
        block = encoded_block(
            group,
            compression=compression,
            restart_count=restart_count,
            restart_offsets=restart_offsets,
            shared_keys=shared_keys,
        )
        handle = varint(len(body)) + varint(len(block) - 5) + index_handle_suffix
        separator = group[-1][0] if index_separators is None else index_separators[start // group_size]
        index_entries.append((separator, handle))
        body.extend(block)
    meta_entries = list(metaindex_entries or [])
    if filter_contents is not None:
        filter_block = raw_block(filter_contents, compression=filter_compression)
        filter_handle = varint(len(body)) + varint(len(filter_block) - 5)
        body.extend(filter_block)
        meta_entries.append((b"filter.leveldb.BuiltinBloomFilter2", filter_handle))
    if sort_metaindex_entries:
        meta_entries.sort()
    metaindex = encoded_block(meta_entries)
    metaindex_handle = varint(len(body)) + varint(len(metaindex) - 5)
    body.extend(metaindex)
    index = encoded_block(index_entries)
    index_handle = varint(len(body)) + varint(len(index) - 5)
    body.extend(index)
    footer = bytearray(metaindex_handle + index_handle)
    footer.extend(bytes([footer_padding_byte]) * (40 - len(footer)))
    footer.extend(struct.pack("<Q", magic))
    return bytes(body) + bytes(footer)


def manifest_with_table(
    table: bytes,
    entries: list[tuple[bytes, bytes]],
    *,
    number: int = 4,
    level: int = 0,
    log_number: int = 8,
    previous_log_number: int = 0,
    next_file_number: int = 9,
    last_sequence: int = 7,
) -> bytes:
    payload = bytearray()
    payload.append(1)
    payload.extend(varint(len(b"leveldb.BytewiseComparator")))
    payload.extend(b"leveldb.BytewiseComparator")
    for tag, value in ((2, log_number), (9, previous_log_number), (3, next_file_number), (4, last_sequence)):
        payload.append(tag)
        payload.extend(varint(value))
    payload.append(7)
    payload.extend(varint(level))
    payload.extend(varint(number))
    payload.extend(varint(len(table)))
    payload.extend(varint(len(entries[0][0])))
    payload.extend(entries[0][0])
    payload.extend(varint(len(entries[-1][0])))
    payload.extend(entries[-1][0])
    return physical(bytes(payload))


def table_files(
    entries: list[tuple[bytes, bytes]],
    wal_data: bytes | None = None,
    **kwargs: object,
) -> tuple[dict[str, bytes], bytes]:
    table = sst(entries, **kwargs)
    image = {"CURRENT": b"MANIFEST-000001\n", "000004.ldb": table}
    image["MANIFEST-000001"] = manifest_with_table(table, entries)
    if wal_data is not None:
        image["000008.log"] = wal_data
    return image, table


def materialized_image(tmp_path: Path, contents: dict[str, bytes]) -> Path:
    image = tmp_path / "image"
    image.mkdir()
    for name, data in contents.items():
        (image / name).write_bytes(data)
    return image


def test_crc32c_known_vector() -> None:
    assert crc32c(b"123456789") == 0xE3069283


def test_snappy_uncompress_handles_overlapping_copy() -> None:
    assert _snappy_uncompress(b"\x09\x08abc\x09\x03", "Snappy test") == b"abcabcabc"


def test_snappy_uncompress_handles_extended_literal_length() -> None:
    payload = b"x" * 300
    assert _snappy_uncompress(snappy_literal(payload), "Snappy test") == payload


def test_snappy_uncompress_reports_oversized_block_as_unsupported() -> None:
    with pytest.raises(UnsupportedReplay, match="supported size limit"):
        _snappy_uncompress(varint(MAX_SNAPPY_BLOCK_SIZE + 1), "Snappy test")


@pytest.mark.parametrize(
    "payload",
    (
        b"",
        b"\x09\x08ab",
        b"\x09\x08abc\x09\x00",
        b"\x09\x08abc\x09\x04",
        b"\x09\x08abc\x09\x03\x00",
        b"\x01\x08",
    ),
)
def test_snappy_uncompress_rejects_malformed_streams(payload: bytes) -> None:
    with pytest.raises(ValueError, match="Snappy"):
        _snappy_uncompress(payload, "Snappy test")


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


def test_wal_replay_accepts_empty_first_fragment_before_full_record() -> None:
    replay = replay_leveldb_wal(physical(b"", 2) + physical(batch(1, [(b"a", b"1")]), 1))
    assert replay.error is None
    assert replay.state == {b"a": b"1"}
    assert replay.seqnos == (1,)


def test_wal_replay_rejects_last_fragment_after_empty_first_and_full_record() -> None:
    record = batch(1, [(b"a", b"1")])
    replay = replay_leveldb_wal(
        physical(b"", 2) + physical(record, 1) + physical(record, 4)
    )
    assert replay.error == "missing start of fragmented record"
    assert replay.state == {}


def test_wal_replay_rejects_nonempty_first_fragment_before_full_record() -> None:
    record = batch(1, [(b"a", b"1")])
    replay = replay_leveldb_wal(physical(record[:5], 2) + physical(record, 1))
    assert replay.error == "partial record without end"
    assert replay.state == {}


def test_file_replay_preserves_duplicate_sequence_on_different_keys() -> None:
    image = files(wal(batch(1, [(b"a", b"1")]), batch(1, [(b"b", b"2")])))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"1", b"b": b"2"}
    assert replay.seqnos == (1, 1)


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


def test_wal_replay_rejects_zero_type_record_during_fragmentation() -> None:
    record = batch(1, [(b"a", b"1")])
    replay = replay_leveldb_wal(physical(record[:5], 2) + physical(b"", 0))
    assert replay.error == "error in middle of fragmented record"


def test_wal_replay_rejects_incomplete_record_in_exact_full_block() -> None:
    record = struct.pack("<IHB", 0, BLOCK_SIZE, 1) + b"\x00" * (BLOCK_SIZE - 7)
    replay = replay_leveldb_wal(record)
    assert replay.error == "bad record length at offset 0"


def test_wal_replay_keeps_highest_sequence_for_each_key() -> None:
    data = wal(batch(5, [(b"a", b"new")]), batch(2, [(b"a", b"old")]))
    replay = replay_leveldb_wal(data)
    assert replay.error is None
    assert replay.state == {b"a": b"new"}
    assert replay.seqnos == (5, 2)


def test_wal_replay_uses_native_type_order_at_equal_sequence() -> None:
    deleted_first = wal(
        batch(2, [(b"a", None)]),
        batch(2, [(b"a", b"value")]),
    )
    put_first = wal(
        batch(2, [(b"a", b"value")]),
        batch(2, [(b"a", None)]),
    )
    assert replay_leveldb_wal(deleted_first).state == {}
    assert replay_leveldb_wal(put_first).state == {}


def test_file_replay_uses_manifest_log_number() -> None:
    stale = wal(batch(1, [(b"stale", b"x")]))
    active = wal(batch(3, [(b"active", b"y")]))
    image = files(active)
    image["000002.log"] = stale
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"active": b"y"}
    assert replay.log_numbers == (3,)


def test_file_replay_accepts_comparatorless_manifest_in_bytewise_subset() -> None:
    image = files(wal(batch(1, [(b"a", b"value")])))
    image["MANIFEST-000001"] = manifest(comparator=None)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_accepts_raw_non_utf8_current_filename() -> None:
    image = files(wal(batch(1, [(b"a", b"value")])))
    manifest_name = b"MANIFEST-\xff\n"
    image["CURRENT"] = manifest_name
    raw_name = manifest_name[:-1].decode(sys.getfilesystemencoding(), "surrogateescape")
    image[raw_name] = image.pop("MANIFEST-000001")
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


@pytest.mark.parametrize(
    ("omit_tag", "diagnostic", "code"),
    (
        (2, "no meta-lognumber entry in descriptor", "corrupt-manifest-lognumber"),
        (4, "no last-sequence-number entry in descriptor", "corrupt-manifest-lastsequence"),
    ),
)
def test_file_replay_reports_missing_manifest_metadata(omit_tag: int, diagnostic: str, code: str) -> None:
    image = files()
    image["MANIFEST-000001"] = manifest(omit_tags=(omit_tag,))
    replay = replay_leveldb_files(image)
    assert replay.error == diagnostic
    assert leveldb_adapter.diagnostic_code(replay.error) == code


def test_file_replay_reports_missing_current() -> None:
    replay = replay_leveldb_files({"MANIFEST-000001": manifest()})
    assert replay.error == "CURRENT does not exist"


def test_file_replay_ignores_nonactive_sst_instead_of_guessing() -> None:
    image = files()
    image["000004.ldb"] = b"not an active table"
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {}


def test_file_replay_ignores_valid_orphan_sst_with_unique_key() -> None:
    image, _ = table_files([(internal_key(b"active", 2), b"value")])
    _orphan_image, orphan_table = table_files([(internal_key(b"orphan-only", 1), b"orphan-value")])
    image["000005.ldb"] = orphan_table
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"active": b"value"}
    assert replay.seqnos == (2,)


def test_file_replay_merges_sst_and_wal_by_sequence() -> None:
    entries = [
        (internal_key(b"a", 2), b"old"),
        (internal_key(b"b", 3), b"keep"),
        (internal_key(b"c", 4, 0), b""),
    ]
    logs = wal(
        batch(5, [(b"a", b"new")]),
        batch(6, [(b"b", None)]),
        batch(7, [(b"d", b"tail")]),
    )
    image, _ = table_files(entries, logs)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"new", b"d": b"tail"}
    assert replay.seqnos == (2, 3, 4, 5, 6, 7)
    assert replay.log_numbers == (8,)
    assert replay.complete_batches == 3


def test_file_replay_uses_native_descending_type_order_at_equal_sequence() -> None:
    entries = [
        (internal_key(b"a", 2, 1), b"value"),
        (internal_key(b"a", 2, 0), b""),
    ]
    image, _ = table_files(entries)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {}
    assert replay.seqnos == (2, 2)


def test_file_replay_rejects_ascending_type_order_at_equal_sequence() -> None:
    entries = [
        (internal_key(b"a", 2, 0), b""),
        (internal_key(b"a", 2, 1), b"value"),
    ]
    image, table = table_files(entries)
    image["MANIFEST-000001"] = manifest_with_table(table, list(reversed(entries)))
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "internal keys are not strictly ordered" in replay.error


def test_file_replay_uses_sst_suffix_and_previous_log() -> None:
    entries = [(internal_key(b"a", 2), b"table")]
    image, _ = table_files(entries)
    image["000004.sst"] = image.pop("000004.ldb")
    image["MANIFEST-000001"] = manifest_with_table(
        image["000004.sst"], entries, previous_log_number=7, last_sequence=3
    )
    image["000007.log"] = wal(batch(1, [(b"a", b"older")]))
    image["000008.log"] = wal(batch(3, [(b"b", b"newer")]))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"table", b"b": b"newer"}
    assert replay.seqnos == (1, 2, 3)
    assert replay.log_numbers == (7, 8)


def test_manifest_delete_then_add_cancels_deletion_in_one_record() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, table = table_files(entries)
    encoded = manifest_with_table(table, entries)
    payload_length = struct.unpack_from("<I", encoded, 4)[0]
    edit = encoded[7 : 7 + payload_length]
    record = bytearray()
    record.append(6)
    record.extend(varint(0))
    record.extend(varint(4))
    record.extend(edit)
    image["MANIFEST-000001"] = physical(bytes(record))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_manifest_later_deletion_removes_earlier_table() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, table = table_files(entries)
    deletion = bytes([6]) + varint(0) + varint(4)
    image["MANIFEST-000001"] = manifest_with_table(table, entries) + physical(deletion)
    image.pop("000004.ldb")
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {}


def test_file_replay_rejects_missing_active_table() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries)
    image.pop("000004.ldb")
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "non-existent file" in replay.error


def test_file_replay_rejects_active_table_size_mismatch() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries)
    image["000004.ldb"] += b"x"
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "file size" in replay.error


def test_file_replay_rejects_bad_sst_footer_magic() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, magic=0)
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "bad magic" in replay.error


def test_file_replay_rejects_sst_block_checksum_mismatch() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, table = table_files(entries)
    corrupted = bytearray(table)
    corrupted[0] ^= 1
    image["000004.ldb"] = bytes(corrupted)
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "block checksum mismatch" in replay.error
    assert leveldb_adapter.diagnostic_code(replay.error) == "corrupt-sst-block-checksum"


def test_file_replay_rejects_malformed_restart_array_with_valid_crc() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, restart_count=99)
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "restart array" in replay.error


def test_file_replay_accepts_exact_sst_wal_duplicate_sequence() -> None:
    entries = [(internal_key(b"a", 2), b"table")]
    image, _ = table_files(entries, wal(batch(2, [(b"a", b"table")])))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"table"}
    assert replay.seqnos == (2,)


def test_file_replay_accepts_exact_sst_wal_duplicate_tombstone() -> None:
    entries = [(internal_key(b"a", 2, 0), b"")]
    image, _ = table_files(entries, wal(batch(2, [(b"a", None)])))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {}
    assert replay.seqnos == (2,)


def test_file_replay_rejects_conflicting_duplicate_sequence() -> None:
    entries = [(internal_key(b"a", 2), b"table")]
    image, _ = table_files(entries, wal(batch(2, [(b"a", b"different")])))
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "conflicting duplicate sequence" in replay.error


def test_file_replay_accepts_canonical_empty_metaindex_block() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries)
    assert encoded_block([])[:-5] == b"\x00\x00\x00\x00\x01\x00\x00\x00"
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_ignores_corrupted_metaindex_without_filter_policy() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, table = table_files(entries, group_size=1)
    data_block = encoded_block(entries)
    metaindex = encoded_block([])
    corrupted = bytearray(table)
    corrupted[len(data_block) + len(metaindex) - 1] ^= 1
    image["000004.ldb"] = bytes(corrupted)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_accepts_shared_key_prefixes_in_data_blocks() -> None:
    entries = [
        (internal_key(b"apple", 3), b"first"),
        (internal_key(b"apply", 2), b"second"),
        (internal_key(b"apt", 1), b"third"),
    ]
    image, _ = table_files(entries, group_size=3, shared_keys=True)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"apple": b"first", b"apply": b"second", b"apt": b"third"}


def test_file_replay_ignores_valid_nonfilter_metaindex_without_filter_policy() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, metaindex_entries=[(b"stats", b"opaque")])
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_rejects_empty_block_without_restart_point() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, restart_count=0, restart_offsets=[])
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "no restart points" in replay.error


def test_file_replay_accepts_restarts_as_subset_of_entry_boundaries() -> None:
    entries = [
        (internal_key(b"a", 3), b"1"),
        (internal_key(b"b", 2), b"2"),
        (internal_key(b"c", 1), b"3"),
    ]
    image, _ = table_files(entries, group_size=3, restart_offsets=[0, 26])
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"1", b"b": b"2", b"c": b"3"}


def test_file_replay_rejects_restart_inside_entry() -> None:
    entries = [
        (internal_key(b"a", 3), b"first"),
        (internal_key(b"b", 2), b"second"),
    ]
    image, _ = table_files(entries, group_size=2, restart_offsets=[0, 1])
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "restart points do not match entry boundaries" in replay.error


def test_file_replay_ignores_wal_filename_aliases() -> None:
    image = files(wal(batch(1, [(b"canonical", b"yes")])))
    image["2.log"] = wal(batch(1, [(b"alias", b"no")]))
    image["００３.log"] = wal(batch(1, [(b"unicode", b"no")]))
    image["18446744073709551616.log"] = wal(batch(1, [(b"overflow", b"no")]))
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"canonical": b"yes"}
    assert replay.log_numbers == (3,)


def test_file_replay_does_not_read_bytes_from_wal_filename_alias() -> None:
    image = files()
    image["3.log"] = wal(batch(1, [(b"alias", b"no")]))
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "non-existent log file: 000003.log" in replay.error
    assert replay.state == {}


def test_file_replay_accepts_snappy_compressed_sst() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, compression=1)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}
    assert replay.seqnos == (2,)


def test_file_replay_rejects_zstd_sst_as_unsupported() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, compression=2)
    with pytest.raises(UnsupportedReplay, match="Zstd"):
        replay_leveldb_files(image)


def test_file_replay_validates_snappy_data_and_bloom_filter_blocks() -> None:
    entries = [
        (internal_key(b"a", 4), b"first"),
        (internal_key(b"b", 3), b"second"),
        (internal_key(b"c", 2), b"third"),
    ]
    filter_contents = bloom_filter_block([bloom_filter([key[:-8] for key, _ in entries])])
    image, _ = table_files(
        entries,
        group_size=1,
        compression=1,
        filter_contents=filter_contents,
        filter_compression=1,
    )
    replay = replay_leveldb_files(image, filter_policy=BLOOM_FILTER_POLICY)
    assert replay.error is None
    assert replay.state == {b"a": b"first", b"b": b"second", b"c": b"third"}
    assert replay.seqnos == (2, 3, 4)


def test_file_replay_requires_requested_filter_entry() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries)
    replay = replay_leveldb_files(image, filter_policy=BLOOM_FILTER_POLICY)
    assert replay.error is not None
    assert "requested filter entry" in replay.error


def test_file_replay_rejects_unsorted_metaindex_with_filter_policy() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    filter_contents = bloom_filter_block([bloom_filter([b"a"])])
    image, _ = table_files(
        entries,
        metaindex_entries=[(b"zzz", b"opaque")],
        filter_contents=filter_contents,
        sort_metaindex_entries=False,
    )
    replay = replay_leveldb_files(image, filter_policy=BLOOM_FILTER_POLICY)
    assert replay.error is not None
    assert "metaindex keys are not strictly ordered" in replay.error


def test_file_replay_rejects_filter_that_omits_a_data_key() -> None:
    entries = [
        (internal_key(b"a", 2), b"first"),
        (internal_key(b"b", 1), b"second"),
    ]
    filter_contents = bloom_filter_block([bloom_filter([entries[0][0][:-8]])])
    image, _ = table_files(entries, group_size=1, filter_contents=filter_contents)
    replay = replay_leveldb_files(image, filter_policy=BLOOM_FILTER_POLICY)
    assert replay.error is not None
    assert "filter rejects a key" in replay.error


def test_file_replay_rejects_unknown_filter_policy() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries)
    with pytest.raises(UnsupportedReplay, match="unsupported SST filter policy"):
        replay_leveldb_files(image, filter_policy="example.UnknownFilter")


def test_file_replay_rejects_range_tombstone_as_corruption() -> None:
    entries = [(internal_key(b"a", 2, 2), b"range")]
    image, _ = table_files(entries)
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "invalid internal-key value type 2" in replay.error


def test_file_replay_ignores_filter_metaindex_without_filter_policy() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, metaindex_entries=[(b"filter.leveldb.BuiltinBloomFilter2", b"handle")])
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_rejects_unknown_manifest_extension_as_corruption() -> None:
    image = files()
    image["MANIFEST-000001"] += physical(bytes([100]))
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "unknown MANIFEST tag 100" in replay.error


def test_file_replay_accepts_footer_padding_and_index_handle_suffix() -> None:
    entries = [(internal_key(b"a", 2), b"value")]
    image, _ = table_files(entries, index_handle_suffix=b"future extension", footer_padding_byte=0xA5)
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"a": b"value"}


def test_file_replay_rejects_index_separator_before_block_last_key() -> None:
    entries = [
        (internal_key(b"a", 2), b"first"),
        (internal_key(b"c", 3), b"second"),
    ]
    image, _ = table_files(
        entries,
        group_size=1,
        index_separators=[internal_key(b"a", 3), entries[-1][0]],
    )
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "separator precedes" in replay.error


def test_file_replay_rejects_index_separator_reaching_next_block() -> None:
    entries = [
        (internal_key(b"a", 2), b"first"),
        (internal_key(b"c", 3), b"second"),
    ]
    image, _ = table_files(
        entries,
        group_size=1,
        index_separators=[internal_key(b"c", 2), internal_key(b"d", MAX_SEQUENCE)],
    )
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "does not precede the next block" in replay.error


def test_file_replay_accepts_shortened_index_separator() -> None:
    entries = [
        (internal_key(b"apple", 2), b"first"),
        (internal_key(b"apply", 3), b"second"),
    ]
    image, _ = table_files(
        entries,
        group_size=1,
        index_separators=[internal_key(b"applf", MAX_SEQUENCE), entries[-1][0]],
    )
    replay = replay_leveldb_files(image)
    assert replay.error is None
    assert replay.state == {b"apple": b"first", b"apply": b"second"}


def test_wal_replay_rejects_sequence_above_56_bit_limit() -> None:
    replay = replay_leveldb_wal(wal(batch(MAX_SEQUENCE + 1, [(b"a", b"value")])))
    assert replay.error is not None
    assert "56-bit limit" in replay.error


def test_wal_replay_rejects_batch_sequence_overflow() -> None:
    replay = replay_leveldb_wal(wal(batch(MAX_SEQUENCE, [(b"a", b"1"), (b"b", b"2")])))
    assert replay.error is not None
    assert "56-bit limit" in replay.error


def test_wal_replay_accepts_last_valid_sequence() -> None:
    replay = replay_leveldb_wal(wal(batch(MAX_SEQUENCE, [(b"a", b"value")])))
    assert replay.error is None
    assert replay.state == {b"a": b"value"}
    assert replay.seqnos == (MAX_SEQUENCE,)


def test_manifest_rejects_last_sequence_above_56_bit_limit() -> None:
    image = files()
    payload = bytes([4]) + varint(MAX_SEQUENCE + 1)
    image["MANIFEST-000001"] = manifest() + physical(payload)
    replay = replay_leveldb_files(image)
    assert replay.error is not None
    assert "56-bit limit" in replay.error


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
    assert check.diagnostic_policy_version == "leveldb-recovery-diagnostic-v3"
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
        (
            {"CURRENT": b"MANIFEST-000001\n", "MANIFEST-000001": manifest(omit_tags=(2,))},
            "Corruption: no meta-lognumber entry in descriptor",
            "corrupt-manifest-lognumber",
        ),
        (
            {"CURRENT": b"MANIFEST-000001\n", "MANIFEST-000001": manifest(omit_tags=(4,))},
            "Corruption: no last-sequence-number entry in descriptor",
            "corrupt-manifest-lastsequence",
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
    assert check.diagnostic_policy_version == "leveldb-recovery-diagnostic-v3"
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


@pytest.fixture
def verifier_run(monkeypatch: pytest.MonkeyPatch, tmp_path):
    import importlib.util

    from scripts import run_leveldb_probe
    from crosslayer_contract.filesystem import load_guarantee_configuration

    verifier_path = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-verify_results.py"
    spec = importlib.util.spec_from_file_location("qwen_new_verify_results", verifier_path)
    assert spec is not None and spec.loader is not None
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)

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
            classification=Classification.PASS,
            result=OracleResult(Classification.PASS, (), 0 if failed else 1),
            actual={},
            second_actual={},
            recovery_error=replay.error,
            idempotent=True,
            replay=replay,
            pre_namespace_sha256=digest,
            first_namespace_sha256=digest,
            second_namespace_sha256=digest,
            diagnostic_code=leveldb_adapter.diagnostic_code(replay.error),
            diagnostic_policy_version=leveldb_adapter.DIAGNOSTIC_POLICY_VERSION,
            second_recovery_error=replay.error,
            first_returncode=1 if failed else 0,
            second_returncode=1 if failed else 0,
            first_stdout="",
            first_stderr=replay.error or "",
            second_stdout="",
            second_stderr=replay.error or "",
        )

    def fake_run_worker(_worker, arguments, *, db, preload, timeout):
        archived = {path.name: path.read_bytes() for path in db.iterdir() if path.is_file()}
        error = replay_leveldb_files(archived).error
        return subprocess.CompletedProcess(arguments, 1 if error else 0, "", error or "")

    monkeypatch.setattr(run_leveldb_probe, "check_recovery", fake_check)
    monkeypatch.setattr(verifier, "run_worker", fake_run_worker)
    worker = tmp_path / "worker"
    preload = tmp_path / "preload"
    worker.write_bytes(b"dummy worker")
    preload.write_bytes(b"dummy preload")
    output = tmp_path / "run"
    guarantee_config = load_guarantee_configuration(
        Path(__file__).resolve().parents[1] / "config" / "qwen-new-filesystem-guarantees.json"
    )
    run_leveldb_probe.evaluate_trace(
        output, output / "snapshot", trace, [], worker=worker, preload=preload,
        synchronous=False, profile=LINUX_SYNC_MINIMAL, max_cuts=32, max_outcomes=64, timeout=1,
        guarantee_config=guarantee_config,
    )

    def verify(**overrides):
        parameters = dict(
            expected_profile=LINUX_SYNC_MINIMAL, max_cuts=32, max_outcomes=64,
            worker=worker, preload=preload,
        )
        parameters.update(overrides)
        return verifier.verify_run(output, **parameters)

    verify.verifier = verifier
    return output, worker, preload, verify


def _read_rows(run: Path) -> list[dict]:
    return [json.loads(line) for line in (run / "results.jsonl").read_text(encoding="utf-8").splitlines()]


def _write_rows(run: Path, rows: list[dict]) -> None:
    (run / "results.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8",
    )


def test_guarantee_configuration_is_end_to_end_auditable(verifier_run) -> None:
    import importlib.util

    from crosslayer_contract.filesystem import load_guarantee_configuration

    root = Path(__file__).resolve().parents[1]
    config_path = root / "config" / "qwen-new-filesystem-guarantees.json"
    config = load_guarantee_configuration(config_path)
    output, _worker, _preload, verify = verifier_run
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["guarantee_config"] == config.to_dict()
    rows = _read_rows(output)
    assert rows
    for row in rows:
        assert row["guarantee_config"] == config.to_dict()
        assert row["reachability_assessment"] == config.assess(row["namespace_outcomes"])
        assert all(
            declaration["physical_reachability"] == "not-established"
            for declaration in row["reachability_assessment"]["filesystems"].values()
        )

    spec = importlib.util.spec_from_file_location(
        "qwen_new_audit_guarantees_end_to_end", root / "scripts" / "qwen-new-audit_guarantees.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.audit(output, config_path)
    assert report["status"] == "pass"
    assert report["checked_outcomes"] == len(rows)
    assert verify()["status"] == "pass"

    original_rows = (output / "results.jsonl").read_text(encoding="utf-8")
    rows[0]["guarantee_config"]["digest"] = "0" * 64
    _write_rows(output, rows)
    with pytest.raises(ValueError, match="guarantee configuration mismatch"):
        module.audit(output, config_path)

    (output / "results.jsonl").write_text(original_rows, encoding="utf-8")
    rows = _read_rows(output)
    rows[0]["reachability_assessment"]["filesystems"]["ext4"]["physical_reachability"] = "reachable"
    _write_rows(output, rows)
    with pytest.raises(ValueError, match="reachability assessment mismatch"):
        module.audit(output, config_path)
    (output / "results.jsonl").write_text(original_rows, encoding="utf-8")


def test_deterministic_verifier_recomputes_exhaustive_results(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    verification = verify()
    assert verification["status"] == "pass", verification["errors"]
    assert verification["outcomes_checked"] > 0
    assert verification["worker_replays"] == 2 * verification["outcomes_checked"]
    assert verification["schema"] == "crosslayer-deterministic-revalidation-v3"
    assert "shared-core deterministic recomputation" in verification["verification_scope"]

    results = output / "results.jsonl"
    original_results = results.read_text(encoding="utf-8")
    first = original_results.splitlines()[0]
    with results.open("a", encoding="utf-8") as handle:
        handle.write(first + "\n")
    tampered = verify()
    assert tampered["status"] == "fail"
    assert any("duplicate durability vector" in error for error in tampered["errors"])

    results.write_text(original_results, encoding="utf-8")
    summary_path = output / "summary.json"
    original_summary = summary_path.read_text(encoding="utf-8")
    summary = json.loads(original_summary)
    summary["crash_cuts"] = summary["crash_cuts"][1:]
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    tampered = verify()
    assert any("deterministic selection" in error for error in tampered["errors"])
    summary_path.write_text(original_summary, encoding="utf-8")

    rows = _read_rows(output)
    rows[0]["diagnostic_code"] = "missing-current-target"
    _write_rows(output, rows)
    tampered = verify()
    assert any("diagnostic code mismatch" in error for error in tampered["errors"])


def test_deterministic_verifier_counts_budget_failure_once(tmp_path) -> None:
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
        "supported_subset": leveldb_adapter.SUPPORTED_SUBSET,
        "synchronous": False,
        "worker_sha256": hashlib.sha256(b"worker").hexdigest(),
        "preload_sha256": None,
        "worker_timeout": 1,
        "trace_sha256": hashlib.sha256((output / "trace.jsonl").read_bytes()).hexdigest(),
        "trace_events": 1,
        "crash_cuts": [1],
        "max_cuts": 32,
        "max_outcomes": 1,
        "crash_cuts_total": 1,
        "crash_cuts_selected": 1,
        "crash_cuts_omitted": 0,
        "counts": {"enumeration_error": 1},
        "results": "results.jsonl",
    }
    (output / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    worker = tmp_path / "worker"
    worker.write_bytes(b"worker")

    verification = verifier.verify_run(
        output, expected_profile=UNCONSTRAINED, max_cuts=32, max_outcomes=1,
        worker=worker, preload=None,
    )
    assert verification["status"] == "fail"
    assert verification["counts"] == {"enumeration_error": 1}
    assert verification["outcomes_attempted"] == 1
    assert verification["outcomes_evaluated"] == verification["outcomes_checked"] == 0
    assert verification["enumeration_errors"] == 1
    assert any("prevent a passing verification" in error for error in verification["errors"])

    # A larger archived budget must not suppress recomputation with the trusted budget.
    summary["max_outcomes"] = 99
    (output / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    verification = verifier.verify_run(
        output, expected_profile=UNCONSTRAINED, max_cuts=32, max_outcomes=1,
        worker=worker, preload=None,
    )
    assert verification["enumeration_errors"] == 1
    assert any("max_outcomes does not match trusted" in error for error in verification["errors"])


def test_verifier_recomputes_with_trusted_cut_budget(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    baseline = verify()
    result = verify(max_cuts=2)
    assert result["status"] == "fail"
    assert result["crash_cuts_selected"] == 2
    assert result["outcomes_checked"] < baseline["outcomes_checked"]
    assert any("trusted max_cuts" in error for error in result["errors"])
    assert any("unexpected crash cut" in error for error in result["errors"])


@pytest.mark.parametrize("field", ("first_stdout", "first_stderr", "second_stdout", "second_stderr"))
def test_verifier_rejects_worker_transcript_tampering(verifier_run, field: str) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    rows[0][field] += "tampered"
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert any(f"{field} differs from archived transcript" in error for error in result["errors"])


def test_verifier_normalizes_only_rerun_image_paths(verifier_run, monkeypatch) -> None:
    output, _worker, _preload, verify = verifier_run
    monkeypatch.chdir(output.parent)
    rows = _read_rows(output)
    failed = [row for row in rows if row["first_returncode"] != 0]
    assert failed
    for row in failed:
        image = Path("run") / row["recovery_image"]
        error = f"Invalid argument: {image}: does not exist (create_if_missing is false)"
        row["recovery_error"] = row["second_recovery_error"] = error
        row["first_stderr"] = row["second_stderr"] = error
    _write_rows(output, rows)

    def path_worker(_worker, arguments, *, db, preload, timeout):
        archived = {path.name: path.read_bytes() for path in db.iterdir() if path.is_file()}
        error = replay_leveldb_files(archived).error
        if error:
            error = f"Invalid argument: {db}: does not exist (create_if_missing is false)"
        return subprocess.CompletedProcess(arguments, 1 if error else 0, "", error or "")

    monkeypatch.setattr(verify.verifier, "run_worker", path_worker)
    result = verify()
    assert result["status"] == "pass", result["errors"]


@pytest.mark.parametrize("artifact", ("LOCK", "LOG", "LOG.old"))
def test_verifier_allows_runtime_artifact_changes(verifier_run, monkeypatch, artifact: str) -> None:
    _output, _worker, _preload, verify = verifier_run
    original = verify.verifier.run_worker

    def logging_worker(worker, arguments, *, db, preload, timeout):
        completed = original(worker, arguments, db=db, preload=preload, timeout=timeout)
        with (db / artifact).open("ab") as handle:
            handle.write(b"timestamp and thread id\n")
        return completed

    monkeypatch.setattr(verify.verifier, "run_worker", logging_worker)
    result = verify()
    assert result["status"] == "pass", result["errors"]


@pytest.mark.parametrize("artifact", ("LOCK", "LOG", "LOG.old"))
def test_verifier_rejects_nonregular_runtime_artifact(verifier_run, monkeypatch, artifact: str) -> None:
    _output, _worker, _preload, verify = verifier_run
    original = verify.verifier.run_worker

    def malformed_worker(worker, arguments, *, db, preload, timeout):
        completed = original(worker, arguments, db=db, preload=preload, timeout=timeout)
        path = db / artifact
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
        path.mkdir()
        return completed

    monkeypatch.setattr(verify.verifier, "run_worker", malformed_worker)
    result = verify()
    assert result["status"] == "fail"
    assert any("rerun namespace differs from archived snapshot" in error for error in result["errors"])


def test_verifier_rejects_recovery_namespace_tampering(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    row = _read_rows(output)[0]
    snapshot = output / row["first_recovery_image"]
    (snapshot / "injected").write_bytes(b"tampered")
    row["first_namespace_sha256"] = leveldb_adapter.namespace_digest(snapshot)
    rows = _read_rows(output)
    rows[0] = row
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert any("first rerun namespace differs from archived snapshot" in error for error in result["errors"])


def test_verifier_rejects_returncode_transcript_tampering(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    rows[0]["second_returncode"] = 7
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert any("return code differs from transcript" in error for error in result["errors"])


def test_verifier_requires_complete_golden_cardinality(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    with (output / "populate.stdout.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"seqno": 1, "key": "extra", "value_hex": "78"}) + "\n")
    result = verify()
    assert result["status"] == "fail"
    assert any("supported-probe gate" in error and "one WAL write per golden record" in error for error in result["errors"])


@pytest.mark.parametrize("field", ("profile", "supported_subset"))
def test_verifier_rejects_profile_and_subset_drift(verifier_run, field: str) -> None:
    output, _worker, _preload, verify = verifier_run
    path = output / "summary.json"
    summary = json.loads(path.read_text(encoding="utf-8"))
    summary[field] = UNCONSTRAINED.to_dict() if field == "profile" else {**leveldb_adapter.SUPPORTED_SUBSET, "sst": True}
    path.write_text(json.dumps(summary), encoding="utf-8")
    result = verify()
    assert result["status"] == "fail"
    assert any("profile" in error or "supported subset" in error for error in result["errors"])


def test_verifier_rejects_wrong_trusted_profile(verifier_run) -> None:
    _output, _worker, _preload, verify = verifier_run
    result = verify(expected_profile=UNCONSTRAINED)
    assert result["status"] == "fail"
    assert any("trusted expected profile" in error for error in result["errors"])


@pytest.mark.parametrize("field", ("first_recovery_image", "recovery_image"))
def test_verifier_rejects_snapshot_path_escape(verifier_run, field: str) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    rows[0][field] = "../../outside"
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert any("unsafe component" in error for error in result["errors"])


def test_verifier_rejects_absolute_snapshot_path(verifier_run, tmp_path) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    rows[0]["recovery_image"] = str(tmp_path / "outside")
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert any("must be relative" in error for error in result["errors"])


def test_verifier_rejects_pristine_symlink(verifier_run, tmp_path) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    image = output / "images" / Path(rows[0]["recovery_image"]).name
    outside = tmp_path / "outside"
    shutil.copytree(image, outside)
    shutil.rmtree(image)
    try:
        image.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")
    result = verify()
    assert result["status"] == "fail"
    assert any("symlink" in error for error in result["errors"])


@pytest.mark.parametrize(
    ("field", "value"),
    (("cut", 1.0), ("index", 0.0), ("first_returncode", 0.0), ("second_returncode", False),
     ("legal_set_size", 1.0), ("write_prefixes", {"w1": 0.0}), ("namespace_outcomes", {"r1": 1}),
     ("idempotent", 1)),
)
def test_verifier_rejects_non_strict_result_types(verifier_run, field: str, value) -> None:
    output, _worker, _preload, verify = verifier_run
    baseline = verify()
    rows = _read_rows(output)
    rows[0][field] = value
    _write_rows(output, rows)
    result = verify()
    assert result["status"] == "fail"
    assert result["outcomes_checked"] == baseline["outcomes_checked"] - 1
    assert result["evaluation_errors"] == 1
    assert any("integer" in error or "Boolean" in error for error in result["errors"])


@pytest.mark.parametrize("artifact", ("LOCK", "LOG", "LOG.old"))
def test_verifier_rejects_runtime_artifact_directory(verifier_run, artifact: str) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    image = output / "images" / Path(rows[0]["recovery_image"]).name
    (image / artifact).mkdir()
    result = verify()
    assert result["status"] == "fail"
    assert any(f"runtime artifact {artifact} must be a regular root file" in error for error in result["errors"])


@pytest.mark.parametrize("artifact", ("LOCK", "LOG", "LOG.old"))
def test_verifier_rejects_runtime_artifact_symlink(verifier_run, tmp_path, artifact: str) -> None:
    output, _worker, _preload, verify = verifier_run
    rows = _read_rows(output)
    image = output / "images" / Path(rows[0]["recovery_image"]).name
    target = tmp_path / "target"
    target.write_bytes(b"")
    try:
        (image / artifact).symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")
    result = verify()
    assert result["status"] == "fail"
    assert any("runtime artifact" in error or "symlink" in error for error in result["errors"])


def test_verifier_rejects_empty_directory_in_snapshot(verifier_run) -> None:
    output, _worker, _preload, verify = verifier_run
    (output / "snapshot" / "empty").mkdir()
    result = verify()
    assert result["status"] == "fail"
    assert any("directories" in error for error in result["errors"])


@pytest.mark.parametrize("payload", ('{"cut": 1, "cut": 2}', '{"cut": NaN}', '{"cut": Infinity}', '{"cut": 1e999}'))
def test_verifier_rejects_ambiguous_or_nonfinite_results_json(verifier_run, payload: str) -> None:
    output, _worker, _preload, verify = verifier_run
    (output / "results.jsonl").write_text(payload + "\n", encoding="utf-8")
    result = verify()
    assert result["status"] == "fail"
    assert any("results.jsonl" in error for error in result["errors"])


def test_verifier_authenticates_worker_and_preload(verifier_run) -> None:
    output, worker, preload, verify = verifier_run
    worker.write_bytes(b"changed worker")
    result = verify()
    assert result["status"] == "fail"
    assert any("worker_sha256" in error for error in result["errors"])
    worker.write_bytes(b"dummy worker")
    preload.write_bytes(b"changed preload")
    result = verify()
    assert result["status"] == "fail"
    assert any("preload_sha256" in error for error in result["errors"])
