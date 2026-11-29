from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Iterator, Mapping


BLOCK_SIZE = 32768
HEADER_SIZE = 7
CRC32C_DELTA = 0xA282EAD8


class WalFormatError(ValueError):
    pass


class UnsupportedReplay(ValueError):
    pass


@dataclass(frozen=True)
class ReplayResult:
    state: Mapping[str, bytes]
    seqnos: tuple[int, ...]
    error: str | None
    log_numbers: tuple[int, ...] = ()
    complete_batches: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "state": {key.hex(): value.hex() for key, value in sorted(self.state.items())},
            "seqnos": list(self.seqnos),
            "error": self.error,
            "log_numbers": list(self.log_numbers),
            "complete_batches": self.complete_batches,
        }


def _crc32c_table() -> tuple[int, ...]:
    table = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _mask_crc(crc: int) -> int:
    return (((crc >> 15) | (crc << 17)) + CRC32C_DELTA) & 0xFFFFFFFF


def _varint(data: bytes, offset: int, bits: int = 32) -> tuple[int, int]:
    value = 0
    for shift in range(0, bits, 7):
        if offset >= len(data):
            raise WalFormatError("truncated varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if value >= 1 << bits:
                raise WalFormatError("varint overflow")
            return value, offset
    raise WalFormatError("varint overflow")


def _length_prefixed(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = _varint(data, offset, 32)
    end = offset + length
    if end > len(data):
        raise WalFormatError("truncated length-prefixed field")
    return data[offset:end], end


def _physical_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset < len(data):
        block_end = offset - offset % BLOCK_SIZE + BLOCK_SIZE
        if block_end - offset < HEADER_SIZE:
            offset = block_end
            continue
        if len(data) - offset < HEADER_SIZE:
            return
        expected_crc, length, record_type = struct.unpack_from("<IHB", data, offset)
        available = min(block_end, len(data)) - offset
        if HEADER_SIZE + length > available:
            if block_end < len(data):
                raise WalFormatError(f"bad record length at offset {offset}")
            return
        payload = data[offset + HEADER_SIZE : offset + HEADER_SIZE + length]
        if record_type == 0:
            if length != 0:
                raise WalFormatError(f"unknown record type 0 at offset {offset}")
            offset = block_end
            continue
        if record_type > 4:
            raise WalFormatError(f"unknown record type {record_type} at offset {offset}")
        if _mask_crc(crc32c(data[offset + 6 : offset + HEADER_SIZE + length])) != expected_crc:
            raise WalFormatError(f"checksum mismatch at offset {offset}")
        yield record_type, payload
        offset += HEADER_SIZE + length


def _logical_records(data: bytes) -> Iterator[bytes]:
    fragmented: bytearray | None = None
    for record_type, payload in _physical_records(data):
        if record_type == 1:
            if fragmented:
                raise WalFormatError("partial record without end")
            yield payload
        elif record_type == 2:
            if fragmented:
                raise WalFormatError("partial record without end")
            fragmented = bytearray(payload)
        elif record_type == 3:
            if fragmented is None:
                raise WalFormatError("missing start of fragmented record")
            fragmented.extend(payload)
        elif record_type == 4:
            if fragmented is None:
                raise WalFormatError("missing start of fragmented record")
            fragmented.extend(payload)
            yield bytes(fragmented)
            fragmented = None


def _write_batch(record: bytes) -> tuple[int, list[tuple[bytes, bytes | None]]]:
    if len(record) < 12:
        raise WalFormatError("log record too small")
    sequence = struct.unpack_from("<Q", record, 0)[0]
    count = struct.unpack_from("<I", record, 8)[0]
    offset = 12
    operations: list[tuple[bytes, bytes | None]] = []
    while offset < len(record):
        tag = record[offset]
        offset += 1
        if tag == 1:
            key, offset = _length_prefixed(record, offset)
            value, offset = _length_prefixed(record, offset)
            operations.append((key, value))
        elif tag == 0:
            key, offset = _length_prefixed(record, offset)
            operations.append((key, None))
        else:
            raise WalFormatError(f"unknown WriteBatch tag {tag}")
    if len(operations) != count:
        raise WalFormatError("WriteBatch has wrong count")
    return sequence, operations


def replay_leveldb_wal(data: bytes) -> ReplayResult:
    latest: dict[bytes, tuple[int, bytes | None]] = {}
    seqnos: list[int] = []
    complete_batches = 0
    try:
        for record in _logical_records(data):
            sequence, operations = _write_batch(record)
            complete_batches += 1
            for key, value in operations:
                previous = latest.get(key)
                if previous is None or sequence >= previous[0]:
                    latest[key] = (sequence, value)
                seqnos.append(sequence)
                sequence += 1
    except WalFormatError as exc:
        return ReplayResult({}, (), str(exc), complete_batches=complete_batches)
    state = {key: value for key, (_, value) in latest.items() if value is not None}
    return ReplayResult(state, tuple(seqnos), None, complete_batches=complete_batches)


def _manifest_metadata(data: bytes) -> tuple[int, bool]:
    log_number: int | None = None
    comparator: bytes | None = None
    have_next_file = False
    have_last_sequence = False
    have_table = False
    try:
        for record in _logical_records(data):
            offset = 0
            while offset < len(record):
                tag, offset = _varint(record, offset, 32)
                if tag == 1:
                    comparator, offset = _length_prefixed(record, offset)
                elif tag in {2, 3, 4, 9}:
                    value, offset = _varint(record, offset, 64)
                    if tag == 2:
                        log_number = value
                    elif tag == 3:
                        have_next_file = True
                    elif tag == 4:
                        have_last_sequence = True
                elif tag == 5:
                    _, offset = _varint(record, offset, 32)
                    _, offset = _length_prefixed(record, offset)
                elif tag == 6:
                    _, offset = _varint(record, offset, 32)
                    _, offset = _varint(record, offset, 64)
                elif tag == 7:
                    have_table = True
                    _, offset = _varint(record, offset, 32)
                    _, offset = _varint(record, offset, 64)
                    _, offset = _varint(record, offset, 64)
                    _, offset = _length_prefixed(record, offset)
                    _, offset = _length_prefixed(record, offset)
                else:
                    raise UnsupportedReplay(f"unsupported MANIFEST tag {tag}")
    except WalFormatError as exc:
        raise WalFormatError(f"invalid MANIFEST: {exc}") from exc
    if not have_next_file or log_number is None or not have_last_sequence:
        raise WalFormatError("MANIFEST is missing required metadata")
    if comparator != b"leveldb.BytewiseComparator":
        raise UnsupportedReplay("only the LevelDB bytewise comparator is supported")
    return log_number, have_table


def replay_leveldb_files(files: Mapping[str, bytes]) -> ReplayResult:
    if any(name.endswith((".ldb", ".sst")) for name in files):
        raise UnsupportedReplay("SST replay is not implemented")
    current = files.get("CURRENT")
    if current is None:
        return ReplayResult({}, (), "CURRENT does not exist")
    if not current.endswith(b"\n"):
        return ReplayResult({}, (), "CURRENT file does not end with newline")
    try:
        manifest_name = current[:-1].decode("utf-8")
    except UnicodeDecodeError:
        return ReplayResult({}, (), "CURRENT is not valid UTF-8")
    manifest = files.get(manifest_name)
    if manifest is None:
        return ReplayResult({}, (), "CURRENT points to a non-existent file")
    try:
        minimum_log, have_table = _manifest_metadata(manifest)
    except UnsupportedReplay:
        raise
    except WalFormatError as exc:
        return ReplayResult({}, (), str(exc))
    if have_table:
        raise UnsupportedReplay("MANIFEST table replay is not implemented")
    logs: list[tuple[int, str]] = []
    for name in files:
        match = re.fullmatch(r"(\d+)\.log", name)
        if match and int(match.group(1)) >= minimum_log:
            logs.append((int(match.group(1)), name))
    logs.sort()
    latest: dict[bytes, tuple[int, bytes | None]] = {}
    seqnos: list[int] = []
    complete_batches = 0
    for _, name in logs:
        replay = replay_leveldb_wal(files[name])
        if replay.error is not None:
            return ReplayResult({}, (), f"{name}: {replay.error}", tuple(number for number, _ in logs), complete_batches)
        complete_batches += replay.complete_batches
        for record in _logical_records(files[name]):
            sequence, operations = _write_batch(record)
            for key, value in operations:
                previous = latest.get(key)
                if previous is None or sequence >= previous[0]:
                    latest[key] = (sequence, value)
                seqnos.append(sequence)
                sequence += 1
    state = {key: value for key, (_, value) in latest.items() if value is not None}
    return ReplayResult(state, tuple(seqnos), None, tuple(number for number, _ in logs), complete_batches)
