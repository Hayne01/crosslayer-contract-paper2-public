from __future__ import annotations

from dataclasses import dataclass
import os
import re
import struct
import sys
from typing import Iterator, Mapping


BLOCK_SIZE = 32768
HEADER_SIZE = 7
CRC32C_DELTA = 0xA282EAD8
MAX_SEQUENCE = (1 << 56) - 1


class WalFormatError(ValueError):
    pass


class UnsupportedReplay(ValueError):
    pass


@dataclass(frozen=True)
class ReplayResult:
    state: Mapping[bytes, bytes]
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
            if block_end <= len(data):
                raise WalFormatError(f"bad record length at offset {offset}")
            return
        payload = data[offset + HEADER_SIZE : offset + HEADER_SIZE + length]
        if record_type == 0:
            if length != 0:
                raise WalFormatError(f"unknown record type 0 at offset {offset}")
            yield 0, b""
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
            if fragmented is not None:
                if fragmented:
                    raise WalFormatError("partial record without end")
                fragmented = None
            yield payload
        elif record_type == 2:
            if fragmented is not None and fragmented:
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
        elif record_type == 0:
            if fragmented is not None:
                raise WalFormatError("error in middle of fragmented record")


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
    if sequence > MAX_SEQUENCE or (count and sequence + count - 1 > MAX_SEQUENCE):
        raise WalFormatError("WriteBatch sequence number exceeds the 56-bit limit")
    return sequence, operations


def replay_leveldb_wal(data: bytes) -> ReplayResult:
    latest: dict[bytes, tuple[int, int, bytes | None]] = {}
    seqnos: list[int] = []
    complete_batches = 0
    try:
        for record in _logical_records(data):
            sequence, operations = _write_batch(record)
            complete_batches += 1
            for key, value in operations:
                value_type = 0 if value is None else 1
                previous = latest.get(key)
                if previous is None or (sequence, -value_type) > (previous[0], -previous[1]):
                    latest[key] = (sequence, value_type, value)
                seqnos.append(sequence)
                sequence += 1
    except WalFormatError as exc:
        return ReplayResult({}, (), str(exc), complete_batches=complete_batches)
    state = {
        key: value
        for key, (_, value_type, value) in latest.items()
        if value_type == 1 and value is not None
    }
    return ReplayResult(state, tuple(seqnos), None, complete_batches=complete_batches)


@dataclass(frozen=True)
class ActiveTable:
    level: int
    number: int
    size: int
    smallest: bytes
    largest: bytes


@dataclass(frozen=True)
class ManifestState:
    comparator: bytes
    log_number: int
    previous_log_number: int
    next_file_number: int
    last_sequence: int
    tables: tuple[ActiveTable, ...]


def _read_varint(data: bytes, offset: int, bits: int, context: str) -> tuple[int, int]:
    try:
        return _varint(data, offset, bits)
    except WalFormatError as exc:
        raise WalFormatError(f"{context}: {exc}") from exc


def _read_length_prefixed(data: bytes, offset: int, context: str) -> tuple[bytes, int]:
    length, offset = _read_varint(data, offset, 32, context)
    end = offset + length
    if end > len(data):
        raise WalFormatError(f"{context}: truncated length-prefixed field")
    return data[offset:end], end


def _internal_key(key: bytes, context: str) -> tuple[bytes, int, int]:
    if len(key) < 8:
        raise WalFormatError(f"{context}: internal key is shorter than eight bytes")
    tag = struct.unpack_from("<Q", key, len(key) - 8)[0]
    value_type = tag & 0xFF
    if value_type not in {0, 1}:
        raise WalFormatError(f"{context}: invalid internal-key value type {value_type}")
    return key[:-8], tag >> 8, value_type


def _compare_internal_keys(left: bytes, right: bytes, context: str) -> int:
    left_user, left_sequence, left_type = _internal_key(left, context)
    right_user, right_sequence, right_type = _internal_key(right, context)
    if left_user != right_user:
        return -1 if left_user < right_user else 1
    if left_sequence != right_sequence:
        return -1 if left_sequence > right_sequence else 1
    return (left_type < right_type) - (left_type > right_type)


def _manifest_state(data: bytes) -> ManifestState:
    comparator: bytes | None = None
    log_number: int | None = None
    previous_log_number = 0
    next_file_number: int | None = None
    last_sequence: int | None = None
    active: dict[tuple[int, int], ActiveTable] = {}
    for record in _logical_records(data):
        deleted: list[tuple[int, int]] = []
        added: list[ActiveTable] = []
        offset = 0
        while offset < len(record):
            tag, offset = _read_varint(record, offset, 32, "MANIFEST tag")
            if tag == 1:
                comparator, offset = _read_length_prefixed(record, offset, "MANIFEST comparator")
                if comparator != b"leveldb.BytewiseComparator":
                    raise UnsupportedReplay("only the LevelDB bytewise comparator is supported")
            elif tag == 2:
                log_number, offset = _read_varint(record, offset, 64, "MANIFEST log number")
            elif tag == 9:
                previous_log_number, offset = _read_varint(record, offset, 64, "MANIFEST previous log number")
            elif tag == 3:
                next_file_number, offset = _read_varint(record, offset, 64, "MANIFEST next file number")
            elif tag == 4:
                last_sequence, offset = _read_varint(record, offset, 64, "MANIFEST last sequence")
                if last_sequence > MAX_SEQUENCE:
                    raise WalFormatError("MANIFEST last sequence exceeds the 56-bit limit")
            elif tag == 5:
                level, offset = _read_varint(record, offset, 32, "MANIFEST compact-pointer level")
                if level >= 7:
                    raise WalFormatError("MANIFEST compact-pointer level is out of range")
                key, offset = _read_length_prefixed(record, offset, "MANIFEST compact pointer")
                _internal_key(key, "MANIFEST compact pointer")
            elif tag == 6:
                level, offset = _read_varint(record, offset, 32, "MANIFEST deleted-file level")
                number, offset = _read_varint(record, offset, 64, "MANIFEST deleted-file number")
                if level >= 7:
                    raise WalFormatError("MANIFEST deleted-file level is out of range")
                deleted.append((level, number))
            elif tag == 7:
                level, offset = _read_varint(record, offset, 32, "MANIFEST new-file level")
                number, offset = _read_varint(record, offset, 64, "MANIFEST new-file number")
                size, offset = _read_varint(record, offset, 64, "MANIFEST new-file size")
                smallest, offset = _read_length_prefixed(record, offset, "MANIFEST smallest key")
                largest, offset = _read_length_prefixed(record, offset, "MANIFEST largest key")
                if level >= 7:
                    raise WalFormatError("MANIFEST new-file level is out of range")
                if _compare_internal_keys(smallest, largest, "MANIFEST file bounds") > 0:
                    raise WalFormatError("MANIFEST file bounds are reversed")
                added.append(ActiveTable(level, number, size, smallest, largest))
            else:
                raise WalFormatError(f"unknown MANIFEST tag {tag}")
        for key in deleted:
            active.pop(key, None)
        for table in added:
            key = (table.level, table.number)
            if key in active:
                raise WalFormatError(f"MANIFEST adds active file {table.number} twice at level {table.level}")
            active[key] = table
    if next_file_number is None:
        raise WalFormatError("no meta-nextfile entry in descriptor")
    if log_number is None:
        raise WalFormatError("no meta-lognumber entry in descriptor")
    if last_sequence is None:
        raise WalFormatError("no last-sequence-number entry in descriptor")
    resolved_comparator = comparator if comparator is not None else b"leveldb.BytewiseComparator"
    if previous_log_number > log_number:
        raise WalFormatError("MANIFEST previous log number exceeds the current log number")
    numbers: dict[int, int] = {}
    for table in active.values():
        if table.number in numbers:
            raise WalFormatError(f"MANIFEST file number {table.number} is active at multiple levels")
        numbers[table.number] = table.level
    if numbers and next_file_number <= max(numbers):
        raise WalFormatError("MANIFEST next file number does not exceed active table numbers")
    if next_file_number <= max(log_number, previous_log_number):
        raise WalFormatError("MANIFEST next file number does not exceed log numbers")
    return ManifestState(
        resolved_comparator,
        log_number,
        previous_log_number,
        next_file_number,
        last_sequence,
        tuple(sorted(active.values(), key=lambda table: (table.level, table.number))),
    )


def _decode_block_handle(data: bytes, offset: int, context: str) -> tuple[tuple[int, int], int]:
    block_offset, offset = _read_varint(data, offset, 64, context)
    size, offset = _read_varint(data, offset, 64, context)
    return (block_offset, size), offset


def _read_table_block(
    table: bytes,
    handle: tuple[int, int],
    footer_offset: int,
    regions: list[tuple[int, int]],
    context: str,
) -> bytes:
    offset, size = handle
    end = offset + size
    trailer_end = end + 5
    if trailer_end > footer_offset:
        raise WalFormatError(f"{context}: block extends beyond the table footer")
    for previous_start, previous_end in regions:
        if offset < previous_end and previous_start < trailer_end:
            raise WalFormatError(f"{context}: block regions overlap")
    regions.append((offset, trailer_end))
    expected = struct.unpack_from("<I", table, end + 1)[0]
    if _mask_crc(crc32c(table[offset : end + 1])) != expected:
        raise WalFormatError(f"{context}: block checksum mismatch")
    compression = table[end]
    if compression in {1, 2}:
        raise UnsupportedReplay(f"{context}: compressed SST blocks are not supported")
    if compression != 0:
        raise WalFormatError(f"{context}: unknown block compression type {compression}")
    return table[offset:end]


def _parse_block_entries(data: bytes, context: str, *, internal_keys: bool) -> list[tuple[bytes, bytes]]:
    if len(data) < 4:
        raise WalFormatError(f"{context}: block is shorter than its restart count")
    restart_count = struct.unpack_from("<I", data, len(data) - 4)[0]
    restart_offset = len(data) - 4 - restart_count * 4
    if restart_offset < 0:
        raise WalFormatError(f"{context}: restart array exceeds block size")
    if restart_count == 0:
        raise WalFormatError(f"{context}: block has no restart points")
    restarts = [struct.unpack_from("<I", data, restart_offset + index * 4)[0] for index in range(restart_count)]
    if restart_offset == 0:
        if restarts != [0]:
            raise WalFormatError(f"{context}: empty block must have restart array [0]")
        return []
    if restarts[0] != 0 or any(left >= right for left, right in zip(restarts, restarts[1:])):
        raise WalFormatError(f"{context}: restart offsets are not strictly increasing from zero")
    if restarts[-1] >= restart_offset:
        raise WalFormatError(f"{context}: restart point lies outside the entry area")
    restart_set = set(restarts)
    entries: list[tuple[bytes, bytes]] = []
    entry_starts: set[int] = set()
    previous = b""
    offset = 0
    while offset < restart_offset:
        entry_starts.add(offset)
        shared, offset = _read_varint(data, offset, 32, f"{context} shared length")
        unshared, offset = _read_varint(data, offset, 32, f"{context} unshared length")
        value_length, offset = _read_varint(data, offset, 32, f"{context} value length")
        if offset in restart_set and shared != 0:
            raise WalFormatError(f"{context}: restart entry has a shared key prefix")
        if shared > len(previous):
            raise WalFormatError(f"{context}: shared key prefix exceeds the previous key")
        end = offset + unshared + value_length
        if end > restart_offset:
            raise WalFormatError(f"{context}: entry exceeds the block entry area")
        key = previous[:shared] + data[offset : offset + unshared]
        value = data[offset + unshared : end]
        if internal_keys:
            _internal_key(key, context)
            if previous and _compare_internal_keys(previous, key, context) >= 0:
                raise WalFormatError(f"{context}: internal keys are not strictly ordered")
        entries.append((key, value))
        previous = key
        offset = end
    if offset != restart_offset or not restart_set.issubset(entry_starts):
        raise WalFormatError(f"{context}: restart points do not match entry boundaries")
    return entries


def _read_sst_entries(table: bytes) -> list[tuple[bytes, bytes]]:
    if len(table) < 48:
        raise WalFormatError("SST footer is shorter than 48 bytes")
    footer_offset = len(table) - 48
    footer = table[footer_offset:]
    if struct.unpack_from("<Q", footer, 40)[0] != 0xDB4775248B80FB57:
        raise WalFormatError("SST footer has a bad magic number")
    _metaindex_handle, offset = _decode_block_handle(footer, 0, "SST metaindex handle")
    index_handle, _ = _decode_block_handle(footer, offset, "SST index handle")
    regions: list[tuple[int, int]] = []
    # Table::ReadMeta returns before reading metaindex when no filter policy is configured.
    index = _read_table_block(table, index_handle, footer_offset, regions, "SST index block")
    index_entries = _parse_block_entries(index, "SST index block", internal_keys=True)
    if not index_entries:
        raise WalFormatError("active SST has an empty index block")
    entries: list[tuple[bytes, bytes]] = []
    blocks: list[list[tuple[bytes, bytes]]] = []
    for _, encoded_handle in index_entries:
        handle, _ = _decode_block_handle(encoded_handle, 0, "SST data-block handle")
        block = _read_table_block(table, handle, footer_offset, regions, "SST data block")
        block_entries = _parse_block_entries(block, "SST data block", internal_keys=True)
        if not block_entries:
            raise WalFormatError("active SST contains an empty data block")
        blocks.append(block_entries)
    for position, ((separator, _), block_entries) in enumerate(zip(index_entries, blocks)):
        if _compare_internal_keys(separator, block_entries[-1][0], "SST index separator") < 0:
            raise WalFormatError("SST index separator precedes its block's last key")
        if position + 1 < len(blocks):
            next_first = blocks[position + 1][0][0]
            if _compare_internal_keys(separator, next_first, "SST index separator") >= 0:
                raise WalFormatError("SST index separator does not precede the next block's first key")
        for key, value in block_entries:
            if entries and _compare_internal_keys(entries[-1][0], key, "SST data block") >= 0:
                raise WalFormatError("SST data blocks are not globally ordered")
            entries.append((key, value))
    return entries


def _decode_filename(data: bytes) -> str:
    try:
        return os.fsdecode(data)
    except UnicodeDecodeError:
        return data.decode(sys.getfilesystemencoding(), "surrogateescape")


def replay_leveldb_files(files: Mapping[str, bytes]) -> ReplayResult:
    current = files.get("CURRENT")
    if current is None:
        return ReplayResult({}, (), "CURRENT does not exist")
    if not current.endswith(b"\n"):
        return ReplayResult({}, (), "CURRENT file does not end with newline")
    manifest_name = _decode_filename(current[:-1])
    manifest = files.get(manifest_name)
    if manifest is None:
        return ReplayResult({}, (), "CURRENT points to a non-existent file")
    try:
        state = _manifest_state(manifest)
    except UnsupportedReplay:
        raise
    except WalFormatError as exc:
        return ReplayResult({}, (), str(exc))
    log_numbers: set[int] = set()
    for name in files:
        match = re.fullmatch(r"([0-9]+)\.log", name)
        if match is None:
            continue
        digits = match.group(1).lstrip("0") or "0"
        if len(digits) > 20:
            continue
        number = int(digits)
        if number > 0xFFFFFFFFFFFFFFFF:
            continue
        if number >= state.log_number or number == state.previous_log_number:
            log_numbers.add(number)
    logs = [(number, f"{number:06d}.log") for number in sorted(log_numbers)]
    for _, name in logs:
        if name not in files:
            return ReplayResult({}, (), f"CURRENT references a non-existent log file: {name}", tuple(number for number, _ in logs))
    latest: dict[bytes, tuple[int, int, bytes | None]] = {}
    seen_internal: dict[tuple[int, bytes, int], bytes | None] = {}
    observed_sequences: list[int] = []
    complete_batches = 0

    def apply(sequence: int, key: bytes, value_type: int, value: bytes | None, origin: str) -> None:
        normalized_value = None if value_type == 0 else value
        identity = (sequence, key, value_type)
        if identity in seen_internal:
            if seen_internal[identity] != normalized_value:
                raise WalFormatError(f"{origin}: conflicting duplicate sequence number {sequence}")
            return
        seen_internal[identity] = normalized_value
        observed_sequences.append(sequence)
        previous = latest.get(key)
        if previous is None or (sequence, -value_type) > (previous[0], -previous[1]):
            latest[key] = (sequence, value_type, normalized_value)

    try:
        for table in state.tables:
            name = f"{table.number:06d}.ldb"
            if name not in files:
                name = f"{table.number:06d}.sst"
            if name not in files:
                raise WalFormatError(f"CURRENT references a non-existent file: {name}")
            data = files[name]
            if len(data) != table.size:
                raise WalFormatError(f"{name}: file size does not match MANIFEST metadata")
            entries = _read_sst_entries(data)
            if not entries or entries[0][0] != table.smallest or entries[-1][0] != table.largest:
                raise WalFormatError(f"{name}: table bounds do not match MANIFEST metadata")
            for internal, value in entries:
                key, sequence, value_type = _internal_key(internal, name)
                if sequence > state.last_sequence:
                    raise WalFormatError(f"{name}: sequence number exceeds MANIFEST last sequence")
                apply(sequence, key, value_type, value, name)
        for _, name in logs:
            for record in _logical_records(files[name]):
                sequence, operations = _write_batch(record)
                complete_batches += 1
                for key, value in operations:
                    apply(sequence, key, 1 if value is not None else 0, value, name)
                    sequence += 1
    except UnsupportedReplay:
        raise
    except WalFormatError as exc:
        return ReplayResult({}, (), str(exc), tuple(number for number, _ in logs), complete_batches)
    recovered = {key: value for key, (_, value_type, value) in latest.items() if value_type == 1 and value is not None}
    return ReplayResult(recovered, tuple(sorted(observed_sequences)), None, tuple(number for number, _ in logs), complete_batches)
