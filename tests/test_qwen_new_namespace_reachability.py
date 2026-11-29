from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-namespace_reachability.py"
SPEC = importlib.util.spec_from_file_location("qwen_new_namespace_reachability", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
reachability = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = reachability
SPEC.loader.exec_module(reachability)


def make_log(records: list[tuple[int, int, bytes]]) -> bytes:
    sector_size = 512
    data = bytearray(sector_size)
    for sector, flags, payload in records:
        nr_sectors = len(payload) // sector_size if payload and not flags & reachability.LOG_MARK_FLAG else 0
        data.extend(struct.pack("<QQQQ", sector, nr_sectors, flags, len(payload) if flags & reachability.LOG_MARK_FLAG else 0))
        if flags & reachability.LOG_MARK_FLAG:
            data.extend(payload)
        elif not flags & reachability.LOG_DISCARD_FLAG:
            data.extend(b"\x00" * (sector_size - len(data) % sector_size))
            data.extend(payload)
        data.extend(b"\x00" * (-len(data) % sector_size))
    struct.pack_into("<QQQI", data, 0, reachability.LOG_MAGIC, 1, len(records), sector_size)
    return bytes(data)


def test_parse_log_handles_sector_payload_and_mark() -> None:
    sector_size, entries = reachability.parse_log(
        make_log([(3, 0, b"A" * 512), (0, reachability.LOG_MARK_FLAG, b"baseline\x00")])
    )

    assert sector_size == 512
    assert [entry.index for entry in entries] == [0, 1]
    assert entries[0].payload == b"A" * 512
    assert entries[1].log_offset == 1536
    assert entries[1].as_json()["mark"] == "baseline"


@pytest.mark.parametrize(
    "data, message",
    [
        (b"short", "superblock"),
        (make_log([(0, 0, b"x" * 512)])[:600], "payload"),
        (make_log([(0, reachability.LOG_MARK_FLAG, b"mark")])[:-1], "payload"),
    ],
)
def test_parse_log_rejects_truncation(data: bytes, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        reachability.parse_log(data)


def test_parse_log_rejects_bad_magic_and_sector_size() -> None:
    data = bytearray(make_log([]))
    struct.pack_into("<Q", data, 0, 1)
    with pytest.raises(ValueError, match="magic"):
        reachability.parse_log(bytes(data))
    struct.pack_into("<QQQI", data, 0, reachability.LOG_MAGIC, 1, 0, 513)
    with pytest.raises(ValueError, match="sector size"):
        reachability.parse_log(bytes(data))


def test_parse_log_rejects_mark_with_sector_payload() -> None:
    with pytest.raises(ValueError, match="mark entry"):
        reachability.parse_log(make_log([(0, reachability.LOG_MARK_FLAG, b"x" * 512)]))


def test_apply_entry_replays_and_discards() -> None:
    image = bytearray(b"a" * 2048)
    entries = reachability.parse_log(
        make_log(
            [
                (1, 0, b"b" * 512),
                (2, reachability.LOG_DISCARD_FLAG, b"c" * 512),
                (0, reachability.LOG_MARK_FLAG, b"after-discard"),
            ]
        )
    )[1]
    assert entries[1].payload == b""
    assert entries[2].as_json()["mark"] == "after-discard"

    for entry in entries:
        reachability.apply_entry(image, entry, 512)

    assert image == b"a" * 512 + b"b" * 512 + b"\x00" * 512 + b"a" * 512


def test_apply_entry_ignores_marks_and_validates_bounds() -> None:
    image = bytearray(b"a" * 512)
    mark = reachability.parse_log(make_log([(0, reachability.LOG_MARK_FLAG, b"baseline")]))[1][0]
    reachability.apply_entry(image, mark, 512)
    assert image == b"a" * 512

    entry = reachability.LogEntry(7, 1, 1, 0, 0, b"b" * 512, 512)
    with pytest.raises(ValueError, match="outside image"):
        reachability.apply_entry(image, entry, 512)


def test_reconstruct_image_starts_zero_and_replays_discard() -> None:
    entries = reachability.parse_log(
        make_log(
            [
                (0, reachability.LOG_DISCARD_FLAG, b""),
                (0, 0, b"\x00" * 480 + b"\x53\xef" + b"\x00" * 30),
                (0, reachability.LOG_MARK_FLAG, b"baseline"),
                (1, 0, b"B" * 512),
            ]
        )
    )[1]

    baseline = reachability.reconstruct_image(entries, 1024, 512, 3)

    assert baseline == b"\x00" * 480 + b"\x53\xef" + b"\x00" * 542
    assert reachability.reconstruct_image(entries, 1024, 512) == baseline[:512] + b"B" * 512


@pytest.mark.parametrize(
    "state, expected",
    [
        ({"current_exists": True, "current_target": "MANIFEST-000001", "manifest1_exists": True, "manifest2_exists": True}, "baseline"),
        ({"current_exists": True, "current_target": "MANIFEST-000002", "manifest1_exists": True, "manifest2_exists": True}, "second_rename_only"),
        ({"current_exists": True, "current_target": "MANIFEST-000001", "manifest1_exists": False, "manifest2_exists": True}, "unlink_only_target"),
        ({"current_exists": True, "current_target": "MANIFEST-000002", "manifest1_exists": False, "manifest2_exists": True}, "second_rename_and_unlink"),
        ({"current_exists": False, "current_target": None, "manifest1_exists": True, "manifest2_exists": True}, "other"),
        ({"current_exists": True, "current_target": "MANIFEST-000001", "manifest1_exists": False, "manifest2_exists": False}, "other"),
    ],
)
def test_classify_namespace(state: dict[str, object], expected: str) -> None:
    assert reachability.classify_namespace(state) == expected


@pytest.mark.skipif(os.name == "nt", reason="uses POSIX pipe descriptors")
def test_wait_marker_preserves_buffered_lines() -> None:
    process = subprocess.Popen(
        [sys.executable, "-c", "import os; os.write(1, b'FIRST\\nSECOND\\nTHIRD\\n')"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout is not None
    pending = bytearray()
    try:
        assert reachability.wait_marker(process, "FIRST", 5, pending) == "FIRST\n"
        assert reachability.wait_marker(process, "SECOND", 5, pending) == "SECOND\n"
        assert reachability.wait_marker(process, "THIRD", 5, pending) == "THIRD\n"
    finally:
        process.kill()
        process.wait(timeout=5)


def test_wait_log_settled_requires_stable_entry_count(tmp_path: Path) -> None:
    path = tmp_path / "log.img"
    data = bytearray(make_log([]))
    struct.pack_into("<Q", data, 16, 2)
    path.write_bytes(data)

    assert reachability.wait_log_settled(path, 0.01, 2)["final_nr_entries"] == 2
