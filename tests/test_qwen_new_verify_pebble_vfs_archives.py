from __future__ import annotations

import importlib.util
import io
from pathlib import Path
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "qwen_new_verify_pebble_vfs_archives",
    ROOT / "scripts" / "qwen-new-verify_pebble_vfs_archives.py",
)
assert SPEC is not None and SPEC.loader is not None
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


def make_source_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def write_event(path: str, payload: bytes) -> dict[str, object]:
    return {
        "seq": 1,
        "op": "write",
        "path": path,
        "handle": 1,
        "offered_bytes": len(payload),
        "written_bytes": len(payload),
        "prefix_hex": payload.hex(),
    }


def test_source_archive_comparison_accepts_line_ending_only_changes() -> None:
    left = make_source_zip({"open.go": b"package pebble\n", "README": b"a\nb\n"})
    right = make_source_zip({"open.go": b"package pebble\r\n", "README": b"a\r\nb\r\n"})

    report = verifier.compare_source_archives(left, right)

    assert report["equal"] is True
    assert report["raw_byte_difference_count"] == 2
    assert report["line_ending_only_difference_count"] == 2
    assert report["content_differences"] == []


def test_source_archive_comparison_rejects_content_and_entry_changes() -> None:
    left = make_source_zip({"open.go": b"package pebble\n"})
    right = make_source_zip({"open.go": b"package changed\n", "extra": b"new\n"})

    report = verifier.compare_source_archives(left, right)

    assert report["equal"] is False
    assert report["content_differences"] == ["open.go"]
    assert report["right_only"] == ["extra"]


def test_options_comparison_normalizes_only_table_cache_shards() -> None:
    left = write_event(
        "temporary.000003.dbtmp",
        b"[Options]\n  table_cache_shards=20\n  max_open_files=1000\n",
    )
    right = write_event(
        "temporary.000003.dbtmp",
        b"[Options]\n  table_cache_shards=8\n  max_open_files=1000\n",
    )
    comparison = verifier.runtime_metadata_payload_comparison(left, right)

    assert comparison == {
        "kind": "options_table_cache_shards",
        "equal": True,
        "left_bytes": len(bytes.fromhex(str(left["prefix_hex"]))),
        "right_bytes": len(bytes.fromhex(str(right["prefix_hex"]))),
    }

    changed = write_event(
        "temporary.000003.dbtmp",
        b"[Options]\n  table_cache_shards=8\n  max_open_files=999\n",
    )
    assert verifier.runtime_metadata_payload_comparison(left, changed)["equal"] is False


def test_manifest_comparison_normalizes_header_crc_and_creation_time() -> None:
    left = write_event(
        "MANIFEST-000001",
        bytes.fromhex(
            "1bfc80a83d000102040306048001670005ae0e126b65792d30303030303001"
            "01000000000000126b65792d30303031323701800000000000000180010605"
            "c6e2b4d80601"
        ),
    )
    right = write_event(
        "MANIFEST-000001",
        bytes.fromhex(
            "8e5c0d913d000102040306048001670005ae0e126b65792d30303030303001"
            "01000000000000126b65792d30303031323701800000000000000180010605"
            "ace2b4d80601"
        ),
    )

    comparison = verifier.runtime_metadata_payload_comparison(left, right)

    assert comparison["kind"] == "manifest_header_crc_and_file_creation_time"
    assert comparison["equal"] is True
    assert comparison["left_creation_times"] != comparison["right_creation_times"]


def test_manifest_comparison_rejects_semantic_field_change() -> None:
    left = write_event(
        "MANIFEST-000001",
        bytes.fromhex(
            "1bfc80a83d000102040306048001670005ae0e126b65792d30303030303001"
            "01000000000000126b65792d30303031323701800000000000000180010605"
            "c6e2b4d80601"
        ),
    )
    changed_payload = bytearray(bytes.fromhex(str(left["prefix_hex"])))
    changed_payload[48] = ord("8")
    changed = write_event("MANIFEST-000001", bytes(changed_payload))

    comparison = verifier.runtime_metadata_payload_comparison(left, changed)

    assert comparison["equal"] is False


def test_relative_path_handles_roots_and_rejects_escapes() -> None:
    assert verifier.relative_path("C:/db", "C:/db") == "."
    assert verifier.relative_path("C:/db", "C:/db/000005.sst") == "000005.sst"
    assert verifier.relative_path("/db", "/db/CURRENT") == "CURRENT"
    try:
        verifier.relative_path("/db", "/other/CURRENT")
    except RuntimeError as error:
        assert "escapes recorded root" in str(error)
    else:
        raise AssertionError("expected escaping path to fail")


def test_data_and_runtime_metadata_classification() -> None:
    assert verifier.is_data_file("CURRENT")
    assert verifier.is_data_file("000005.sst")
    assert verifier.is_data_file("000006.log")
    assert not verifier.is_data_file("MANIFEST-000001")
    assert verifier.is_runtime_metadata_name("MANIFEST-000001")
    assert verifier.is_runtime_metadata_name("OPTIONS-000008")
    assert verifier.is_runtime_metadata_name("temporary.000003.dbtmp")
    assert not verifier.is_runtime_metadata_name("CURRENT")
