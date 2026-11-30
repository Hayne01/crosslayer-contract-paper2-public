from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
from zipfile import ZipFile


VOLATILE_FILES = {"LOCK", "LOG", "LOG.old"}
DATA_FILE_SUFFIXES = (".sst", ".ldb", ".log")
TABLE_CACHE_SHARDS = re.compile(rb"(?m)^(\s*table_cache_shards=)\d+(\s*)$")


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def load_archive(path: Path) -> dict[str, object]:
    payload = path.read_bytes()
    with ZipFile(path) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP CRC failure in {path}: {bad}")
        manifest = json.loads(archive.read("manifest.json"))
        if manifest.get("schema") != "crosslayer-pebble-vfs-archive-v1":
            raise RuntimeError(f"unsupported archive manifest: {path}")
        for entry in manifest["files"]:
            data = archive.read(entry["path"])
            if len(data) != entry["bytes"] or sha256(data) != entry["sha256"]:
                raise RuntimeError(f"archive hash mismatch: {path}:{entry['path']}")
        return {
            "path": str(path),
            "bytes": len(payload),
            "sha256": sha256(payload),
            "entries": len(archive.infolist()),
            "manifest_files": len(manifest["files"]),
            "zip_crc": "pass",
            "per_file_sha256": "pass",
            "summary": json.loads(archive.read("run/summary.json")),
            "trace": json.loads(archive.read("run/trace.json")),
            "result": json.loads(archive.read("run/result.json")),
            "source_zip_sha256": sha256(archive.read("source.zip")),
            "files": {name: archive.read(name) for name in archive.namelist()},
        }


def relative_path(root: str, value: str) -> str:
    normalized_root = root.replace("\\", "/").rstrip("/")
    normalized_value = value.replace("\\", "/")
    if normalized_value == normalized_root:
        return "."
    prefix = normalized_root + "/"
    if not normalized_value.startswith(prefix):
        raise RuntimeError(f"path escapes recorded root: {value}")
    return PurePosixPath(normalized_value[len(prefix) :]).as_posix()


def is_runtime_metadata_name(name: str) -> bool:
    basename = PurePosixPath(name).name
    return basename.startswith(("OPTIONS-", "MANIFEST-")) or (
        basename.startswith("temporary.") and basename.endswith(".dbtmp")
    )


def is_data_file(name: str) -> bool:
    basename = PurePosixPath(name).name
    return basename == "CURRENT" or basename.endswith(DATA_FILE_SUFFIXES)


def source_archive_entries(payload: bytes) -> dict[str, bytes]:
    with ZipFile(io.BytesIO(payload)) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"nested source ZIP CRC failure: {bad}")
        return {
            entry.filename: archive.read(entry.filename)
            for entry in archive.infolist()
            if not entry.is_dir()
        }


def compare_source_archives(left: bytes, right: bytes) -> dict[str, object]:
    left_entries = source_archive_entries(left)
    right_entries = source_archive_entries(right)
    shared = sorted(set(left_entries) & set(right_entries))
    raw_differences = [
        name for name in shared if left_entries[name] != right_entries[name]
    ]
    content_differences = [
        name
        for name in shared
        if left_entries[name].replace(b"\r\n", b"\n")
        != right_entries[name].replace(b"\r\n", b"\n")
    ]
    return {
        "equal": set(left_entries) == set(right_entries) and not content_differences,
        "left_entries": len(left_entries),
        "right_entries": len(right_entries),
        "left_only": sorted(set(left_entries) - set(right_entries)),
        "right_only": sorted(set(right_entries) - set(left_entries)),
        "raw_byte_difference_count": len(raw_differences),
        "line_ending_only_difference_count": len(raw_differences) - len(content_differences),
        "content_differences": content_differences,
        "line_ending_only_examples": [
            name for name in raw_differences if name not in set(content_differences)
        ][:10],
        "normalization": "CRLF to LF for source-archive cross-platform comparison",
    }


def normalize_event(event: dict[str, object], root: str) -> dict[str, object]:
    normalized = copy.deepcopy(event)
    normalized["path"] = relative_path(root, str(event["path"]))
    if "old_path" in event:
        normalized["old_path"] = relative_path(root, str(event["old_path"]))
    normalized.pop("error", None)
    if PurePosixPath(str(normalized["path"])).name in {"LOG", "LOG.old"}:
        normalized.pop("prefix_hex", None)
    return normalized


def event_structure(event: dict[str, object]) -> dict[str, object]:
    structured = copy.deepcopy(event)
    if structured.get("op") == "write" and is_runtime_metadata_name(
        str(structured["path"])
    ):
        for field in ("offered_bytes", "written_bytes", "prefix_hex"):
            structured.pop(field, None)
    return structured


def read_uvarint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 64:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("invalid uvarint")


def read_length_prefixed(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = read_uvarint(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("invalid length-prefixed field")
    return data[offset:end], end


def normalize_manifest_record(payload: bytes) -> tuple[bytes, list[int]] | None:
    if len(payload) < 7:
        return None
    length = int.from_bytes(payload[4:6], "little")
    if payload[6] != 1 or 7 + length != len(payload):
        return None
    data = payload[7:]
    semantic: list[object] = []
    creation_times = []
    offset = 0
    try:
        while offset < len(data):
            tag, offset = read_uvarint(data, offset)
            fields: list[object] = [tag]
            if tag in (2, 3, 4, 9):
                value, offset = read_uvarint(data, offset)
                fields.append(value)
            elif tag == 1:
                value, offset = read_length_prefixed(data, offset)
                fields.append(value.hex())
            elif tag == 5:
                level, offset = read_uvarint(data, offset)
                key, offset = read_length_prefixed(data, offset)
                fields.extend((level, key.hex()))
            elif tag == 6:
                level, offset = read_uvarint(data, offset)
                file_number, offset = read_uvarint(data, offset)
                fields.extend((level, file_number))
            elif tag in (7, 100, 102, 103):
                level, offset = read_uvarint(data, offset)
                file_number, offset = read_uvarint(data, offset)
                fields.extend((level, file_number))
                if tag == 102:
                    path_id, offset = read_uvarint(data, offset)
                    fields.append(path_id)
                size, offset = read_uvarint(data, offset)
                smallest, offset = read_length_prefixed(data, offset)
                largest, offset = read_length_prefixed(data, offset)
                fields.extend((size, smallest.hex(), largest.hex()))
                if tag != 7:
                    smallest_seq, offset = read_uvarint(data, offset)
                    largest_seq, offset = read_uvarint(data, offset)
                    fields.extend((smallest_seq, largest_seq))
                if tag == 103:
                    custom_fields: list[object] = []
                    while True:
                        custom_tag, offset = read_uvarint(data, offset)
                        if custom_tag == 1:
                            break
                        field, offset = read_length_prefixed(data, offset)
                        if custom_tag == 6:
                            creation_time, consumed = read_uvarint(field, 0)
                            if consumed != len(field):
                                return None
                            creation_times.append(creation_time)
                            custom_fields.append([custom_tag, "<creation-time>"])
                        else:
                            custom_fields.append([custom_tag, field.hex()])
                    fields.append(custom_fields)
            else:
                return None
            semantic.append(fields)
    except ValueError:
        return None
    return json.dumps(semantic, separators=(",", ":")).encode(), creation_times


def runtime_metadata_payload_comparison(
    left: dict[str, object], right: dict[str, object]
) -> dict[str, object] | None:
    if event_structure(left) != event_structure(right):
        return None
    if left.get("op") != "write" or not is_runtime_metadata_name(str(left["path"])):
        return None
    left_payload = bytes.fromhex(str(left["prefix_hex"]))
    right_payload = bytes.fromhex(str(right["prefix_hex"]))
    if left_payload == right_payload:
        return {"kind": "identical", "equal": True}
    basename = PurePosixPath(str(left["path"])).name
    if basename.startswith(("OPTIONS-", "temporary.")):
        left_normalized = TABLE_CACHE_SHARDS.sub(
            rb"\1<runtime>\2", left_payload
        )
        right_normalized = TABLE_CACHE_SHARDS.sub(
            rb"\1<runtime>\2", right_payload
        )
        return {
            "kind": "options_table_cache_shards",
            "equal": left_normalized == right_normalized,
            "left_bytes": len(left_payload),
            "right_bytes": len(right_payload),
        }
    if basename.startswith("MANIFEST-"):
        left_normalized = normalize_manifest_record(left_payload)
        right_normalized = normalize_manifest_record(right_payload)
        if left_normalized is None or right_normalized is None:
            return {"kind": "unclassified_manifest_record", "equal": False}
        return {
            "kind": "manifest_header_crc_and_file_creation_time",
            "equal": left_normalized[0] == right_normalized[0],
            "left_creation_times": left_normalized[1],
            "right_creation_times": right_normalized[1],
        }
    return {"kind": "unclassified", "equal": False}


def data_namespace(namespace: dict[str, str]) -> dict[str, str]:
    return {
        name: digest
        for name, digest in namespace.items()
        if name not in VOLATILE_FILES and is_data_file(name)
    }


def metadata_namespace(namespace: dict[str, str]) -> dict[str, str]:
    return {
        name: digest
        for name, digest in namespace.items()
        if name not in VOLATILE_FILES and is_runtime_metadata_name(name)
    }


def compare(left: dict[str, object], right: dict[str, object]) -> dict[str, object]:
    left_summary = left["summary"]
    right_summary = right["summary"]
    assert isinstance(left_summary, dict) and isinstance(right_summary, dict)
    left_source = left_summary["source"]
    right_source = right_summary["source"]
    assert isinstance(left_source, dict) and isinstance(right_source, dict)

    left_trace = left["trace"]
    right_trace = right["trace"]
    assert isinstance(left_trace, dict) and isinstance(right_trace, dict)
    left_events = [
        normalize_event(event, str(left_trace["root"])) for event in left_trace["events"]
    ]
    right_events = [
        normalize_event(event, str(right_trace["root"])) for event in right_trace["events"]
    ]
    event_differences = [
        {"seq": index, "left": a, "right": b}
        for index, (a, b) in enumerate(zip(left_events, right_events), 1)
        if a != b
    ]
    metadata_event_differences = []
    unexpected_event_differences = []
    for difference in event_differences:
        comparison = runtime_metadata_payload_comparison(
            difference["left"], difference["right"]
        )
        if comparison is None or not comparison["equal"]:
            unexpected_event_differences.append(difference)
        else:
            metadata_event_differences.append(
                {
                    "seq": difference["seq"],
                    "path": difference["left"]["path"],
                    **comparison,
                }
            )

    left_result = left["result"]
    right_result = right["result"]
    assert isinstance(left_result, dict) and isinstance(right_result, dict)
    logical_differences = [
        {"restart": index, "left": a.get("values"), "right": b.get("values")}
        for index, (a, b) in enumerate(
            zip(left_result["observations"], right_result["observations"]), 1
        )
        if a.get("values") != b.get("values")
    ]

    left_cuts = {row["cut"]: row for row in left_summary["cuts"]}
    right_cuts = {row["cut"]: row for row in right_summary["cuts"]}
    cut_differences = []
    data_namespace_differences = {}
    metadata_namespace_differences = {}
    for cut in sorted(set(left_cuts) | set(right_cuts)):
        a = left_cuts.get(cut, {})
        b = right_cuts.get(cut, {})
        if (a.get("recovery_status"), a.get("key_count")) != (
            b.get("recovery_status"),
            b.get("key_count"),
        ):
            cut_differences.append({"cut": cut, "left": a, "right": b})
        result_name = f"run/cut-{cut:04d}/result.json"
        if result_name in left["files"] and result_name in right["files"]:
            a_result = json.loads(left["files"][result_name])
            b_result = json.loads(right["files"][result_name])
            if len(a_result["observations"]) != len(b_result["observations"]):
                cut_differences.append(
                    {"cut": cut, "reason": "restart observation count differs"}
                )
            for index, (a_observation, b_observation) in enumerate(
                zip(a_result["observations"], b_result["observations"]), 1
            ):
                if a_observation.get("values") != b_observation.get("values"):
                    cut_differences.append(
                        {"cut": cut, "restart": index, "reason": "logical values differ"}
                    )
            a_namespace = a_result["observations"][0]["namespace_sha256"]
            b_namespace = b_result["observations"][0]["namespace_sha256"]
            if data_namespace(a_namespace) != data_namespace(b_namespace):
                data_namespace_differences[str(cut)] = {
                    "left": data_namespace(a_namespace),
                    "right": data_namespace(b_namespace),
                }
            if metadata_namespace(a_namespace) != metadata_namespace(b_namespace):
                metadata_namespace_differences[str(cut)] = {
                    "left": metadata_namespace(a_namespace),
                    "right": metadata_namespace(b_namespace),
                }

    left_files = left["files"]
    right_files = right["files"]
    shared_code = sorted(
        name
        for name in set(left_files) & set(right_files)
        if name.startswith(("native/", "scripts/"))
    )
    code_differences = [name for name in shared_code if left_files[name] != right_files[name]]
    source_comparison = compare_source_archives(
        left_files["source.zip"], right_files["source.zip"]
    )

    workload_names = sorted(
        name
        for name in set(left_files) & set(right_files)
        if name.startswith("run/workload/")
        and PurePosixPath(name).name not in VOLATILE_FILES
    )
    workload_data_differences = [
        name for name in workload_names if is_data_file(name) and left_files[name] != right_files[name]
    ]
    workload_metadata_differences = [
        name
        for name in workload_names
        if is_runtime_metadata_name(name) and left_files[name] != right_files[name]
    ]
    workload_unclassified_differences = [
        name
        for name in workload_names
        if not is_data_file(name)
        and not is_runtime_metadata_name(name)
        and left_files[name] != right_files[name]
    ]

    checks = {
        "canonical_source_tree_equal": left_source["tree"] == right_source["tree"],
        "source_open_go_bytes_equal": left_source["open_go_sha256"] == right_source["open_go_sha256"],
        "source_verified_before_and_after": all(
            source.get("source_verified_before_probe") and source.get("source_verified_after_probe")
            for source in (left_source, right_source)
        ),
        "source_archive_content_equal_after_lf_normalization": source_comparison["equal"],
        "probe_and_support_bytes_equal": not code_differences,
        "event_count_equal": len(left_events) == len(right_events),
        "event_structure_and_classified_metadata_equal": (
            len(left_events) == len(right_events) and not unexpected_event_differences
        ),
        "original_logical_state_equal": (
            len(left_result["observations"]) == len(right_result["observations"])
            and not logical_differences
        ),
        "cut_set_equal": set(left_cuts) == set(right_cuts),
        "cut_recovery_and_key_counts_equal": not cut_differences,
        "cut_data_namespaces_equal": not data_namespace_differences,
        "protected_workload_data_file_bytes_equal": not workload_data_differences,
        "protected_workload_metadata_differences_classified": (
            not workload_unclassified_differences
        ),
    }
    return {
        "schema": "crosslayer-pebble-vfs-platform-comparison-v1",
        "windows": {key: left[key] for key in ("path", "bytes", "sha256", "entries", "manifest_files", "zip_crc", "per_file_sha256")},
        "linux": {key: right[key] for key in ("path", "bytes", "sha256", "entries", "manifest_files", "zip_crc", "per_file_sha256")},
        "source": {
            "commit": left_source["commit"],
            "tree": left_source["tree"],
            "open_go_sha256": left_source["open_go_sha256"],
            "windows_worktree_tree": left_source.get("worktree_tree"),
            "linux_worktree_tree": right_source.get("worktree_tree"),
            "executable_bit_only_differences": left_source.get("executable_bit_only_differences", []),
            "archive_container_sha256": {
                "windows": left["source_zip_sha256"],
                "linux": right["source_zip_sha256"],
            },
            "archive_content_comparison": source_comparison,
        },
        "go_versions": {"windows": left_summary["go_version"], "linux": right_summary["go_version"]},
        "events": len(left_events),
        "cuts": sorted(left_cuts),
        "checks": checks,
        "status": "pass" if all(checks.values()) else "fail",
        "event_differences": event_differences,
        "metadata_event_differences": metadata_event_differences,
        "unexpected_event_differences": unexpected_event_differences,
        "logical_differences": logical_differences,
        "cut_differences": cut_differences,
        "data_namespace_differences": data_namespace_differences,
        "metadata_namespace_differences": metadata_namespace_differences,
        "code_differences": code_differences,
        "protected_workload_data_file_differences": workload_data_differences,
        "protected_workload_metadata_differences": workload_metadata_differences,
        "protected_workload_unclassified_differences": workload_unclassified_differences,
        "volatile_files_excluded_from_byte_comparison": sorted(VOLATILE_FILES),
        "metadata_comparison_policy": {
            "OPTIONS": "table_cache_shards is runtime-derived; all other bytes must match",
            "MANIFEST": "event records are decoded as full legacy chunks; only the record-header CRC and NewFile4 creation-time values are normalized, while all other semantic fields must match",
            "cut_and_workload_metadata": "reported separately; exact byte equality is required for CURRENT, SST, and WAL data files",
        },
        "scope": "Completion-order VFS prefixes and two-restart policy stability on Windows and ext4. This is not physical crash reachability, natural defect discovery, or CrossLayerCrash detector recall.",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--windows", type=Path, required=True)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = compare(load_archive(args.windows), load_archive(args.linux))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "checks": report["checks"]}, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
