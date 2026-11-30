from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

from crosslayer_contract.leveldb_replay import (
    BLOOM_FILTER_POLICY,
    UnsupportedReplay,
    _decode_block_handle,
    _manifest_state,
    _parse_block_entries,
    _read_table_block,
    _read_varint,
    _validate_bloom_filter,
    replay_leveldb_files,
)


PINNED_LEVELDB = "29465588d3dfdc80fba5e198037582b8fdb5dd60"
SCHEMA = "leveldb-real-sst-snappy-bloom-replay-v1"
INITIAL_KEY_COUNT = 128
TAIL_BATCH_COUNT = 3
EXPECTED_POST_COMPACT = {
    f"k{index:03d}".encode(): f"value-k{index:03d}-".encode() + b"x" * 48
    for index in range(INITIAL_KEY_COUNT)
}
EXPECTED_FINAL = dict(EXPECTED_POST_COMPACT)
EXPECTED_FINAL[b"k000"] = b"new"
del EXPECTED_FINAL[b"k127"]
EXPECTED_FINAL[b"tail"] = b"tail"
EXPECTED_SEQNOS = tuple(range(1, INITIAL_KEY_COUNT + TAIL_BATCH_COUNT + 1))
RUNTIME_ARTIFACTS = {"LOCK", "LOG", "LOG.old"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_transcript(path: Path, text: str) -> str:
    path.write_bytes(text.encode("utf-8"))
    return sha256(path.read_bytes())


def write_json(path: Path, value: object) -> str:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return sha256(path.read_bytes())


def file_manifest(directory: Path) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for path in sorted(directory.iterdir()):
        require(path.is_file() and not path.is_symlink(), f"unexpected non-regular DB entry: {path.name}")
        data = path.read_bytes()
        result[path.name] = {"size": len(data), "sha256": sha256(data)}
    return result


def decode_hex(value: object, context: str) -> bytes:
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]*", value) is not None, f"{context}: invalid hex")
    return bytes.fromhex(value)


def encode_state(state: dict[bytes, bytes]) -> dict[str, str]:
    return {key.hex(): value.hex() for key, value in sorted(state.items())}


def parse_state(stdout: str, context: str, *, phase: str | None = None) -> dict[bytes, bytes]:
    state: dict[bytes, bytes] = {}
    for line_number, line in enumerate(stdout.splitlines(), 1):
        require(bool(line.strip()), f"{context}: blank output line {line_number}")
        record = json.loads(line)
        if phase is not None:
            require(record.get("phase") == phase, f"{context}: unexpected phase on line {line_number}")
        key = decode_hex(record.get("key_hex"), f"{context} line {line_number} key")
        value = decode_hex(record.get("value_hex"), f"{context} line {line_number} value")
        require(key not in state, f"{context}: duplicate key {key.hex()}")
        state[key] = value
    return state


def run_worker(worker: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(worker), *arguments],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


def parse_populate_stdout(stdout: str) -> tuple[dict[str, object], dict[bytes, bytes]]:
    layout: dict[str, object] | None = None
    post_compact_lines: list[str] = []
    for line in stdout.splitlines():
        record = json.loads(line)
        if record.get("phase") == "post_compact":
            post_compact_lines.append(line)
        elif record.get("phase") == "layout":
            require(layout is None, "populate-sst-snappy emitted multiple layout records")
            layout = record
        else:
            raise RuntimeError(f"populate-sst-snappy emitted unknown phase: {record.get('phase')!r}")
    require(layout is not None, "populate-sst-snappy emitted no layout record")
    require(layout.get("has_table") is True, "native worker did not observe an SST")
    require(layout.get("initial_key_count") == INITIAL_KEY_COUNT, "native workload size differs")
    before_tail = layout.get("log_size_before_tail")
    after_tail = layout.get("log_size_after_tail")
    require(isinstance(before_tail, int) and isinstance(after_tail, int), "invalid native WAL sizes")
    require(before_tail >= 0 and after_tail > before_tail, "native WAL tail did not grow")
    state = parse_state("\n".join(post_compact_lines), "post-compact iterator", phase="post_compact")
    require(state == EXPECTED_POST_COMPACT, "native post-compact state differs")
    return layout, state


def block_metrics(block: bytes, entries: list[tuple[bytes, bytes]], context: str) -> dict[str, int]:
    restart_count = struct.unpack_from("<I", block, len(block) - 4)[0]
    restart_offset = len(block) - 4 - restart_count * 4
    require(restart_offset >= 0, f"{context}: restart array exceeds block size")
    cursor = 0
    shared_entries = 0
    while cursor < restart_offset:
        shared, cursor = _read_varint(block, cursor, 32, f"{context} shared length")
        unshared, cursor = _read_varint(block, cursor, 32, f"{context} unshared length")
        value_length, cursor = _read_varint(block, cursor, 32, f"{context} value length")
        shared_entries += int(shared != 0)
        cursor += unshared + value_length
    require(cursor == restart_offset, f"{context}: entry area is inconsistent")
    return {
        "entries": len(entries),
        "restart_points": restart_count,
        "shared_prefix_entries": shared_entries,
    }


def stored_block_record(
    table: bytes,
    handle: tuple[int, int],
    uncompressed: bytes,
    context: str,
) -> dict[str, object]:
    offset, size = handle
    stored = table[offset : offset + size]
    return {
        "offset": offset,
        "stored_size": size,
        "stored_sha256": sha256(stored),
        "uncompressed_size": len(uncompressed),
        "uncompressed_sha256": sha256(uncompressed),
        "compression": table[offset + size],
    }


def inspect_sst(table: bytes, context: str) -> dict[str, object]:
    require(len(table) >= 48, f"{context}: SST footer is shorter than 48 bytes")
    footer_offset = len(table) - 48
    footer = table[footer_offset:]
    require(struct.unpack_from("<Q", footer, 40)[0] == 0xDB4775248B80FB57, f"{context}: bad footer magic")
    metaindex_handle, offset = _decode_block_handle(footer, 0, f"{context} metaindex handle")
    index_handle, _ = _decode_block_handle(footer, offset, f"{context} index handle")
    regions: list[tuple[int, int]] = []

    index = _read_table_block(table, index_handle, footer_offset, regions, f"{context} index block")
    index_entries = _parse_block_entries(index, f"{context} index block", internal_keys=True)
    require(bool(index_entries), f"{context}: empty index block")
    index_record = {
        **stored_block_record(table, index_handle, index, f"{context} index block"),
        "entries": len(index_entries),
    }

    data_blocks: list[tuple[tuple[int, int], list[tuple[bytes, bytes]]]] = []
    block_records: list[dict[str, object]] = []
    for block_index, (_, encoded_handle) in enumerate(index_entries, 1):
        handle, end = _decode_block_handle(encoded_handle, 0, f"{context} data-block handle")
        require(end == len(encoded_handle), f"{context} data-block handle has trailing bytes")
        block = _read_table_block(table, handle, footer_offset, regions, f"{context} data block")
        entries = _parse_block_entries(block, f"{context} data block", internal_keys=True)
        require(bool(entries), f"{context}: empty data block")
        data_blocks.append((handle, entries))
        block_records.append(
            {
                "block": block_index,
                **stored_block_record(table, handle, block, f"{context} data block"),
                **block_metrics(block, entries, f"{context} data block {block_index}"),
            }
        )

    metaindex = _read_table_block(
        table, metaindex_handle, footer_offset, regions, f"{context} metaindex block"
    )
    meta_entries = _parse_block_entries(metaindex, f"{context} metaindex block", internal_keys=False)
    filter_name = b"filter." + BLOOM_FILTER_POLICY.encode("utf-8")
    matches = [value for key, value in meta_entries if key == filter_name]
    require(len(matches) == 1, f"{context}: expected exactly one Bloom filter entry")
    filter_handle, end = _decode_block_handle(matches[0], 0, f"{context} filter handle")
    require(end == len(matches[0]), f"{context}: filter handle has trailing bytes")
    filter_info = _validate_bloom_filter(
        table,
        filter_handle,
        data_blocks,
        footer_offset,
        regions,
        f"{context} Bloom filter block",
    )
    filter_stored = table[filter_handle[0] : filter_handle[0] + filter_handle[1]]
    filter_info["stored_sha256"] = sha256(filter_stored)
    require(filter_info["keys_checked"] == sum(block["entries"] for block in block_records), f"{context}: filter coverage count differs")

    snappy_data_blocks = sum(block["compression"] == 1 for block in block_records)
    return {
        "file": context,
        "bytes": len(table),
        "sha256": sha256(table),
        "index_block": index_record,
        "data_blocks": block_records,
        "data_block_count": len(block_records),
        "data_entries": sum(block["entries"] for block in block_records),
        "snappy_data_blocks": snappy_data_blocks,
        "snappy_index_block": index_record["compression"] == 1,
        "metaindex_entries": len(meta_entries),
        "filter_metaindex_key": filter_name.decode("utf-8"),
        "filter_metaindex_value_hex": matches[0].hex(),
        "filter": filter_info,
    }


def protected_manifest(manifest: dict[str, dict[str, object]]) -> dict[str, dict[str, object]]:
    return {name: value for name, value in manifest.items() if name not in RUNTIME_ARTIFACTS}


def protected_namespace_sha256(manifest: dict[str, dict[str, object]]) -> str:
    return sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def source_tree_sha256(files: list[dict[str, object]]) -> str:
    return sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def copy_source_file(source: Path, relative: Path, destination: Path, files: list[dict[str, object]]) -> None:
    require(source.is_file() and not source.is_symlink(), f"source file is absent or non-regular: {source}")
    target = destination / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)
    files.append(
        {
            "path": relative.as_posix(),
            "size": target.stat().st_size,
            "sha256": sha256(target.read_bytes()),
        }
    )


def git_output(leveldb: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(leveldb), *arguments],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    require(completed.returncode == 0, f"LevelDB git command failed: {completed.stderr.strip()}")
    return completed.stdout


def archive_sources(project_root: Path, output: Path) -> dict[str, object]:
    project_files: list[dict[str, object]] = []
    project_destination = output / "source-snapshot" / "project"
    for relative in (
        Path("CMakeLists.txt"),
        Path("native/leveldb_worker.cpp"),
        Path("pyproject.toml"),
        Path("scripts/qwen-new-real-sst-snappy-probe.py"),
        Path("src/crosslayer_contract/leveldb_replay.py"),
    ):
        copy_source_file(project_root / relative, relative, project_destination, project_files)

    leveldb_root = project_root / "third_party" / "leveldb"
    require(leveldb_root.is_dir(), f"pinned LevelDB checkout is absent: {leveldb_root}")
    require(git_output(leveldb_root, "status", "--porcelain", "--untracked-files=no") == "", "LevelDB checkout is modified")
    commit = git_output(leveldb_root, "rev-parse", "HEAD").strip()
    git_tree = git_output(leveldb_root, "rev-parse", "HEAD^{tree}").strip()
    require(commit == PINNED_LEVELDB, f"LevelDB commit differs from pin: {commit}")
    tracked = git_output(leveldb_root, "ls-files", "--stage", "-z")
    leveldb_files: list[dict[str, object]] = []
    leveldb_destination = output / "source-snapshot" / "leveldb"
    entries: list[tuple[str, str, str]] = []
    for item in tracked.split("\0"):
        if not item:
            continue
        metadata, name = item.split("\t", 1)
        mode, object_id, stage = metadata.split()
        require(stage == "0", f"unmerged LevelDB source path: {name}")
        entries.append((mode, object_id, name))
    for mode, object_id, name in sorted(entries, key=lambda entry: entry[2]):
        require("\n" not in name and "\r" not in name, "unsupported newline in tracked source path")
        relative = Path(name)
        if mode == "160000":
            leveldb_files.append({"path": relative.as_posix(), "type": "gitlink", "commit": object_id})
        else:
            require(mode in {"100644", "100755"}, f"unsupported LevelDB source mode {mode}: {name}")
            copy_source_file(leveldb_root / relative, relative, leveldb_destination, leveldb_files)

    source_manifest = {
        "format": "crosslayer-source-archive-v1",
        "project": {
            "files": project_files,
            "tree_sha256": source_tree_sha256(project_files),
        },
        "leveldb": {
            "commit": commit,
            "git_tree": git_tree,
            "files": leveldb_files,
            "tree_sha256": source_tree_sha256(leveldb_files),
        },
    }
    manifest_sha256 = write_json(output / "source-manifest.json", source_manifest)
    return {
        "manifest_file": "source-manifest.json",
        "manifest_sha256": manifest_sha256,
        "project_file_count": len(project_files),
        "project_tree_sha256": source_manifest["project"]["tree_sha256"],
        "leveldb_commit": commit,
        "leveldb_git_tree": git_tree,
        "leveldb_file_count": len(leveldb_files),
        "leveldb_tree_sha256": source_manifest["leveldb"]["tree_sha256"],
    }


def archive_worker(worker: Path, output: Path) -> dict[str, object]:
    destination = output / "worker" / worker.name
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(worker, destination)
    return {
        "archive_path": destination.relative_to(output).as_posix(),
        "size": destination.stat().st_size,
        "sha256": sha256(destination.read_bytes()),
    }


def parse_filter_metrics(stderr: str, context: str) -> int:
    lines = stderr.splitlines()
    require(len(lines) == 1, f"{context}: expected one filter-metrics record on stderr")
    record = json.loads(lines[0])
    require(record.get("phase") == "filter_metrics", f"{context}: unexpected filter-metrics phase")
    calls = record.get("key_may_match_calls")
    require(type(calls) is int and calls >= 128, f"{context}: native Bloom path was not exercised by every point lookup")
    return calls


def run_recovery_scans(
    worker: Path,
    database: Path,
    output: Path,
) -> tuple[list[dict[str, object]], list[dict[bytes, bytes]]]:
    scans: list[dict[str, object]] = []
    states: list[dict[bytes, bytes]] = []
    for restart in (1, 2):
        before = protected_manifest(file_manifest(database))
        before_path = output / f"scan-filter-{restart}.namespace-before.json"
        before_hash = write_json(before_path, before)
        completed = run_worker(worker, "scan-filter", str(database))
        stdout_path = output / f"scan-filter-{restart}.stdout.jsonl"
        stderr_path = output / f"scan-filter-{restart}.stderr.txt"
        stdout_hash = write_transcript(stdout_path, completed.stdout)
        stderr_hash = write_transcript(stderr_path, completed.stderr)
        require(completed.returncode == 0, f"scan-filter {restart} failed ({completed.returncode}): {completed.stderr.strip()}")
        filter_calls = parse_filter_metrics(completed.stderr, f"scan-filter {restart}")
        state = parse_state(completed.stdout, f"scan-filter {restart}")
        require(state == EXPECTED_FINAL, f"scan-filter {restart} logical state differs")
        after = protected_manifest(file_manifest(database))
        after_path = output / f"scan-filter-{restart}.namespace-after.json"
        after_hash = write_json(after_path, after)
        scans.append(
            {
                "restart": restart,
                "returncode": completed.returncode,
                "state": encode_state(state),
                "stdout_sha256": stdout_hash,
                "stderr_sha256": stderr_hash,
                "protected_namespace_before_file": before_path.name,
                "protected_namespace_before_sha256": before_hash,
                "protected_namespace_after_file": after_path.name,
                "protected_namespace_after_sha256": after_hash,
                "protected_namespace_sha256_before": protected_namespace_sha256(before),
                "protected_namespace_sha256_after": protected_namespace_sha256(after),
                "protected_namespace_changed": before != after,
                "native_bloom_key_may_match_calls": filter_calls,
                "post_recovery_point_lookups": 127,
                "absent_point_lookups": 1,
            }
        )
        states.append(state)
    require(states[0] == states[1], "two scan-filter recoveries disagree")
    return scans, states


def run_probe(worker: Path, output: Path) -> dict[str, object]:
    worker = worker.resolve()
    output = output.resolve()
    require(worker.is_file(), f"worker does not exist: {worker}")
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())), "output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    archived_worker = archive_worker(worker, output)
    source_archive = archive_sources(Path(__file__).resolve().parents[1], output)

    source = output / "source-db"
    populated = run_worker(worker, "populate-sst-snappy", str(source))
    populate_stdout_sha256 = write_transcript(output / "populate.stdout.jsonl", populated.stdout)
    populate_stderr_sha256 = write_transcript(output / "populate.stderr.txt", populated.stderr)
    require(populated.returncode == 0, f"populate-sst-snappy failed ({populated.returncode}): {populated.stderr.strip()}")
    layout, post_compact = parse_populate_stdout(populated.stdout)

    raw = output / "raw-db"
    shutil.copytree(source, raw)
    source_manifest = file_manifest(source)
    raw_manifest = file_manifest(raw)
    require(source_manifest == raw_manifest, "archived DB bytes differ from the engine output")
    raw_manifest_sha256 = write_json(output / "raw-db.manifest.json", raw_manifest)
    files = {name: (raw / name).read_bytes() for name in raw_manifest}
    current = files.get("CURRENT")
    require(current is not None and current.endswith(b"\n") and current.count(b"\n") == 1, "invalid CURRENT in engine output")
    manifest_name = current[:-1].decode("utf-8")
    require(manifest_name in files, "CURRENT points to a missing MANIFEST")
    manifest = _manifest_state(files[manifest_name])
    require(bool(manifest.tables), "engine output has no active SST")

    active_tables: list[dict[str, object]] = []
    sst_structures: list[dict[str, object]] = []
    for table in manifest.tables:
        name = f"{table.number:06d}.ldb"
        require(name in files, f"active SST is absent: {name}")
        require(len(files[name]) == table.size, f"active SST size differs from MANIFEST: {name}")
        structure = inspect_sst(files[name], name)
        active_tables.append({"level": table.level, "number": table.number, "file": name, **raw_manifest[name]})
        sst_structures.append(structure)

    snappy_data_blocks = sum(structure["snappy_data_blocks"] for structure in sst_structures)
    require(snappy_data_blocks > 0, "no Snappy-compressed data block was observed; native Snappy support may be absent")
    require(all(structure["filter"]["keys_checked"] > 0 for structure in sst_structures), "an active SST has no validated Bloom filter keys")
    require(
        all(block["compression"] in {0, 1} for structure in sst_structures for block in structure["data_blocks"]),
        "unexpected data-block compression type",
    )

    try:
        replay = replay_leveldb_files(files, filter_policy=BLOOM_FILTER_POLICY)
    except UnsupportedReplay as exc:
        raise RuntimeError(f"real engine output is outside the replay subset: {exc}") from exc
    require(replay.error is None, f"Python replay failed: {replay.error}")
    require(replay.state == EXPECTED_FINAL, f"Python replay state differs: {encode_state(replay.state)}")
    require(replay.seqnos == EXPECTED_SEQNOS, f"unexpected replayed sequence set: {replay.seqnos}")
    require(replay.complete_batches >= TAIL_BATCH_COUNT, f"tail WAL has fewer than {TAIL_BATCH_COUNT} complete batches")
    require(manifest.log_number in replay.log_numbers, "current WAL was not replayed")

    recovery = output / "recovery-db"
    shutil.copytree(raw, recovery)
    scans, scan_states = run_recovery_scans(worker, recovery, output)
    require(all(state == EXPECTED_FINAL for state in scan_states), "native recovery state differs")
    require(file_manifest(raw) == raw_manifest, "raw DB archive changed during native recovery")
    require(sha256(worker.read_bytes()) == archived_worker["sha256"], "worker binary changed during the probe")

    summary: dict[str, object] = {
        "schema": SCHEMA,
        "status": "pass",
        "pinned_leveldb": PINNED_LEVELDB,
        "worker_sha256": archived_worker["sha256"],
        "archived_worker": archived_worker,
        "source_archive": source_archive,
        "environment": {
            "platform": platform.platform(),
            "python_implementation": platform.python_implementation(),
            "python_version": platform.python_version(),
            "python_executable": sys.executable,
        },
        "raw_db_manifest_file": "raw-db.manifest.json",
        "raw_db_manifest_sha256": raw_manifest_sha256,
        "populate_stdout_sha256": populate_stdout_sha256,
        "populate_stderr_sha256": populate_stderr_sha256,
        "source_archive_byte_identical": True,
        "raw_file_manifest": raw_manifest,
        "active_tables": active_tables,
        "sst_structures": sst_structures,
        "snappy_data_blocks": snappy_data_blocks,
        "snappy_fallback_rejected": True,
        "filter_policy": BLOOM_FILTER_POLICY,
        "filter_blocks_validated": len(sst_structures),
        "current_log_number": manifest.log_number,
        "replayed_log_numbers": list(replay.log_numbers),
        "native_post_compact_state": encode_state(post_compact),
        "initial_key_count": INITIAL_KEY_COUNT,
        "tail_batch_count": TAIL_BATCH_COUNT,
        "native_log_size_before_tail": layout["log_size_before_tail"],
        "native_log_size_after_tail": layout["log_size_after_tail"],
        "python_replay": replay.to_dict(),
        "expected_final_state": encode_state(EXPECTED_FINAL),
        "recovery_scans": scans,
        "recovery_logical_state_stable": True,
        "raw_active_sst_bytes_preserved": True,
        "native_recovery_namespace_equality_required": False,
        "native_recovery_namespace_evolution_observed": any(
            scan["protected_namespace_changed"] for scan in scans
        ),
        "native_recovery_namespace_policy": (
            "Default LevelDB recovery may rotate CURRENT/MANIFEST/log files and schedule "
            "compaction; stability requires identical logical state and a supported root-file "
            "namespace, not literal namespace equality."
        ),
        "published_empty_snapshot_gate_changed": False,
        "evidence_origin": "genuine_leveldb_snappy_bloom_sst",
        "physical_reachability": "not-established",
        "natural_defect_claimed": False,
    }
    write_json(output / "summary.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output_was_empty = not output.exists() or (output.is_dir() and not any(output.iterdir()))
    try:
        summary = run_probe(args.worker, output)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        summary = {"schema": SCHEMA, "status": "fail", "error": f"{type(exc).__name__}: {exc}"}
        if output_was_empty and output.is_dir():
            write_json(output / "summary.json", summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
