from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

from crosslayer_contract.leveldb_replay import (
    UnsupportedReplay,
    _decode_block_handle,
    _manifest_state,
    _parse_block_entries,
    _read_table_block,
    _read_varint,
    replay_leveldb_files,
)


PINNED_LEVELDB = "29465588d3dfdc80fba5e198037582b8fdb5dd60"
SCHEMA = "leveldb-real-sst-replay-v1"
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


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_transcript(path: Path, text: str) -> str:
    path.write_bytes(text.encode("utf-8"))
    return sha256(path)


def file_manifest(directory: Path) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for path in sorted(directory.iterdir()):
        require(path.is_file() and not path.is_symlink(), f"unexpected non-regular DB entry: {path.name}")
        result[path.name] = {"size": path.stat().st_size, "sha256": sha256(path)}
    return result


def sst_structure(table: bytes) -> dict[str, object]:
    footer_offset = len(table) - 48
    _, offset = _decode_block_handle(table, footer_offset, "SST metaindex handle")
    index_handle, _ = _decode_block_handle(table, offset, "SST index handle")
    regions: list[tuple[int, int]] = []
    index = _read_table_block(table, index_handle, footer_offset, regions, "SST index block")
    index_entries = _parse_block_entries(index, "SST index block", internal_keys=True)
    blocks: list[dict[str, int]] = []
    for _, encoded_handle in index_entries:
        handle, _ = _decode_block_handle(encoded_handle, 0, "SST data-block handle")
        block = _read_table_block(table, handle, footer_offset, regions, "SST data block")
        entries = _parse_block_entries(block, "SST data block", internal_keys=True)
        restart_count = struct.unpack_from("<I", block, len(block) - 4)[0]
        restart_offset = len(block) - 4 - restart_count * 4
        cursor = 0
        shared_entries = 0
        while cursor < restart_offset:
            shared, cursor = _read_varint(block, cursor, 32, "SST shared length")
            unshared, cursor = _read_varint(block, cursor, 32, "SST unshared length")
            value_length, cursor = _read_varint(block, cursor, 32, "SST value length")
            shared_entries += int(shared != 0)
            cursor += unshared + value_length
        require(cursor == restart_offset, "SST data-block entry area is inconsistent")
        blocks.append(
            {
                "entries": len(entries),
                "restart_points": restart_count,
                "shared_prefix_entries": shared_entries,
            }
        )
    return {
        "data_blocks": len(blocks),
        "data_entries": sum(block["entries"] for block in blocks),
        "data_restart_points": sum(block["restart_points"] for block in blocks),
        "shared_prefix_entries": sum(block["shared_prefix_entries"] for block in blocks),
        "index_entries": len(index_entries),
        "blocks": blocks,
    }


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


def run_probe(worker: Path, output: Path) -> dict[str, object]:
    worker = worker.resolve()
    output = output.resolve()
    require(worker.is_file(), f"worker does not exist: {worker}")
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())), "output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    source = output / "source-db"
    populated = run_worker(worker, "populate-sst", str(source))
    populate_stdout_sha256 = write_transcript(output / "populate.stdout.jsonl", populated.stdout)
    populate_stderr_sha256 = write_transcript(output / "populate.stderr.txt", populated.stderr)
    require(populated.returncode == 0, f"populate-sst failed ({populated.returncode}): {populated.stderr.strip()}")

    layout: dict[str, object] | None = None
    post_compact_lines: list[str] = []
    for line in populated.stdout.splitlines():
        record = json.loads(line)
        if record.get("phase") == "post_compact":
            post_compact_lines.append(line)
        elif record.get("phase") == "layout":
            require(layout is None, "populate-sst emitted multiple layout records")
            layout = record
        else:
            raise RuntimeError(f"populate-sst emitted unknown phase: {record.get('phase')!r}")
    require(layout is not None, "populate-sst emitted no layout record")
    require(layout.get("has_table") is True, "native worker did not observe an SST")
    require(layout.get("initial_key_count") == INITIAL_KEY_COUNT, "native workload size differs")
    before_tail = layout.get("log_size_before_tail")
    after_tail = layout.get("log_size_after_tail")
    require(isinstance(before_tail, int) and isinstance(after_tail, int), "invalid native WAL sizes")
    require(before_tail >= 0 and after_tail > before_tail, "native WAL tail did not grow")
    post_compact = parse_state("\n".join(post_compact_lines), "post-compact iterator", phase="post_compact")
    require(post_compact == EXPECTED_POST_COMPACT, f"native post-compact state differs: {encode_state(post_compact)}")

    raw = output / "raw-db"
    shutil.copytree(source, raw)
    source_manifest = file_manifest(source)
    raw_manifest = file_manifest(raw)
    require(source_manifest == raw_manifest, "archived DB bytes differ from the engine output")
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
        structure = sst_structure(files[name])
        active_tables.append(
            {"level": table.level, "number": table.number, "file": name, **raw_manifest[name]}
        )
        sst_structures.append({"file": name, **structure})
    require(
        any(
            structure["data_blocks"] > 1
            and structure["data_restart_points"] > structure["data_blocks"]
            and structure["shared_prefix_entries"] > 0
            for structure in sst_structures
        ),
        "native SST does not exercise multiple blocks, restart subsets, and shared prefixes",
    )

    try:
        replay = replay_leveldb_files(files)
    except UnsupportedReplay as exc:
        raise RuntimeError(f"real engine output is outside the replay subset: {exc}") from exc
    require(replay.error is None, f"Python replay failed: {replay.error}")
    require(replay.state == EXPECTED_FINAL, f"Python replay state differs: {encode_state(replay.state)}")
    require(replay.seqnos == EXPECTED_SEQNOS, f"unexpected replayed sequence set: {replay.seqnos}")
    require(replay.complete_batches >= TAIL_BATCH_COUNT, f"tail WAL has fewer than {TAIL_BATCH_COUNT} complete batches: {replay.complete_batches}")
    require(manifest.log_number in replay.log_numbers, "current WAL was not replayed")

    recovery = output / "recovery-db"
    shutil.copytree(raw, recovery)
    scans: list[dict[str, object]] = []
    scan_states: list[dict[bytes, bytes]] = []
    for restart in (1, 2):
        completed = run_worker(worker, "scan", str(recovery))
        stdout_path = output / f"scan-{restart}.stdout.jsonl"
        stderr_path = output / f"scan-{restart}.stderr.txt"
        stdout_path.write_bytes(completed.stdout.encode("utf-8"))
        stderr_path.write_bytes(completed.stderr.encode("utf-8"))
        require(completed.returncode == 0, f"scan {restart} failed ({completed.returncode}): {completed.stderr.strip()}")
        state = parse_state(completed.stdout, f"scan {restart}")
        require(state == EXPECTED_FINAL, f"scan {restart} state differs: {encode_state(state)}")
        scan_states.append(state)
        scans.append(
            {
                "restart": restart,
                "returncode": completed.returncode,
                "state": encode_state(state),
                "stdout_sha256": sha256(stdout_path),
                "stderr_sha256": sha256(stderr_path),
            }
        )
    require(scan_states[0] == scan_states[1], "two recovery scans disagree")

    summary: dict[str, object] = {
        "schema": SCHEMA,
        "status": "pass",
        "pinned_leveldb": PINNED_LEVELDB,
        "worker_sha256": sha256(worker),
        "populate_stdout_sha256": populate_stdout_sha256,
        "populate_stderr_sha256": populate_stderr_sha256,
        "source_archive_byte_identical": True,
        "raw_file_manifest": raw_manifest,
        "active_tables": active_tables,
        "sst_structures": sst_structures,
        "current_log_number": manifest.log_number,
        "replayed_log_numbers": list(replay.log_numbers),
        "native_post_compact_state": encode_state(post_compact),
        "initial_key_count": INITIAL_KEY_COUNT,
        "tail_batch_count": TAIL_BATCH_COUNT,
        "native_log_size_before_tail": before_tail,
        "native_log_size_after_tail": after_tail,
        "python_replay": replay.to_dict(),
        "expected_final_state": encode_state(EXPECTED_FINAL),
        "recovery_scans": scans,
        "recovery_logical_state_stable": True,
        "published_empty_snapshot_gate_changed": False,
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    try:
        summary = run_probe(args.worker, output)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        summary = {"schema": SCHEMA, "status": "fail", "error": f"{type(exc).__name__}: {exc}"}
        if output.is_dir():
            (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
