from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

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
SCHEMA = "leveldb-real-sst-replay-v3"
INITIAL_KEY_COUNT = 128
TAIL_BATCH_COUNT = 3
ORPHAN_KEY = b"orphan-only"
ORPHAN_VALUE = b"orphan-value"
EXPECTED_POST_COMPACT = {
    f"k{index:03d}".encode(): f"value-k{index:03d}-".encode() + b"x" * 48
    for index in range(INITIAL_KEY_COUNT)
}
EXPECTED_FINAL = dict(EXPECTED_POST_COMPACT)
EXPECTED_FINAL[b"k000"] = b"new"
del EXPECTED_FINAL[b"k127"]
EXPECTED_FINAL[b"tail"] = b"tail"
EXPECTED_SEQNOS = tuple(range(1, INITIAL_KEY_COUNT + TAIL_BATCH_COUNT + 1))
EXPECTED_ORPHAN_FINAL = dict(EXPECTED_FINAL)
EXPECTED_ORPHAN_FINAL[ORPHAN_KEY] = ORPHAN_VALUE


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


def run_recovery_scans(
    worker: Path, database: Path, output: Path, prefix: str
) -> tuple[list[dict[str, object]], list[dict[bytes, bytes]]]:
    scans: list[dict[str, object]] = []
    states: list[dict[bytes, bytes]] = []
    for restart in (1, 2):
        completed = run_worker(worker, "scan", str(database))
        stdout_path = output / f"{prefix}-{restart}.stdout.jsonl"
        stderr_path = output / f"{prefix}-{restart}.stderr.txt"
        stdout_path.write_bytes(completed.stdout.encode("utf-8"))
        stderr_path.write_bytes(completed.stderr.encode("utf-8"))
        require(completed.returncode == 0, f"{prefix} {restart} failed ({completed.returncode}): {completed.stderr.strip()}")
        state = parse_state(completed.stdout, f"{prefix} {restart}")
        states.append(state)
        scans.append(
            {
                "restart": restart,
                "returncode": completed.returncode,
                "state": encode_state(state),
                "stdout_sha256": sha256(stdout_path),
                "stderr_sha256": sha256(stderr_path),
            }
        )
    require(states[0] == states[1], f"two {prefix} recovery scans disagree")
    return scans, states


def validate_orphan_transcript(stdout: str, context: str) -> dict[str, object]:
    lines = stdout.splitlines()
    require(len(lines) == 1, f"{context} emitted an unexpected transcript")
    record = json.loads(lines[0])
    require(record.get("phase") == "orphan_sst", f"{context} emitted the wrong phase")
    require(record.get("has_table") is True, f"{context} did not report a table")
    require(decode_hex(record.get("key_hex"), f"{context} key") == ORPHAN_KEY, f"{context} key differs")
    require(decode_hex(record.get("value_hex"), f"{context} value") == ORPHAN_VALUE, f"{context} value differs")
    return record


def load_trace(path: Path) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        require(bool(line.strip()), f"trace line {line_number} is blank")
        event = json.loads(line)
        require(isinstance(event, dict), f"trace line {line_number} is not an object")
        events.append(event)
    require(bool(events), "capture trace is empty")
    return events


def validate_capture_trace(
    events: list[dict[str, object]],
    ready: dict[str, object],
    sst_name: str,
) -> dict[str, object]:
    require(ready.get("trigger") == "sst-sync-before-manifest-write", "unexpected pause trigger")
    pending_manifest = ready.get("manifest_path")
    require(isinstance(pending_manifest, str) and pending_manifest.startswith("MANIFEST-"), "pause receipt has no pending MANIFEST path")
    boundary = ready.get("last_trace_event_id")
    require(isinstance(boundary, str), "pause receipt has no trace boundary")
    require(events[-1].get("event_id") == boundary, "trace contains events after the pause receipt")
    boundary_index = len(events) - 1
    sst_syncs = [
        index
        for index, event in enumerate(events[: boundary_index + 1])
        if event.get("type") in {"fsync", "fdatasync"}
        and event.get("return_code") == 0
        and event.get("path") == sst_name
    ]
    require(bool(sst_syncs), "capture trace has no successful file sync for the orphan SST")
    last_sync = sst_syncs[-1]
    require(
        not any(
            event.get("type") in {"write", "pwrite"} and event.get("path") == pending_manifest
            for event in events[last_sync + 1 : boundary_index + 1]
        ),
        "capture trace contains a MANIFEST write after the orphan SST sync",
    )
    return {
        "boundary_event_id": boundary,
        "pending_manifest_path": pending_manifest,
        "orphan_sst_sync_event_id": events[last_sync].get("event_id"),
        "orphan_sst_sync_type": events[last_sync].get("type"),
        "events_through_boundary": len(events),
        "manifest_write_after_sst_sync": False,
    }


def validate_control_publication(
    events: list[dict[str, object]], sst_name: str, manifest_name: str
) -> dict[str, object]:
    syncs = [
        index
        for index, event in enumerate(events)
        if event.get("type") in {"fsync", "fdatasync"}
        and event.get("return_code") == 0
        and event.get("path") == sst_name
    ]
    require(bool(syncs), "control trace has no successful sync for the captured SST")
    manifest_writes = [
        index
        for index in range(syncs[-1] + 1, len(events))
        if events[index].get("type") in {"write", "pwrite"}
        and events[index].get("path") == manifest_name
    ]
    require(bool(manifest_writes), "control trace never publishes the captured SST")
    first_write = manifest_writes[0]
    unlinks = [
        index
        for index in range(first_write + 1, len(events))
        if events[index].get("type") == "unlink"
        and events[index].get("path") == sst_name
    ]
    return {
        "orphan_sst_sync_event_id": events[syncs[-1]].get("event_id"),
        "manifest_write_event_id": events[first_write].get("event_id"),
        "later_unlink_event_id": events[unlinks[0]].get("event_id") if unlinks else None,
        "referenced_before_any_later_unlink": True,
    }


def preload_environment(
    preload: Path,
    database: Path,
    trace: Path,
    *,
    ready: Path | None = None,
    release: Path | None = None,
) -> dict[str, str]:
    environment = os.environ.copy()
    environment["LD_PRELOAD"] = str(preload)
    environment["CROSSLAYER_TRACE"] = str(trace)
    environment["CROSSLAYER_DB_ROOT"] = str(database)
    for name in ("CROSSLAYER_PAUSE_MODE", "CROSSLAYER_PAUSE_READY", "CROSSLAYER_PAUSE_RELEASE"):
        environment.pop(name, None)
    if ready is not None:
        require(release is not None, "pause release path is required")
        environment["CROSSLAYER_PAUSE_MODE"] = "sst-sync-before-manifest-write"
        environment["CROSSLAYER_PAUSE_READY"] = str(ready)
        environment["CROSSLAYER_PAUSE_RELEASE"] = str(release)
    return environment


def wait_for_pause(process: subprocess.Popen[str], ready: Path, timeout: float = 30.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while not ready.is_file():
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(f"capture worker exited before pause ({process.returncode}): {stderr.strip()} {stdout.strip()}")
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired(process.args, timeout)
        time.sleep(0.01)
    record = json.loads(ready.read_text(encoding="utf-8"))
    require(isinstance(record, dict), "pause receipt is not an object")
    return record


def run_captured_orphan_compaction(
    worker: Path,
    preload: Path,
    raw: Path,
    output: Path,
    manifest_name: str,
    baseline_files: dict[str, bytes],
    baseline_tables: list[object],
    baseline_seqnos: tuple[int, ...],
    baseline_log_numbers: tuple[int, ...],
    baseline_batches: int,
) -> dict[str, object]:
    require(sys.platform.startswith("linux"), "syscall-captured control requires Linux")
    require(preload.is_file(), f"preload library does not exist: {preload}")
    capture_source = output / "capture-source-db"
    captured = output / "captured-prepublication-db"
    shutil.copytree(raw, capture_source)
    trace = output / "capture.trace.jsonl"
    ready = output / "capture.ready.json"
    release = output / "capture.release"
    environment = preload_environment(preload, capture_source, trace, ready=ready, release=release)
    process = subprocess.Popen(
        [str(worker), "populate-orphan-sst", str(capture_source)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=environment,
    )
    try:
        ready_record = wait_for_pause(process, ready)
        shutil.copytree(capture_source, captured)
    finally:
        if process.poll() is None:
            process.kill()
        stdout, stderr = process.communicate(timeout=10)
    capture_stdout_sha256 = write_transcript(output / "capture.stdout.jsonl", stdout)
    capture_stderr_sha256 = write_transcript(output / "capture.stderr.txt", stderr)
    require(not release.exists(), "capture control unexpectedly resumed the worker")
    require(process.returncode != 0, "capture worker was not terminated at the pause boundary")

    captured_manifest = file_manifest(captured)
    captured_files = {name: (captured / name).read_bytes() for name in captured_manifest}
    new_names = sorted(set(captured_manifest) - set(file_manifest(raw)))
    new_tables = [name for name in new_names if name.endswith((".ldb", ".sst"))]
    require(len(new_tables) == 1, "capture boundary did not contain exactly one new SST")
    sst_name = new_tables[0]
    require(captured_files.get("CURRENT") == baseline_files["CURRENT"], "capture changed CURRENT")
    require(captured_files.get(manifest_name) == baseline_files[manifest_name], "capture changed the selected MANIFEST")
    for name, data in baseline_files.items():
        if name.endswith((".ldb", ".sst")):
            require(captured_files.get(name) == data, f"capture changed a pre-existing SST: {name}")
    captured_manifest_state = _manifest_state(captured_files[manifest_name])
    require(
        [table.number for table in captured_manifest_state.tables] == [table.number for table in baseline_tables],
        "capture changed the active-table set",
    )
    require(
        all(f"{table.number:06d}.ldb" != sst_name for table in captured_manifest_state.tables),
        "captured SST is referenced by the selected MANIFEST",
    )
    structure = sst_structure(captured_files[sst_name])
    require(structure["data_entries"] >= 1, "captured SST is empty")
    require(structure["index_entries"] >= 1, "captured SST has no index entry")
    trace_events = load_trace(trace)
    trace_check = validate_capture_trace(trace_events, ready_record, sst_name)

    try:
        captured_replay = replay_leveldb_files(captured_files)
    except UnsupportedReplay as exc:
        raise RuntimeError(f"captured namespace is outside the replay subset: {exc}") from exc
    require(captured_replay.error is None, f"captured replay failed: {captured_replay.error}")
    require(captured_replay.state == EXPECTED_FINAL, "captured orphan SST changed replay state")
    require(captured_replay.seqnos == EXPECTED_SEQNOS, "captured replay sequence set differs")
    require(set(baseline_log_numbers).issubset(captured_replay.log_numbers), "capture lost a baseline WAL")
    require(captured_replay.complete_batches == baseline_batches, "capture WAL batch count differs")
    captured_pristine = output / "captured-pristine-db"
    shutil.copytree(captured, captured_pristine)
    require(file_manifest(captured_pristine) == captured_manifest, "pristine capture snapshot differs")
    captured_scans, captured_states = run_recovery_scans(worker, captured, output, "captured-scan")
    require(all(state == EXPECTED_FINAL for state in captured_states), "captured native recovery state differs")

    control_source = output / "capture-control-db"
    shutil.copytree(raw, control_source)
    control_trace = output / "capture-control.trace.jsonl"
    control_environment = preload_environment(preload, control_source, control_trace)
    control = subprocess.run(
        [str(worker), "populate-orphan-sst", str(control_source)],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        env=control_environment,
    )
    control_stdout_sha256 = write_transcript(output / "capture-control.stdout.jsonl", control.stdout)
    control_stderr_sha256 = write_transcript(output / "capture-control.stderr.txt", control.stderr)
    require(control.returncode == 0, f"capture control failed ({control.returncode}): {control.stderr.strip()}")
    validate_orphan_transcript(control.stdout, "capture control")
    control_manifest = file_manifest(control_source)
    control_files = {name: (control_source / name).read_bytes() for name in control_manifest}
    publication_check = validate_control_publication(
        load_trace(control_trace), sst_name, str(trace_check["pending_manifest_path"])
    )
    try:
        control_replay = replay_leveldb_files(control_files)
    except UnsupportedReplay as exc:
        raise RuntimeError(f"capture control is outside the replay subset: {exc}") from exc
    require(control_replay.error is None, f"capture control replay failed: {control_replay.error}")
    require(control_replay.state == EXPECTED_ORPHAN_FINAL, "capture control state differs")
    require({129, 131, 132}.issubset(control_replay.seqnos), "capture control lost a required final sequence")
    control_scans, control_states = run_recovery_scans(worker, control_source, output, "capture-control-scan")
    require(all(state == EXPECTED_ORPHAN_FINAL for state in control_states), "capture control recovery state differs")

    return {
        "status": "pass",
        "file": sst_name,
        "bytes": len(captured_files[sst_name]),
        "sha256": captured_manifest[sst_name]["sha256"],
        "structure": structure,
        "referenced_by_current_manifest": False,
        "current_unchanged": True,
        "selected_manifest_unchanged": True,
        "preexisting_ssts_unchanged": True,
        "pristine_snapshot": "captured-pristine-db",
        "file_manifest_before_recovery": captured_manifest,
        "trace_sha256": sha256(trace),
        "trace_check": trace_check,
        "pause_receipt": ready_record,
        "capture_stdout_sha256": capture_stdout_sha256,
        "capture_stderr_sha256": capture_stderr_sha256,
        "python_replay": captured_replay.to_dict(),
        "python_replay_matches_expected": True,
        "recovery_scans": captured_scans,
        "recovery_logical_state_stable": True,
        "unpaused_control": {
            "status": "pass",
            "manifest_referenced_sst": sst_name,
            "publication_trace_check": publication_check,
            "trace_sha256": sha256(control_trace),
            "stdout_sha256": control_stdout_sha256,
            "stderr_sha256": control_stderr_sha256,
            "python_replay": control_replay.to_dict(),
            "recovery_scans": control_scans,
            "recovery_logical_state_stable": True,
        },
        "evidence_origin": "syscall_captured_prepublication_namespace",
        "reachability": "process-crash-prefix-only",
        "physical_reachability": "not-established",
        "natural_defect_claimed": False,
    }


def run_probe(worker: Path, output: Path, preload: Path | None = None) -> dict[str, object]:
    worker = worker.resolve()
    output = output.resolve()
    if preload is not None:
        preload = preload.resolve()
        require(preload.is_file(), f"preload library does not exist: {preload}")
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
    scans, scan_states = run_recovery_scans(worker, recovery, output, "scan")
    require(all(state == EXPECTED_FINAL for state in scan_states), "baseline recovery state differs")

    orphan_source = output / "orphan-source-db"
    orphan_populated = run_worker(worker, "populate-orphan-sst", str(orphan_source))
    orphan_stdout_sha256 = write_transcript(output / "orphan-populate.stdout.jsonl", orphan_populated.stdout)
    orphan_stderr_sha256 = write_transcript(output / "orphan-populate.stderr.txt", orphan_populated.stderr)
    require(orphan_populated.returncode == 0, f"populate-orphan-sst failed ({orphan_populated.returncode}): {orphan_populated.stderr.strip()}")
    validate_orphan_transcript(orphan_populated.stdout, "populate-orphan-sst")
    orphan_tables = sorted(
        path for path in orphan_source.iterdir() if path.is_file() and not path.is_symlink() and path.suffix == ".ldb"
    )
    require(len(orphan_tables) == 1, "orphan SST source must contain exactly one table")
    orphan_table = orphan_tables[0].read_bytes()
    orphan_structure = sst_structure(orphan_table)
    require(orphan_structure["data_entries"] == 1, "orphan SST must contain exactly one data entry")
    require(orphan_structure["index_entries"] == 1, "orphan SST must contain exactly one index entry")

    prepublication = output / "prepublication-db"
    shutil.copytree(raw, prepublication)
    orphan_number = manifest.next_file_number + 1
    orphan_name = f"{orphan_number:06d}.ldb"
    require(orphan_name not in raw_manifest, "orphan SST filename collides with an existing file")
    (prepublication / orphan_name).write_bytes(orphan_table)
    prepublication_manifest = file_manifest(prepublication)
    prepublication_files = {name: (prepublication / name).read_bytes() for name in prepublication_manifest}
    require(prepublication_files["CURRENT"] == files["CURRENT"], "orphan control changed CURRENT")
    require(prepublication_files[manifest_name] == files[manifest_name], "orphan control changed the selected MANIFEST")
    require(all(f"{table.number:06d}.ldb" != orphan_name for table in manifest.tables), "orphan SST is active")
    try:
        orphan_replay = replay_leveldb_files(prepublication_files)
    except UnsupportedReplay as exc:
        raise RuntimeError(f"orphan SST control is outside the replay subset: {exc}") from exc
    require(orphan_replay.error is None, f"orphan SST replay failed: {orphan_replay.error}")
    require(orphan_replay.state == EXPECTED_FINAL, f"orphan SST changed replay state: {encode_state(orphan_replay.state)}")
    require(ORPHAN_KEY not in orphan_replay.state, "orphan SST was incorrectly promoted into replay state")
    require(orphan_replay.seqnos == replay.seqnos, "orphan SST changed replayed sequence numbers")
    require(orphan_replay.log_numbers == replay.log_numbers, "orphan SST changed replayed WAL numbers")
    require(orphan_replay.complete_batches == replay.complete_batches, "orphan SST changed replayed batch count")
    prepublication_pristine = output / "prepublication-pristine-db"
    shutil.copytree(prepublication, prepublication_pristine)
    require(file_manifest(prepublication_pristine) == prepublication_manifest, "pristine orphan snapshot differs")
    prepublication_scans, prepublication_states = run_recovery_scans(
        worker, prepublication, output, "prepublication-scan"
    )
    require(all(state == EXPECTED_FINAL for state in prepublication_states), "orphan SST changed engine recovery state")

    captured_control: dict[str, object]
    if preload is None:
        captured_control = {
            "status": "not-run",
            "reason": "--preload was not supplied",
            "physical_reachability": "not-established",
            "natural_defect_claimed": False,
        }
    else:
        captured_control = run_captured_orphan_compaction(
            worker,
            preload,
            raw,
            output,
            manifest_name,
            files,
            manifest.tables,
            replay.seqnos,
            replay.log_numbers,
            replay.complete_batches,
        )

    summary: dict[str, object] = {
        "schema": SCHEMA,
        "status": "pass",
        "pinned_leveldb": PINNED_LEVELDB,
        "worker_sha256": sha256(worker),
        "preload_sha256": sha256(preload) if preload is not None else None,
        "populate_stdout_sha256": populate_stdout_sha256,
        "populate_stderr_sha256": populate_stderr_sha256,
        "orphan_populate_stdout_sha256": orphan_stdout_sha256,
        "orphan_populate_stderr_sha256": orphan_stderr_sha256,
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
        "captured_prepublication_orphan_sst": captured_control,
        "prepublication_orphan_sst": {
            "status": "pass",
            "file": orphan_name,
            "file_number": orphan_number,
            "source_file": orphan_tables[0].name,
            "source_sha256": sha256(orphan_tables[0]),
            "bytes": len(orphan_table),
            "structure": orphan_structure,
            "key_hex": ORPHAN_KEY.hex(),
            "value_hex": ORPHAN_VALUE.hex(),
            "referenced_by_current_manifest": False,
            "pristine_snapshot": "prepublication-pristine-db",
            "file_manifest_before_recovery": prepublication_manifest,
            "python_replay": orphan_replay.to_dict(),
            "python_replay_matches_baseline": True,
            "recovery_scans": prepublication_scans,
            "recovery_logical_state_stable": True,
            "evidence_origin": "materialized_prepublication_namespace",
            "reachability": "unproven",
            "natural_defect_claimed": False,
        },
        "published_empty_snapshot_gate_changed": False,
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    try:
        summary = run_probe(args.worker, output, args.preload)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        summary = {"schema": SCHEMA, "status": "fail", "error": f"{type(exc).__name__}: {exc}"}
        if output.is_dir():
            (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
