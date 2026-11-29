from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import struct
import subprocess
import time
from typing import Any


LOG_MAGIC = 0x6A736677736872
LOG_FLUSH_FLAG = 1 << 0
LOG_FUA_FLAG = 1 << 1
LOG_DISCARD_FLAG = 1 << 2
LOG_MARK_FLAG = 1 << 3
LOG_METADATA_FLAG = 1 << 4
NAMESPACE_NAMES = {"CURRENT", "MANIFEST-000001", "MANIFEST-000002"}


@dataclass(frozen=True)
class LogEntry:
    index: int
    sector: int
    nr_sectors: int
    flags: int
    data_len: int
    payload: bytes
    log_offset: int

    def as_json(self) -> dict[str, object]:
        return {
            "index": self.index,
            "sector": self.sector,
            "nr_sectors": self.nr_sectors,
            "flags": self.flags,
            "data_len": self.data_len,
            "payload_bytes": len(self.payload),
            "payload_sha256": hashlib.sha256(self.payload).hexdigest(),
            "log_offset": self.log_offset,
            "mark": self.payload.decode("utf-8", errors="replace").rstrip("\x00")
            if self.flags & LOG_MARK_FLAG
            else None,
        }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def run(command: list[str], *, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if check and completed.returncode != 0:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {command}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed


def parse_log(data: bytes) -> tuple[int, list[LogEntry]]:
    if len(data) < 512:
        raise ValueError("log is shorter than the superblock sector")
    magic, version, nr_entries, sector_size = struct.unpack_from("<QQQI", data, 0)
    if magic != LOG_MAGIC:
        raise ValueError(f"bad dm-log-writes magic: {magic:#x}")
    if version != 1:
        raise ValueError(f"unsupported dm-log-writes version: {version}")
    if sector_size < 512 or sector_size > 65536 or sector_size & (sector_size - 1):
        raise ValueError(f"invalid sector size: {sector_size}")
    if nr_entries > 1_000_000:
        raise ValueError(f"unreasonable entry count: {nr_entries}")

    entries: list[LogEntry] = []
    offset = sector_size
    for index in range(nr_entries):
        if offset + 32 > len(data):
            raise ValueError(f"truncated entry header at index {index}")
        sector, nr_sectors, flags, data_len = struct.unpack_from("<QQQQ", data, offset)
        if nr_sectors and (flags & LOG_MARK_FLAG):
            raise ValueError(f"mark entry {index} has a sector payload")
        if flags & LOG_MARK_FLAG:
            if data_len > sector_size - 32:
                raise ValueError(f"mark entry {index} exceeds its header sector")
            payload_size = data_len
            payload_start = offset + 32
        elif flags & LOG_DISCARD_FLAG:
            payload_size = 0
            payload_start = offset + sector_size
        else:
            payload_size = nr_sectors * sector_size if nr_sectors else data_len
            payload_start = offset + sector_size
        payload_end = payload_start + payload_size
        next_offset = (
            offset + sector_size
            if flags & LOG_MARK_FLAG
            else (payload_end + sector_size - 1) // sector_size * sector_size
        )
        if next_offset > len(data):
            raise ValueError(f"truncated entry payload at index {index}")
        entries.append(
            LogEntry(
                index=index,
                sector=sector,
                nr_sectors=nr_sectors,
                flags=flags,
                data_len=data_len,
                payload=data[payload_start:payload_end],
                log_offset=offset,
            )
        )
        offset = next_offset
    return sector_size, entries


def apply_entry(image: bytearray, entry: LogEntry, sector_size: int) -> None:
    if sector_size < 512 or sector_size & (sector_size - 1):
        raise ValueError(f"invalid sector size: {sector_size}")
    if entry.flags & LOG_MARK_FLAG:
        return
    if entry.flags & LOG_DISCARD_FLAG:
        size = entry.nr_sectors * sector_size
        payload = b"\x00" * size
    else:
        payload = entry.payload
        size = len(payload)
        if entry.nr_sectors and size != entry.nr_sectors * sector_size:
            raise ValueError(f"entry {entry.index} payload length does not match sector count")
    if not size:
        return
    start = entry.sector * sector_size
    end = start + size
    if end > len(image):
        raise ValueError(f"entry {entry.index} writes outside image")
    image[start:end] = payload


def reconstruct_image(
    entries: list[LogEntry], image_size: int, sector_size: int, end: int | None = None
) -> bytearray:
    image = bytearray(image_size)
    for entry in entries if end is None else entries[:end]:
        apply_entry(image, entry, sector_size)
    return image


def namespace_via_debugfs(image: Path, scratch: Path) -> dict[str, Any]:
    before = file_sha256(image)
    listing = run(["debugfs", "-c", "-R", "ls -p /db", str(image)], check=False)
    names: set[str] = set()
    for line in listing.stdout.splitlines():
        if not line.startswith("/"):
            continue
        fields = line.split("/")
        if len(fields) >= 7:
            names.add(fields[5])
    current = run(["debugfs", "-c", "-R", "cat /db/CURRENT", str(image)], check=False)
    match = re.search(rb"MANIFEST-[0-9]{6}", current.stdout.encode("utf-8"))
    after = file_sha256(image)
    if before != after:
        raise RuntimeError("debugfs modified a crash image")
    state = {
        "current_exists": "CURRENT" in names,
        "current_target": match.group(0).decode() if match else None,
        "manifest1_exists": "MANIFEST-000001" in names,
        "manifest2_exists": "MANIFEST-000002" in names,
        "db_entries": sorted(names),
        "image_sha256": before,
        "debugfs_listing_returncode": listing.returncode,
        "debugfs_listing_stderr": listing.stderr,
        "debugfs_current_returncode": current.returncode,
        "debugfs_current_stderr": current.stderr,
    }
    state["classification"] = classify_namespace(state)
    scratch.write_text(listing.stdout + current.stdout, encoding="utf-8")
    return state


def classify_namespace(state: dict[str, Any]) -> str:
    target = state.get("current_target")
    manifest1 = bool(state.get("manifest1_exists"))
    manifest2 = bool(state.get("manifest2_exists"))
    current = bool(state.get("current_exists"))
    if current and target == "MANIFEST-000001" and manifest1 and manifest2:
        return "baseline"
    if current and target == "MANIFEST-000002" and manifest1 and manifest2:
        return "second_rename_only"
    if current and target == "MANIFEST-000001" and not manifest1 and manifest2:
        return "unlink_only_target"
    if current and target == "MANIFEST-000002" and not manifest1 and manifest2:
        return "second_rename_and_unlink"
    return "other"


def wait_marker(
    process: subprocess.Popen[bytes], marker: str, timeout: float, pending: bytearray
) -> str:
    assert process.stdout is not None
    descriptor = process.stdout.fileno()
    deadline = time.monotonic() + timeout
    observed: list[str] = []
    while time.monotonic() < deadline:
        newline = pending.find(b"\n")
        if newline >= 0:
            raw = bytes(pending[:newline + 1])
            del pending[: newline + 1]
            line = raw.decode("utf-8", errors="replace")
            observed.append(line)
            if line.strip() == marker:
                return "".join(observed)
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        ready, _, _ = select.select([descriptor], [], [], remaining)
        if not ready:
            break
        chunk = os.read(descriptor, 4096)
        if not chunk:
            break
        pending.extend(chunk)
    raise TimeoutError(f"did not observe {marker}; output={''.join(observed)[-4000:]}")


def wait_log_settled(path: Path, stable_seconds: float, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_count = -1
    stable_since = time.monotonic()
    while time.monotonic() < deadline:
        with path.open("rb") as handle:
            count = struct.unpack_from("<Q", handle.read(24), 16)[0]
        now = time.monotonic()
        if count != last_count:
            last_count = count
            stable_since = now
        if now - stable_since >= stable_seconds:
            return {"final_nr_entries": count, "stable_seconds": stable_seconds}
        time.sleep(min(0.1, stable_seconds))
    raise TimeoutError(f"dm-log-writes entry count did not settle at {last_count}")


def namespace_via_mount(mountpoint: Path) -> dict[str, Any]:
    root = mountpoint / "db"
    names = sorted(path.name for path in root.iterdir()) if root.is_dir() else []
    current_path = root / "CURRENT"
    target = None
    if current_path.is_file():
        match = re.search(r"MANIFEST-[0-9]{6}", current_path.read_text(errors="replace"))
        target = match.group(0) if match else None
    state = {
        "current_exists": current_path.is_file(),
        "current_target": target,
        "manifest1_exists": "MANIFEST-000001" in names,
        "manifest2_exists": "MANIFEST-000002" in names,
        "db_entries": names,
    }
    state["classification"] = classify_namespace(state)
    return state


def namespace_fingerprint(state: dict[str, Any]) -> str:
    fields = {
        key: state[key]
        for key in (
            "current_exists",
            "current_target",
            "manifest1_exists",
            "manifest2_exists",
            "db_entries",
        )
    }
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode("utf-8")).hexdigest()


def recover_journal_copy(source: Path, destination: Path, scratch: Path) -> dict[str, Any]:
    shutil.copy2(source, destination)
    result: dict[str, Any] = {
        "image_sha256_before_recovery": file_sha256(destination),
        "tool": "e2fsck -fy -E journal_only",
    }
    recovered = run(["e2fsck", "-fy", "-E", "journal_only", str(destination)], check=False)
    result.update(
        {
            "returncode": recovered.returncode,
            "stdout": recovered.stdout,
            "stderr": recovered.stderr,
            "image_sha256_after_recovery": file_sha256(destination),
        }
    )
    scratch.write_text(recovered.stdout + recovered.stderr, encoding="utf-8")
    if recovered.returncode not in (0, 1):
        raise RuntimeError(f"journal recovery failed: {result}")
    result["namespace"] = namespace_via_debugfs(destination, scratch.with_suffix(".debugfs.txt"))
    result["namespace_sha256"] = namespace_fingerprint(result["namespace"])
    return result


def recover_snapshot(source: Path, destination: Path, scratch: Path) -> dict[str, Any]:
    shutil.copy2(source, destination)
    mountpoint = destination.with_suffix(".mount")
    mountpoint.mkdir()
    loop = ""
    mounted = False
    result: dict[str, Any] = {"image_sha256_before_mount": file_sha256(destination)}
    try:
        loop = run(["losetup", "--find", "--show", str(destination)]).stdout.strip()
        mounted_result = run(["mount", loop, str(mountpoint)], check=False)
        result["mount_returncode"] = mounted_result.returncode
        result["mount_stderr"] = mounted_result.stderr
        if mounted_result.returncode == 0:
            mounted = True
            result["namespace"] = namespace_via_mount(mountpoint)
        else:
            result["namespace"] = None
    finally:
        if mounted:
            unmounted = run(["umount", str(mountpoint)], check=False)
            result["umount_returncode"] = unmounted.returncode
            result["umount_stderr"] = unmounted.stderr
        if loop:
            detached = run(["losetup", "--detach", loop], check=False)
            result["loop_detach_returncode"] = detached.returncode
            result["loop_detach_stderr"] = detached.stderr
    result["image_sha256_after_mount"] = file_sha256(destination)
    scratch.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def write_manifest(root: Path) -> None:
    files = []
    for path in sorted(item for item in root.rglob("*") if item.is_file() and item.name != "SHA256SUMS"):
        files.append((path.relative_to(root).as_posix(), file_sha256(path), path.stat().st_size))
    content = "".join(f"{digest}  {name}  {size}\n" for name, digest, size in files)
    (root / "SHA256SUMS").write_text(content, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--size-mib", type=int, default=64)
    parser.add_argument("--max-target-prefixes", type=int, default=4096)
    parser.add_argument("--settle-seconds", type=float, default=3.0)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root; the experiment uses loop devices and device mapper")
    if args.size_mib < 16:
        parser.error("--size-mib must be at least 16")
    if args.max_target_prefixes < 1:
        parser.error("--max-target-prefixes must be positive")
    if args.settle_seconds <= 0:
        parser.error("--settle-seconds must be positive")
    for command in ("losetup", "dmsetup", "mkfs.ext4", "e2fsck", "mount", "umount", "debugfs"):
        if shutil.which(command) is None:
            parser.error(f"required command not found: {command}")
    if not args.worker.is_file():
        parser.error(f"worker not found: {args.worker}")

    output = args.output.resolve()
    if output.exists() and any(output.iterdir()):
        parser.error("output directory must be absent or empty")
    snapshots = output / "snapshots"
    logs = output / "logs"
    snapshots.mkdir(parents=True)
    logs.mkdir()
    image = output / "data.img"
    log_image = output / "log.img"
    with image.open("wb") as handle:
        handle.truncate(args.size_mib * 1024 * 1024)
    with log_image.open("wb") as handle:
        handle.truncate(args.size_mib * 1024 * 1024)

    name = f"qwen-new-ns-{os.getpid()}"
    data_loop = ""
    log_loop = ""
    mapped = Path("/dev/mapper") / name
    mountpoint = output / "work-mount"
    mountpoint.mkdir()
    worker: subprocess.Popen[str] | None = None
    mounted = False
    baseline_index: int | None = None
    unlink_index: int | None = None
    settle_result: dict[str, Any] = {}
    markers: list[dict[str, object]] = []
    pending_stdout = bytearray()
    try:
        data_loop = run(["losetup", "--find", "--show", str(image)]).stdout.strip()
        log_loop = run(["losetup", "--find", "--show", str(log_image)]).stdout.strip()
        sectors = image.stat().st_size // 512
        table = f"0 {sectors} log-writes {data_loop} {log_loop}"
        run(["dmsetup", "create", name, "--table", table])
        run(["mkfs.ext4", "-F", "-q", str(mapped)])
        run(["mount", str(mapped), str(mountpoint)])
        mounted = True
        with (logs / "worker.stderr").open("wb") as error_handle:
            worker = subprocess.Popen(
                [str(args.worker.resolve()), str(mountpoint / "db")],
                bufsize=0,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=error_handle,
            )
            assert worker.stdin is not None
            baseline_output = wait_marker(worker, "BASELINE_READY", args.timeout, pending_stdout)
            markers.append({"marker": "BASELINE_READY", "output": baseline_output})
            run(["dmsetup", "message", name, "0", "mark", "baseline"])
            worker.stdin.write(b"continue\n")
            worker.stdin.flush()
            second_output = wait_marker(worker, "SECOND_RENAME_RETURNED", args.timeout, pending_stdout)
            markers.append({"marker": "SECOND_RENAME_RETURNED", "output": second_output})
            run(["dmsetup", "message", name, "0", "mark", "second-rename-issued"])
            worker.stdin.write(b"continue\n")
            worker.stdin.flush()
            unlink_output = wait_marker(worker, "UNLINK_RETURNED", args.timeout, pending_stdout)
            markers.append({"marker": "UNLINK_RETURNED", "output": unlink_output})
            run(["dmsetup", "message", name, "0", "mark", "unlink-issued"])
            run(["sync"])
            settle_result = wait_log_settled(log_image, args.settle_seconds, args.timeout)
            run(["dmsetup", "message", name, "0", "mark", "unlink-settled"])
            worker.stdin.write(b"continue\n")
            worker.stdin.flush()
            crash_output = wait_marker(worker, "CRASH_READY", args.timeout, pending_stdout)
            markers.append({"marker": "CRASH_READY", "output": crash_output})
            worker.kill()
            worker.wait(timeout=10)
            worker = None
        run(["sync"])
        unmount_result = run(["umount", str(mountpoint)], check=False)
        if unmount_result.returncode != 0:
            raise RuntimeError(f"unmount failed: {unmount_result.stderr}")
        mounted = False
    finally:
        if worker is not None:
            worker.kill()
            worker.wait(timeout=10)
        if mounted:
            run(["umount", str(mountpoint)], check=False)
        run(["dmsetup", "remove", name], check=False)
        for loop in (log_loop, data_loop):
            if loop:
                run(["losetup", "--detach", loop], check=False)

    sector_size, entries = parse_log(log_image.read_bytes())
    marks = {entry.payload.decode("utf-8", errors="replace").rstrip("\x00"): entry.index for entry in entries if entry.flags & LOG_MARK_FLAG}
    for required in ("baseline", "second-rename-issued", "unlink-issued", "unlink-settled"):
        if required not in marks:
            raise RuntimeError(f"missing dm-log-writes mark: {required}; marks={marks}")
    baseline_index = marks["baseline"]
    unlink_index = marks["unlink-settled"]
    if not marks["baseline"] < marks["second-rename-issued"] < marks["unlink-issued"] < marks["unlink-settled"]:
        raise RuntimeError(f"dm-log-writes marks are out of order: {marks}")
    target_entries = entries[baseline_index + 1 : unlink_index + 1]
    write_entries = [entry for entry in target_entries if not entry.flags & LOG_MARK_FLAG and (entry.nr_sectors or entry.payload)]
    if len(write_entries) > args.max_target_prefixes:
        raise RuntimeError(
            f"target prefix bound exceeded: {len(write_entries)} > {args.max_target_prefixes}"
        )

    if reconstruct_image(entries, image.stat().st_size, sector_size) != image.read_bytes():
        raise RuntimeError("full dm-log-writes replay does not reproduce the final data image")
    baseline = reconstruct_image(entries, image.stat().st_size, sector_size, baseline_index)
    baseline_path = snapshots / "baseline.img"
    baseline_path.write_bytes(baseline)
    baseline_state = namespace_via_debugfs(baseline_path, logs / "baseline-debugfs.txt")
    baseline_recovery = recover_journal_copy(
        baseline_path,
        snapshots / "baseline-recovered.img",
        logs / "baseline-recovery.txt",
    )
    baseline_state["recovery"] = baseline_recovery
    if baseline_recovery["namespace"]["classification"] != "baseline":
        raise RuntimeError(f"baseline mark does not contain the expected namespace after recovery: {baseline_state}")

    running = bytearray(baseline)
    states: list[dict[str, Any]] = []
    seen: set[str] = set()
    prefix_records: list[dict[str, object]] = []
    previous_classification = baseline_recovery["namespace"]["classification"]
    candidate = snapshots / "current-prefix.img"
    recovered_candidate = snapshots / "current-prefix-recovered.img"
    for entry in target_entries:
        apply_entry(running, entry, sector_size)
        if entry.flags & LOG_MARK_FLAG or not (entry.nr_sectors or entry.payload):
            continue
        candidate.write_bytes(running)
        state = namespace_via_debugfs(candidate, logs / f"prefix-{entry.index}-debugfs.txt")
        recovery = recover_journal_copy(
            candidate,
            recovered_candidate,
            logs / f"prefix-{entry.index}-recovery.txt",
        )
        classification = recovery["namespace"]["classification"]
        prefix_records.append(
            {
                "entry_index": entry.index,
                "sector": entry.sector,
                "flags": entry.flags,
                "raw_classification": state["classification"],
                "classification": classification,
                "image_sha256": state["image_sha256"],
                "recovered_image_sha256": recovery["image_sha256_after_recovery"],
                "recovered_namespace_sha256": recovery["namespace_sha256"],
            }
        )
        if classification != previous_classification:
            state["first_entry_index"] = entry.index
            state["raw_classification"] = state["classification"]
            state["classification"] = classification
            state["snapshot"] = f"state-{len(states) + 1}-{classification}.img"
            state["recovered_snapshot"] = f"state-{len(states) + 1}-{classification}-recovered.img"
            state["recovery"] = recovery
            shutil.copy2(candidate, snapshots / state["snapshot"])
            shutil.copy2(recovered_candidate, snapshots / state["recovered_snapshot"])
            states.append(state)
            seen.add(classification)
            previous_classification = classification

    if len(prefix_records) != len(write_entries):
        raise RuntimeError(f"prefix coverage mismatch: {len(prefix_records)} != {len(write_entries)}")
    observed_target = any(record["classification"] == "unlink_only_target" for record in prefix_records)
    if observed_target != ("unlink_only_target" in seen):
        raise RuntimeError("target status disagrees with preserved namespace states")
    for index, state in enumerate(states, 1):
        preserved = snapshots / state["snapshot"]
        state["recovery"] = recover_snapshot(
            preserved,
            snapshots / f"state-{index}-recovered.img",
            logs / f"state-{index}-recovery.json",
        )

    summary = {
        "schema": "crosslayer-namespace-prefix-reachability-v2",
        "status": "target_reached" if "unlink_only_target" in seen else "target_not_reached_in_bounded_prefixes",
        "target": {
            "current_exists": True,
            "current_target": "MANIFEST-000001",
            "manifest1_exists": False,
            "manifest2_exists": True,
            "classification": "unlink_only_target",
        },
        "target_reached": "unlink_only_target" in seen,
        "environment": {
            "platform": platform.platform(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "sector_size": sector_size,
            "image_size_bytes": image.stat().st_size,
            "filesystem": "ext4",
            "namespace_recovery": "e2fsck -fy -E journal_only on a copy, followed by read-only debugfs -c",
        },
        "dm_log_writes": {
            "magic": hex(LOG_MAGIC),
            "entries": len(entries),
            "marks": marks,
            "baseline_index": baseline_index,
            "unlink_issued_index": marks["unlink-issued"],
            "unlink_settled_index": marks["unlink-settled"],
            "settle_observation": settle_result,
            "target_entries": len(target_entries),
            "target_write_entries": len(write_entries),
            "prefix_bound": args.max_target_prefixes,
            "all_target_write_prefixes_enumerated": True,
            "entries_json": [entry.as_json() for entry in entries],
        },
        "markers": markers,
        "baseline": baseline_state,
        "observed_states": states,
        "prefix_records": prefix_records,
        "evidence_scope": (
            "Exhaustive in-order sector-write prefixes between a durable first-rename baseline "
            "and a bounded stable point after the unlink-issued mark on ext4. Each raw prefix "
            "is copied and processed with e2fsck -fy -E journal_only before read-only namespace inspection; "
            "raw and recovered images are preserved separately. Entry-count stability is an "
            "observation bound, not a transaction barrier. This is not an exhaustive "
            "device-reordering proof, a physical power-loss measurement, or a LevelDB recovery result."
        ),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_manifest(output)
    print(json.dumps({"summary": str(output / "summary.json"), "status": summary["status"], "states": [state["classification"] for state in states]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
