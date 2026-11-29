from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Mapping

from .events import DurabilityVector, Event, EventType, Trace


@dataclass(frozen=True)
class CrashManifest:
    files: Mapping[str, str]
    event_count: int
    persisted_write_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "files": dict(self.files),
            "event_count": self.event_count,
            "persisted_write_bytes": self.persisted_write_bytes,
        }


def _safe_path(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"path escapes output directory: {relative}") from exc
    return candidate


def _load_snapshot(snapshot: Path) -> dict[str, bytearray]:
    files: dict[str, bytearray] = {}
    for path in snapshot.rglob("*"):
        if path.is_file():
            relative = path.relative_to(snapshot).as_posix()
            files[relative] = bytearray(path.read_bytes())
    return files


def synced_write_ids(trace: Trace) -> set[str]:
    synced: set[str] = set()
    pending_by_fd: dict[int, set[str]] = {}
    writes_by_id = {event.event_id: event for event in trace.writes()}
    for event in trace.events:
        if event.return_code != 0:
            continue
        if event.type == EventType.OPEN:
            if event.fd is not None:
                pending_by_fd[event.fd] = set()
        elif event.type in {EventType.WRITE, EventType.PWRITE}:
            if event.fd is not None:
                pending_by_fd.setdefault(event.fd, set()).add(event.event_id)
        elif event.type in {EventType.FSYC, EventType.FDATASYNC}:
            if event.fd is not None:
                synced.update(pending_by_fd.get(event.fd, set()))
                pending_by_fd[event.fd] = set()
        elif event.type == EventType.CLOSE:
            if event.fd is not None:
                pending_by_fd.pop(event.fd, None)
    if any(event_id not in writes_by_id for event_id in synced):
        raise AssertionError("internal error: unknown synced write")
    return synced


def _apply_write(files: dict[str, bytearray], event: Event, persisted: int) -> int:
    if not event.path:
        raise ValueError(f"write {event.event_id} has no path")
    # A successful write establishes the file even when none of its data persists.
    target = files.setdefault(event.path, bytearray())
    if persisted == 0:
        return 0
    offset = event.offset if event.offset is not None else len(target)
    if offset > len(target):
        target.extend(b"\x00" * (offset - len(target)))
    end = offset + persisted
    if end > len(target):
        target.extend(b"\x00" * (end - len(target)))
    target[offset:end] = event.data[:persisted]
    return persisted


def _render(snapshot_files: Mapping[str, bytearray], trace: Trace, durability: DurabilityVector, honor_syncs: bool) -> tuple[dict[str, bytearray], int]:
    files = {name: bytearray(data) for name, data in snapshot_files.items()}
    synced = synced_write_ids(trace) if honor_syncs else set()
    persisted_bytes = 0
    for event in trace.events:
        if event.return_code != 0:
            continue
        if event.type in {EventType.WRITE, EventType.PWRITE}:
            persisted_bytes += _apply_write(files, event, durability.prefix_for(event, event.event_id in synced))
        elif event.type == EventType.RENAME:
            if durability.namespace_persisted(event):
                old_path = event.path
                new_path = str(event.metadata["new_path"])
                if old_path not in files:
                    raise ValueError(f"rename source does not exist: {old_path}")
                files[new_path] = files.pop(old_path)
        elif event.type == EventType.UNLINK:
            if durability.namespace_persisted(event):
                files.pop(event.path or "", None)
        elif event.type == EventType.TRUNCATE:
            if durability.metadata_persisted(event):
                if not event.path or event.length is None:
                    raise ValueError("truncate requires path and length")
                target = files.setdefault(event.path, bytearray())
                if event.length <= len(target):
                    del target[event.length:]
                else:
                    target.extend(b"\x00" * (event.length - len(target)))
    return files, persisted_bytes


def render_crash_files(snapshot_dir: str | Path, trace: Trace, durability: DurabilityVector, *, honor_syncs: bool = True) -> tuple[dict[str, bytes], int]:
    durability.validate(trace)
    snapshot = Path(snapshot_dir)
    if not snapshot.is_dir():
        raise ValueError(f"snapshot directory does not exist: {snapshot}")
    files, persisted_bytes = _render(_load_snapshot(snapshot), trace, durability, honor_syncs)
    return {name: bytes(data) for name, data in files.items()}, persisted_bytes


def materialize_crash_image(snapshot_dir: str | Path, trace: Trace, durability: DurabilityVector, output_dir: str | Path, *, honor_syncs: bool = True) -> CrashManifest:
    output = Path(output_dir)
    if output.exists():
        if not output.is_dir() or any(output.iterdir()):
            raise FileExistsError(f"output directory must be absent or empty: {output}")
    else:
        output.mkdir(parents=True)
    files, persisted_bytes = render_crash_files(snapshot_dir, trace, durability, honor_syncs=honor_syncs)
    hashes: dict[str, str] = {}
    for relative, data in sorted(files.items()):
        destination = _safe_path(output, relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        hashes[relative] = hashlib.sha256(data).hexdigest()
    return CrashManifest(files=hashes, event_count=len(trace.events), persisted_write_bytes=persisted_bytes)
