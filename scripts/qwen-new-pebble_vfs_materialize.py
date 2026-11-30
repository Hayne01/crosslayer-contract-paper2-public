from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any


class MaterializationError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise MaterializationError(message)


def canonical_namespace(files: dict[str, bytes], directories: set[str]) -> str:
    entries = [("d:" + name, "") for name in sorted(directories)]
    entries.extend(
        ("f:" + name, hashlib.sha256(payload).hexdigest())
        for name, payload in sorted(files.items())
    )
    encoded = json.dumps(entries, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def materialize(
    trace: dict[str, Any], cut: int, output: Path
) -> dict[str, Any]:
    require(trace.get("schema") == "crosslayer-pebble-vfs-trace-v1", "unsupported trace schema")
    events = trace.get("events")
    require(isinstance(events, list), "events must be a list")
    require(0 <= cut <= len(events), "cut is outside the trace")
    root = Path(trace["root"]).resolve(strict=False)
    output = output.resolve(strict=False)
    require(output != root and root not in output.parents, "output must be outside the workload root")
    if output.exists():
        require(output.is_dir() and not any(output.iterdir()), "output directory must be empty")

    files: dict[str, bytes] = {}
    directories: set[str] = set()
    handles: dict[int, dict[str, Any]] = {}
    renamed_handles: set[int] = set()

    def relative(name: str) -> str:
        path = Path(name)
        resolved = path.resolve(strict=False) if path.is_absolute() else (root / path).resolve(strict=False)
        try:
            result = resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise MaterializationError(f"path escapes workload root: {name}") from exc
        return result

    def add_parents(name: str) -> None:
        parent = PurePosixPath(name).parent
        while parent != PurePosixPath("."):
            directories.add(parent.as_posix())
            parent = parent.parent

    for index, event in enumerate(events[:cut], start=1):
        require(event.get("seq") == index, f"event sequence mismatch at cut {cut}, index {index}")
        operation = event.get("op")
        error = event.get("error", "")
        name = relative(event["path"]) if event.get("path") else ""
        old_name = relative(event["old_path"]) if event.get("old_path") else ""
        handle = event.get("handle")

        if operation == "remove" and error and event.get("error_kind") == "not_exist" and name not in files:
            continue
        if operation in {"create", "mkdir_all", "lock", "rename", "remove", "link", "remove_all", "reuse_for_write"}:
            require(not error, f"failed mutation is not safely materializable: {operation}: {error}")

        if operation == "create":
            require(name not in files and name not in directories, f"create over existing path: {name}")
            add_parents(name)
            files[name] = b""
            if handle is not None:
                require(isinstance(handle, int) and handle > 0 and handle not in handles, f"invalid create handle: {handle}")
                handles[handle] = {"path": name, "directory": False, "offset": 0}
        elif operation == "mkdir_all":
            add_parents(name)
            require(name not in files, f"mkdir over file: {name}")
            directories.add(name)
        elif operation == "lock":
            require(name not in directories, f"lock over directory: {name}")
            require(name not in files or files[name] == b"", f"lock over nonempty file: {name}")
            add_parents(name)
            files[name] = b""
        elif operation in {"open", "open_dir"}:
            if error:
                require(handle is None, f"failed open returned a handle: {operation}")
                continue
            require(isinstance(handle, int) and handle > 0, f"invalid handle for {operation}")
            require(handle not in handles, f"handle reused while open: {handle}")
            require(name in directories if operation == "open_dir" else name in files, f"open of missing path: {name}")
            handles[handle] = {"path": name, "directory": operation == "open_dir", "offset": 0}
        elif operation == "write":
            require(isinstance(handle, int) and handle in handles, "write on unknown handle")
            state = handles[handle]
            require(not state["directory"], "directory write is unsupported")
            require(handle not in renamed_handles, "write after rename is ambiguous")
            require(not event.get("invalid_write_count"), "invalid write count")
            require(name == state["path"], "write path differs from open handle")
            offered = event.get("offered_bytes")
            written = event.get("written_bytes")
            require(isinstance(offered, int) and isinstance(written, int), "missing write counts")
            require(0 <= written <= offered, "write count outside offered buffer")
            try:
                prefix = bytes.fromhex(event.get("prefix_hex", ""))
            except ValueError as exc:
                raise MaterializationError("invalid write prefix encoding") from exc
            require(len(prefix) == written, "write prefix length differs from returned count")
            current = files[name]
            offset = state["offset"]
            require(offset <= len(current), "sparse or post-rename write offset is unsupported")
            files[name] = current[:offset] + prefix + current[offset + written :]
            state["offset"] = offset + written
        elif operation == "rename":
            require(old_name in files, f"rename of missing file: {old_name}")
            require(name not in directories, f"rename over directory: {name}")
            add_parents(name)
            files[name] = files.pop(old_name)
            for open_handle, state in handles.items():
                if state["path"] in {old_name, name}:
                    renamed_handles.add(open_handle)
        elif operation == "remove":
            require(name in files, f"remove of missing file: {name}")
            del files[name]
        elif operation in {"sync", "close", "list"}:
            pass
        elif operation in {"link", "remove_all", "reuse_for_write"}:
            raise MaterializationError(f"unsupported namespace operation: {operation}")
        else:
            raise MaterializationError(f"unsupported operation: {operation}")

        if operation == "close":
            require(isinstance(handle, int) and handle in handles, "close of unknown handle")
            require(not error, f"failed close returned a handle: {error}")
            del handles[handle]

    output.mkdir(parents=True, exist_ok=True)
    for name in sorted(directories):
        (output / name).mkdir(parents=True, exist_ok=True)
    for name, payload in sorted(files.items()):
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    manifest = [
        {"path": name, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        for name, payload in sorted(files.items())
    ]
    return {
        "schema": "crosslayer-pebble-vfs-materialization-v1",
        "status": "materialized",
        "cut": cut,
        "events_applied": cut,
        "events_total": len(events),
        "workload_root": str(root),
        "namespace_sha256": canonical_namespace(files, directories),
        "files": manifest,
        "scope": "Deterministic file-content materialization of a completion-order prefix; sync and list are observational, and no physical reachability is implied.",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--cut", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    trace = json.loads(args.trace.read_text(encoding="utf-8"))
    try:
        report = materialize(trace, args.cut, args.output)
    except MaterializationError as exc:
        report = {
            "schema": "crosslayer-pebble-vfs-materialization-v1",
            "status": "not_materializable",
            "cut": args.cut,
            "error": str(exc),
        }
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report))
        return 2
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cut": args.cut, "namespace_sha256": report["namespace_sha256"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
