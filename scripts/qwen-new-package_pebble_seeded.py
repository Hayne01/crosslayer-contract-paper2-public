from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(source: Path, *arguments: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(source), *arguments],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.decode("utf-8", errors="replace").strip())
    return completed.stdout


def source_archive(source: Path, expected: dict[str, object]) -> tuple[bytes, dict[str, object]]:
    commit = git(source, "rev-parse", "HEAD").decode().strip()
    tree = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
    if commit != expected["commit"] or tree != expected["tree"]:
        raise RuntimeError(f"source identity differs from result metadata: {source}")
    if git(source, "status", "--porcelain"):
        raise RuntimeError(f"source worktree is not clean: {source}")
    payload = git(source, "archive", "--format=zip", "HEAD")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"source archive CRC failure: {bad}")
        entry_count = len(archive.namelist())
    return payload, {
        "commit": commit,
        "tree": tree,
        "open_go_sha256": sha256((source / "open.go").read_bytes()),
        "archive_bytes": len(payload),
        "archive_sha256": sha256(payload),
        "archive_entries": entry_count,
    }


def add_bytes(archive: zipfile.ZipFile, name: str, payload: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pre-source", type=Path, required=True)
    parser.add_argument("--post-source", type=Path, required=True)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--probe", type=Path, default=ROOT / "native" / "qwen-new-pebble-options-probe_test.go")
    parser.add_argument("--orchestrator", type=Path, default=ROOT / "scripts" / "qwen-new-pebble_seeded.py")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    result = json.loads(args.result.read_text(encoding="utf-8"))
    if result["schema"] != "crosslayer-pebble-seeded-fault-v3":
        raise RuntimeError("authenticated v3 result metadata is required")
    pre_archive, pre_info = source_archive(args.pre_source, result["sources"]["pre"])
    post_archive, post_info = source_archive(args.post_source, result["sources"]["post"])
    files: dict[str, bytes] = {
        "native/qwen-new-pebble-options-probe_test.go": args.probe.read_bytes(),
        "scripts/qwen-new-pebble_seeded.py": args.orchestrator.read_bytes(),
        "paper/figures/qwen-new-pebble-seeded.json": args.result.read_bytes(),
        "pre-source.zip": pre_archive,
        "post-source.zip": post_archive,
        "sources.json": (json.dumps({"pre": pre_info, "post": post_info}, indent=2) + "\n").encode(),
    }
    for path in sorted(args.run_root.rglob("*")):
        if path.is_file():
            files[f"run/{path.relative_to(args.run_root).as_posix()}"] = path.read_bytes()

    manifest = {
        "schema": "crosslayer-pebble-seeded-archive-v3",
        "files": [
            {"path": name, "bytes": len(payload), "sha256": sha256(payload)}
            for name, payload in sorted(files.items())
        ],
        "source_authentication": {
            "pre": pre_info,
            "post": post_info,
            "method": "Git HEAD and tree IDs were checked against result metadata immediately before git archive; worktrees were required to be clean.",
        },
        "scope": "Seeded VFS write-error control with authenticated source trees; not physical power loss or natural defect discovery.",
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w") as archive:
        for name, payload in sorted(files.items()):
            add_bytes(archive, name, payload)
    with zipfile.ZipFile(args.output) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"evidence archive CRC failure: {bad}")
        for entry in manifest["files"]:
            payload = archive.read(entry["path"])
            if len(payload) != entry["bytes"] or sha256(payload) != entry["sha256"]:
                raise RuntimeError(f"evidence archive hash mismatch: {entry['path']}")
    payload = args.output.read_bytes()
    print(json.dumps({
        "output": str(args.output),
        "bytes": len(payload),
        "sha256": sha256(payload),
        "entries": len(files),
        "manifest_files": len(manifest["files"]),
        "zip_crc": "pass",
        "per_file_sha256": "pass",
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
