from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PROBE_FILES = (
    "native/qwen-new-pebble-options-probe_test.go",
    "native/qwen-new-pebble-vfs_test.go",
    "native/qwen-new-pebble-vfs-probe_test.go",
)
SUPPORT_FILES = (
    "scripts/qwen-new-pebble_vfs_materialize.py",
    "scripts/qwen-new-pebble_vfs_recovery.py",
    "scripts/qwen-new-pebble_vfs_run.py",
)


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(source: Path, *arguments: str, env: dict[str, str] | None = None) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(source), *arguments],
        capture_output=True,
        check=False,
        env=env,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.decode("utf-8", errors="replace").strip())
    return completed.stdout


def worktree_tree(source: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="qwen-new-pebble-index-") as directory:
        env = dict(os.environ)
        env["GIT_INDEX_FILE"] = str(Path(directory) / "index")
        git(source, "-c", "core.autocrlf=false", "read-tree", "--empty", env=env)
        git(source, "-c", "core.autocrlf=false", "add", "-A", env=env)
        return git(source, "write-tree", env=env).decode().strip()


def allowed_tree_mode_differences(source: Path, expected: str, actual: str) -> list[str]:
    if expected == actual:
        return []
    raw = git(
        source,
        "diff",
        "--no-ext-diff",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        expected,
        actual,
    ).decode("utf-8", errors="surrogateescape")
    differences = []
    for line in raw.splitlines():
        metadata, separator, path = line.partition("\t")
        fields = metadata.lstrip(":").split()
        if not separator or len(fields) != 5:
            raise RuntimeError(f"unsupported source-tree difference: {line}")
        old_mode, new_mode, old_object, new_object, _ = fields
        if (
            {old_mode, new_mode} != {"100644", "100755"}
            or old_object != new_object
        ):
            raise RuntimeError(f"source tree content differs: {path}")
        differences.append(path)
    return differences


def verify_source(
    source: Path, expected_commit: str, expected_tree: str | None
) -> tuple[Path, dict[str, object]]:
    source = source.resolve(strict=True)
    open_go_sha256 = sha256((source / "open.go").read_bytes())
    if expected_tree is None:
        commit = git(source, "rev-parse", "HEAD").decode().strip()
        tree = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
        if commit != expected_commit:
            raise RuntimeError(f"source HEAD {commit} does not match expected {expected_commit}")
        if git(source, "status", "--porcelain"):
            raise RuntimeError(f"source worktree must be clean: {source}")
        commit_info = {
            "commit": commit,
            "commit_verification": "HEAD matched expected commit; worktree was clean",
        }
    else:
        tree = worktree_tree(source)
        tree = worktree_tree(source)
        try:
            git(source, "cat-file", "-e", f"{expected_tree}^{{tree}}")
        except RuntimeError as exc:
            raise RuntimeError(f"source tree {tree} does not match expected {expected_tree}: expected tree object is unavailable") from exc
        mode_differences = allowed_tree_mode_differences(source, expected_tree, tree)
        if mode_differences:
            commit_info = {
                "commit": expected_commit,
                "commit_verification": (
                    "commit object absent; expected tree object authenticated; "
                    "worktree content matches with executable-bit-only platform differences"
                ),
                "worktree_tree": tree,
                "executable_bit_only_differences": mode_differences,
            }
        else:
            commit_info = {
                "commit": expected_commit,
                "commit_verification": "commit object absent; extracted worktree tree matched exactly",
                "worktree_tree": tree,
            }
    return source, {
        "path": str(source),
        **commit_info,
        "tree": expected_tree if expected_tree is not None else tree,
        "open_go_sha256": open_go_sha256,
        "source_verified_before_probe": True,
        "injection_method": "Go build overlay; source files were not copied into the worktree",
    }


def run_command(
    command: list[str], *, env: dict[str, str], log_path: Path, cwd: Path
) -> None:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    log_path.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"command failed ({completed.returncode}); see {log_path}")


def select_cuts(events: list[dict[str, object]], requested: list[int] | None) -> list[int]:
    total = len(events)
    if requested is not None:
        cuts = sorted(set(requested))
        if any(cut < 0 or cut > total for cut in cuts):
            raise ValueError(f"cuts must be between 0 and {total}")
        return cuts
    cuts = {0, total}
    for event in events:
        path = Path(str(event.get("path", "")))
        if event.get("op") == "rename" and path.name in {"CURRENT", "OPTIONS-000003"}:
            sequence = event.get("seq")
            if isinstance(sequence, int):
                cuts.update({sequence - 1, sequence})
        if event.get("op") == "create" and path.suffix == ".sst":
            sequence = event.get("seq")
            if isinstance(sequence, int):
                cuts.update({sequence, sequence + 1})
    return sorted(cuts)


def validate_trace(trace: dict[str, object]) -> None:
    if trace.get("schema") != "crosslayer-pebble-vfs-trace-v1":
        raise ValueError("unsupported trace schema")
    events = trace.get("events")
    if not isinstance(events, list):
        raise ValueError("events must be a list")
    for sequence, event in enumerate(events, start=1):
        if not isinstance(event, dict) or event.get("seq") != sequence:
            raise ValueError(f"invalid event sequence at index {sequence}")


def add_bytes(archive: zipfile.ZipFile, name: str, payload: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def package(output: Path, files: dict[str, bytes], scope: str) -> dict[str, object]:
    manifest = {
        "schema": "crosslayer-pebble-vfs-archive-v1",
        "files": [
            {"path": name, "bytes": len(payload), "sha256": sha256(payload)}
            for name, payload in sorted(files.items())
        ],
        "scope": scope,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    with zipfile.ZipFile(output, "w") as archive:
        for name, payload in sorted(files.items()):
            add_bytes(archive, name, payload)
    with zipfile.ZipFile(output) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"archive CRC failure: {bad}")
        for entry in manifest["files"]:
            payload = archive.read(entry["path"])
            if len(payload) != entry["bytes"] or sha256(payload) != entry["sha256"]:
                raise RuntimeError(f"archive hash mismatch: {entry['path']}")
    payload = output.read_bytes()
    return {
        "output": str(output),
        "bytes": len(payload),
        "sha256": sha256(payload),
        "entries": len(files),
        "manifest_files": len(manifest["files"]),
        "zip_crc": "pass",
        "per_file_sha256": "pass",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--expected-tree")
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cuts", help="comma-separated prefix lengths; default selects named transitions")
    parser.add_argument("--goproxy", default="https://proxy.golang.org,direct")
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()

    output = args.output.resolve(strict=False)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise RuntimeError("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    logs = output / "logs"
    logs.mkdir()
    probe_dir = output / "probe"
    probe_dir.mkdir()
    for relative in PROBE_FILES:
        shutil_target = probe_dir / Path(relative).name
        shutil_target.write_bytes((ROOT / relative).read_bytes())
    for relative in SUPPORT_FILES:
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())

    source, source_info = verify_source(args.source, args.expected_commit, args.expected_tree)
    overlay = {
        "Replace": {
            str(source / Path(relative).name): str((probe_dir / Path(relative).name).resolve())
            for relative in PROBE_FILES
        }
    }
    overlay_path = output / "go-overlay.json"
    overlay_path.write_text(json.dumps(overlay, indent=2) + "\n", encoding="utf-8")
    go = args.go.resolve(strict=True)
    go_version = subprocess.run(
        [str(go), "version"], text=True, capture_output=True, check=True
    ).stdout.strip()
    env = dict(os.environ)
    env["GOPROXY"] = args.goproxy
    binary = output / "qwen-new-pebble-vfs.test"
    # Windows vet does not resolve overlay-only test files.
    run_command(
        [str(go), "test", "-vet=off", f"-overlay={overlay_path}", "-c", "-o", str(binary), "."],
        env=env,
        log_path=logs / "build.log",
        cwd=source,
    )

    workload_root = output / "workload"
    trace_path = output / "trace.json"
    result_path = output / "result.json"
    env.update(
        {
            "QWEN_NEW_PEBBLE_VFS_ROOT": str(workload_root),
            "QWEN_NEW_PEBBLE_VFS_TRACE": str(trace_path),
            "QWEN_NEW_PEBBLE_VFS_RESULT": str(result_path),
            "QWEN_NEW_PEBBLE_VFS_SCAN_ONLY": "0",
        }
    )
    run_command(
        [str(binary), "-test.run=^TestQwenNewPebbleVFSProbe$", "-test.count=1", "-test.v"],
        env=env,
        log_path=logs / "workload.log",
        cwd=output,
    )
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    validate_trace(trace)
    events = trace["events"]
    requested = None if args.cuts is None else [int(value) for value in args.cuts.split(",") if value]
    cuts = select_cuts(events, requested)
    materialize_module = load_module(
        "qwen_new_pebble_vfs_materialize", ROOT / "scripts/qwen-new-pebble_vfs_materialize.py"
    )
    recovery_module = load_module(
        "qwen_new_pebble_vfs_recovery", ROOT / "scripts/qwen-new-pebble_vfs_recovery.py"
    )
    original_recovery = recovery_module.compare_recovery(
        json.loads(result_path.read_text(encoding="utf-8"))
    )
    (output / "recovery.json").write_text(
        json.dumps(original_recovery, indent=2) + "\n", encoding="utf-8"
    )
    cut_reports = []
    for cut in cuts:
        cut_root = output / f"cut-{cut:04d}"
        cut_root.mkdir()
        materialization = materialize_module.materialize(trace, cut, cut_root / "image")
        (cut_root / "materialization.json").write_text(
            json.dumps(materialization, indent=2) + "\n", encoding="utf-8"
        )
        scan_env = dict(env)
        scan_env.update(
            {
                "QWEN_NEW_PEBBLE_VFS_ROOT": str(cut_root / "image"),
                "QWEN_NEW_PEBBLE_VFS_TRACE": str(cut_root / "scan-trace.json"),
                "QWEN_NEW_PEBBLE_VFS_RESULT": str(cut_root / "result.json"),
                "QWEN_NEW_PEBBLE_VFS_SCAN_ONLY": "1",
            }
        )
        run_command(
            [str(binary), "-test.run=^TestQwenNewPebbleVFSProbe$", "-test.count=1", "-test.v"],
            env=scan_env,
            log_path=cut_root / "scan.log",
            cwd=cut_root,
        )
        recovery = recovery_module.compare_recovery(
            json.loads((cut_root / "result.json").read_text(encoding="utf-8"))
        )
        (cut_root / "recovery.json").write_text(
            json.dumps(recovery, indent=2) + "\n", encoding="utf-8"
        )
        observations = json.loads((cut_root / "result.json").read_text(encoding="utf-8"))["observations"]
        cut_reports.append(
            {
                "cut": cut,
                "namespace_sha256": materialization["namespace_sha256"],
                "recovery_status": recovery["status"],
                "key_count": len(observations[0].get("values", {})),
            }
        )

    if args.expected_tree:
        tree_after = worktree_tree(source)
        mode_differences = allowed_tree_mode_differences(source, args.expected_tree, tree_after)
        if mode_differences != source_info.get("executable_bit_only_differences", []):
            raise RuntimeError("source tree changed during probe execution")
    else:
        tree_after = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
        if tree_after != source_info["tree"] or git(source, "status", "--porcelain"):
            raise RuntimeError("source tree changed during probe execution")
    source_info["source_verified_after_probe"] = True
    validation = (
        "source worktree content remained unchanged; trace was contiguous; selected prefixes materialized and completed two-restart scans"
        if args.expected_tree
        else "source worktree remained clean; trace was contiguous; selected prefixes materialized and completed two-restart scans"
    )
    summary = {
        "schema": "crosslayer-pebble-vfs-run-v1",
        "source": source_info,
        "go_version": go_version,
        "goproxy": args.goproxy,
        "events": len(events),
        "cuts": cut_reports,
        "original_recovery": original_recovery,
        "validation": validation,
        "scope": (
            "Completion-order prefix materialization and two-restart policy-stability observations "
            "from a real Pebble VFS workload. Sync/list operations are observational. This is not "
            "physical crash reachability, natural defect discovery, or CrossLayerCrash detector recall."
        ),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    archive_report = None
    if args.archive is not None:
        files: dict[str, bytes] = {}
        for path in sorted(output.rglob("*")):
            if path.is_file():
                files[f"run/{path.relative_to(output).as_posix()}"] = path.read_bytes()
        for relative in (*PROBE_FILES, *SUPPORT_FILES):
            files[relative] = (ROOT / relative).read_bytes()
        source_archive = git(
            source,
            "archive",
            "--format=zip",
            source_info["tree"] if args.expected_tree else "HEAD",
        )
        with zipfile.ZipFile(io.BytesIO(source_archive)) as source_zip:
            bad = source_zip.testzip()
            if bad is not None:
                raise RuntimeError(f"source archive CRC failure: {bad}")
        files["source.zip"] = source_archive
        archive_report = package(
            args.archive,
            files,
            "Real Pebble VFS completion-order prefixes and two-restart scans; no physical reachability or defect-discovery claim.",
        )
        (output / "archive.json").write_text(
            json.dumps(archive_report, indent=2) + "\n", encoding="utf-8"
        )
    print(json.dumps({"output": str(output), "events": len(events), "cuts": cuts, "archive": archive_report}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
