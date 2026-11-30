from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import zipfile

from crosslayer_contract.filesystem import load_guarantee_configuration


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SCHEMA = "crosslayer-guarantee-evidence-archive-v1"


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


def authenticate_source_bundle(
    bundle: Path,
    source_root: Path,
) -> tuple[dict[str, object], bytes]:
    leveldb = source_root / "third_party" / "leveldb"
    revision = git(leveldb, "rev-parse", "HEAD").decode().strip()
    tree = git(leveldb, "rev-parse", "HEAD^{tree}").decode().strip()
    if git(leveldb, "status", "--porcelain"):
        raise RuntimeError("LevelDB source worktree is not clean")
    required = {
        "CMakeLists.txt",
        "pyproject.toml",
        "config/qwen-new-filesystem-guarantees.json",
        "scripts/qwen-new-audit_guarantees.py",
        "scripts/qwen-new-package_guarantee_evidence.py",
        "scripts/qwen-new-verify_guarantee_archive.py",
        "scripts/run_leveldb_probe.py",
        "scripts/qwen-new-verify_results.py",
        "src/crosslayer_contract/filesystem.py",
        "third_party/leveldb/db/filename.cc",
    }
    seen: set[str] = set()
    tree_hash = hashlib.sha256()
    file_count = 0
    with tarfile.open(bundle, "r:gz") as archive:
        for member in archive.getmembers():
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise RuntimeError(f"unsafe source bundle path: {member.name}")
            if member.isdir():
                continue
            if not member.isfile():
                raise RuntimeError(f"unsupported source bundle member: {member.name}")
            name = path.as_posix()
            source = source_root / name
            if not source.is_file():
                raise RuntimeError(f"source bundle file is absent locally: {name}")
            handle = archive.extractfile(member)
            if handle is None:
                raise RuntimeError(f"cannot read source bundle member: {name}")
            payload = handle.read()
            if payload != source.read_bytes():
                raise RuntimeError(f"source bundle differs from local source: {name}")
            seen.add(name)
            tree_hash.update(name.encode("utf-8") + b"\0" + sha256(payload).encode("ascii") + b"\n")
            file_count += 1
    missing = required - seen
    if missing:
        raise RuntimeError(f"source bundle is missing required files: {sorted(missing)}")
    payload = bundle.read_bytes()
    return {
        "leveldb_revision": revision,
        "leveldb_tree": tree,
        "leveldb_worktree_clean": True,
        "source_bundle_bytes": len(payload),
        "source_bundle_sha256": sha256(payload),
        "source_bundle_files": file_count,
        "source_tree_sha256": tree_hash.hexdigest(),
        "method": (
            "Every regular source-bundle member was byte-compared with the local source tree; "
            "links and special files were rejected. The bundled LevelDB worktree was clean at the recorded HEAD."
        ),
    }, payload


def load_json(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError(f"expected a JSON object: {path}")
    return payload


def validate_run(run: Path, config_path: Path, worker: Path, preload: Path) -> dict[str, object]:
    config = load_guarantee_configuration(config_path)
    summary = load_json(run / "summary.json")
    audit = load_json(run / "qwen-new-guarantee-audit.json")
    verification = load_json(run / "verification.json")
    if summary.get("guarantee_config") != config.to_dict():
        raise RuntimeError("summary guarantee configuration mismatch")
    if summary.get("worker_sha256") != sha256(worker.read_bytes()):
        raise RuntimeError("worker binary hash mismatch")
    if summary.get("preload_sha256") != sha256(preload.read_bytes()):
        raise RuntimeError("preload binary hash mismatch")
    results_path = run / "results.jsonl"
    rows = [json.loads(line) for line in results_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise RuntimeError("result file is empty")
    counts: Counter[str] = Counter()
    target_classifications: Counter[str] = Counter()
    for line_number, row in enumerate(rows, 1):
        if "evaluation_error" in row:
            raise RuntimeError(f"results.jsonl:{line_number}: evaluation error row")
        if row.get("guarantee_config") != config.to_dict():
            raise RuntimeError(f"results.jsonl:{line_number}: guarantee configuration mismatch")
        if row.get("reachability_assessment") != config.assess(row["namespace_outcomes"]):
            raise RuntimeError(f"results.jsonl:{line_number}: reachability assessment mismatch")
        if row.get("reachability") != "unproven":
            raise RuntimeError(f"results.jsonl:{line_number}: unexpected reachability label")
        classification = str(row["classification"])
        counts[classification] += 1
        if classification == "pass" and row.get("recovery_error"):
            counts["unrequired_recovery_error"] += 1
        if row.get("idempotent") is False:
            counts["idempotence_failure"] += 1
        if row["reachability_assessment"]["filesystems"]["ext4"]["matches_control_target"]:
            target_classifications[classification] += 1
    if summary.get("counts") != dict(sorted(counts.items())):
        raise RuntimeError("summary counts do not match raw result rows")
    if audit.get("status") != "pass" or audit.get("checked_outcomes") != len(rows):
        raise RuntimeError("guarantee audit did not check every result row")
    if audit.get("stale_current_target_matches") != sum(target_classifications.values()):
        raise RuntimeError("guarantee audit target count mismatch")
    if audit.get("stale_current_target_classifications") != dict(sorted(target_classifications.items())):
        raise RuntimeError("guarantee audit target classification mismatch")
    if audit.get("stale_current_true_violations") != target_classifications.get("true_violation", 0):
        raise RuntimeError("guarantee audit violation count mismatch")
    if audit.get("physical_reachability") != "not-established":
        raise RuntimeError("guarantee audit overstates physical reachability")
    results_sha256 = sha256(results_path.read_bytes())
    if verification.get("schema") != "crosslayer-deterministic-revalidation-v3":
        raise RuntimeError("unexpected verification schema")
    if verification.get("status") != "pass" or verification.get("errors") != []:
        raise RuntimeError("deterministic verification did not pass")
    if verification.get("results_sha256") != results_sha256:
        raise RuntimeError("verification result hash mismatch")
    if verification.get("trace_sha256") != summary.get("trace_sha256"):
        raise RuntimeError("verification trace hash mismatch")
    if sha256((run / "trace.jsonl").read_bytes()) != summary.get("trace_sha256"):
        raise RuntimeError("trace file hash mismatch")
    if verification.get("counts") != summary.get("counts"):
        raise RuntimeError("verification counts mismatch")
    for field in ("outcomes_attempted", "outcomes_checked", "outcomes_evaluated"):
        if verification.get(field) != len(rows):
            raise RuntimeError(f"verification {field} mismatch")
    if verification.get("worker_replays") != 2 * len(rows):
        raise RuntimeError("verification worker replay count mismatch")
    for field in ("enumeration_errors", "evaluation_errors", "crash_cuts_omitted"):
        if verification.get(field) != 0:
            raise RuntimeError(f"verification reports nonzero {field}")
    return {
        "outcomes": len(rows),
        "counts": dict(sorted(counts.items())),
        "stale_current_target_matches": sum(target_classifications.values()),
        "stale_current_target_classifications": dict(sorted(target_classifications.items())),
        "trace_sha256": summary["trace_sha256"],
        "results_sha256": results_sha256,
        "worker_replays": verification["worker_replays"],
        "physical_reachability": "not-established",
    }


def add_bytes(archive: zipfile.ZipFile, name: str, payload: bytes, executable: bool = False) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (0o100755 if executable else 0o100644) << 16
    archive.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--download-root", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=ROOT / "qwen-new-guarantee-sync-linux-vm-20261130.zip")
    args = parser.parse_args()
    download = args.download_root
    run = download / "run"
    worker = download / "leveldb_worker"
    preload = download / "libcrosslayer_syscall.so"
    bundle = download / "qwen-new-guarantee-probe-source.tgz"
    config_path = args.source_root / "config" / "qwen-new-filesystem-guarantees.json"
    environment_path = download / "qwen-new-guarantee-environment.json"
    source_auth, bundle_payload = authenticate_source_bundle(bundle, args.source_root)
    run_auth = validate_run(run, config_path, worker, preload)
    environment = load_json(environment_path)
    if environment.get("source_bundle", {}).get("sha256") != source_auth["source_bundle_sha256"]:
        raise RuntimeError("VM environment source bundle hash mismatch")
    files: dict[str, bytes] = {}
    for path in sorted(run.rglob("*")):
        if path.is_file():
            files[f"run/{path.relative_to(run).as_posix()}"] = path.read_bytes()
    files.update(
        {
            "binaries/leveldb_worker": worker.read_bytes(),
            "binaries/libcrosslayer_syscall.so": preload.read_bytes(),
            "source/qwen-new-guarantee-probe-source.tgz": bundle_payload,
            "config/qwen-new-filesystem-guarantees.json": config_path.read_bytes(),
            "qwen-new-guarantee-environment.json": environment_path.read_bytes(),
            "source-authentication.json": (json.dumps(source_auth, indent=2, sort_keys=True) + "\n").encode(),
        }
    )
    for path in sorted(download.glob("qwen-new-guarantee-*.log")):
        files[f"logs/{path.name}"] = path.read_bytes()
    files["logs/qwen-new-guarantee-sha256.txt"] = (download / "qwen-new-guarantee-sha256.txt").read_bytes()
    manifest = {
        "schema": ARCHIVE_SCHEMA,
        "files": [
            {"path": name, "bytes": len(payload), "sha256": sha256(payload)}
            for name, payload in sorted(files.items())
        ],
        "source_authentication": source_auth,
        "run_authentication": run_auth,
        "scope": (
            "Fresh Ubuntu user-space Linux-closure probe, trusted guarantee-configuration audit, "
            "and shared-core deterministic revalidation. Not physical reachability, natural defect "
            "discovery, or an independently implemented oracle."
        ),
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w") as archive:
        for name, payload in sorted(files.items()):
            add_bytes(archive, name, payload, executable=name.startswith("binaries/"))
    with zipfile.ZipFile(args.output) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise RuntimeError(f"evidence archive CRC failure: {bad}")
        if set(archive.namelist()) != set(files):
            raise RuntimeError("evidence archive entry set mismatch")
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
        "run_authentication": run_auth,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
