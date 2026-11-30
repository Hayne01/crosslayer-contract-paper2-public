from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import zipfile

from crosslayer_contract.filesystem import load_guarantee_configuration


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SCHEMA = "crosslayer-guarantee-evidence-archive-v1"
LEVELDB_REVISION = "29465588d3dfdc80fba5e198037582b8fdb5dd60"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_object(payload: bytes, name: str) -> dict[str, object]:
    value = json.loads(payload.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{name}: expected a JSON object")
    return value


def git(source: Path, *arguments: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(source), *arguments],
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.decode("utf-8", errors="replace").strip())
    return completed.stdout


def verify_source_bundle(
    payload: bytes,
    authentication: dict[str, object],
    source_root: Path | None,
) -> dict[str, object]:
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
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as bundle:
        for member in bundle.getmembers():
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unsafe source bundle path: {member.name}")
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"unsupported source bundle member: {member.name}")
            handle = bundle.extractfile(member)
            if handle is None:
                raise ValueError(f"cannot read source bundle member: {member.name}")
            content = handle.read()
            name = path.as_posix()
            if source_root is not None:
                source = source_root / name
                if not source.is_file() or source.read_bytes() != content:
                    raise ValueError(f"source bundle differs from local source: {name}")
            seen.add(name)
            tree_hash.update(name.encode("utf-8") + b"\0" + sha256(content).encode("ascii") + b"\n")
            file_count += 1
    if required - seen:
        raise ValueError(f"source bundle is missing required files: {sorted(required - seen)}")
    if authentication.get("source_bundle_bytes") != len(payload):
        raise ValueError("source bundle byte count mismatch")
    if authentication.get("source_bundle_sha256") != sha256(payload):
        raise ValueError("source bundle hash mismatch")
    if authentication.get("source_bundle_files") != file_count:
        raise ValueError("source bundle file count mismatch")
    if authentication.get("source_tree_sha256") != tree_hash.hexdigest():
        raise ValueError("source tree hash mismatch")
    if authentication.get("leveldb_revision") != LEVELDB_REVISION:
        raise ValueError("unexpected bundled LevelDB revision")
    if authentication.get("leveldb_worktree_clean") is not True:
        raise ValueError("source authentication does not record a clean LevelDB worktree")
    if source_root is not None:
        leveldb = source_root / "third_party" / "leveldb"
        if git(leveldb, "rev-parse", "HEAD").decode().strip() != LEVELDB_REVISION:
            raise ValueError("local LevelDB revision mismatch")
        if git(leveldb, "rev-parse", "HEAD^{tree}").decode().strip() != authentication.get("leveldb_tree"):
            raise ValueError("local LevelDB tree mismatch")
        if git(leveldb, "status", "--porcelain"):
            raise ValueError("local LevelDB worktree is not clean")
    return {
        "status": "pass",
        "files": file_count,
        "tree_sha256": tree_hash.hexdigest(),
        "local_byte_comparison": "pass" if source_root is not None else "not-requested",
    }


def verify_archive(
    archive_path: Path,
    config_path: Path,
    source_root: Path | None = None,
) -> dict[str, object]:
    config = load_guarantee_configuration(config_path)
    config_bytes = config_path.read_bytes()
    archive_bytes = archive_path.read_bytes()
    with zipfile.ZipFile(archive_path) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise ValueError(f"ZIP CRC failure: {bad}")
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate ZIP entry")
        for name in names:
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unsafe ZIP path: {name}")
        if "manifest.json" not in names:
            raise ValueError("manifest.json is absent")
        manifest = json_object(archive.read("manifest.json"), "manifest.json")
        if manifest.get("schema") != ARCHIVE_SCHEMA:
            raise ValueError("unexpected archive schema")
        entries = manifest.get("files")
        if not isinstance(entries, list) or not entries:
            raise ValueError("manifest file list is absent")
        listed: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("invalid manifest entry")
            name = entry.get("path")
            if not isinstance(name, str) or name in listed or name == "manifest.json":
                raise ValueError("invalid or duplicate manifest path")
            listed.add(name)
            if name not in names:
                raise ValueError(f"manifest-listed file is absent: {name}")
            payload = archive.read(name)
            if len(payload) != entry.get("bytes") or sha256(payload) != entry.get("sha256"):
                raise ValueError(f"manifest hash mismatch: {name}")
        if set(names) != listed | {"manifest.json"}:
            raise ValueError("ZIP contains unlisted files")
        if archive.read("config/qwen-new-filesystem-guarantees.json") != config_bytes:
            raise ValueError("archive configuration differs from the trusted configuration")
        source_auth = json_object(archive.read("source-authentication.json"), "source-authentication.json")
        source_check = verify_source_bundle(
            archive.read("source/qwen-new-guarantee-probe-source.tgz"),
            source_auth,
            source_root,
        )
        environment = json_object(archive.read("qwen-new-guarantee-environment.json"), "environment")
        bundle_info = environment.get("source_bundle")
        if not isinstance(bundle_info, dict):
            raise ValueError("environment source bundle metadata is absent")
        if bundle_info.get("sha256") != source_auth.get("source_bundle_sha256"):
            raise ValueError("environment source bundle hash mismatch")
        summary = json_object(archive.read("run/summary.json"), "summary.json")
        audit = json_object(archive.read("run/qwen-new-guarantee-audit.json"), "guarantee audit")
        verification = json_object(archive.read("run/verification.json"), "verification.json")
        if summary.get("guarantee_config") != config.to_dict():
            raise ValueError("summary guarantee configuration mismatch")
        if summary.get("worker_sha256") != sha256(archive.read("binaries/leveldb_worker")):
            raise ValueError("worker binary hash mismatch")
        if summary.get("preload_sha256") != sha256(archive.read("binaries/libcrosslayer_syscall.so")):
            raise ValueError("preload binary hash mismatch")
        results_bytes = archive.read("run/results.jsonl")
        rows = [json.loads(line) for line in results_bytes.decode("utf-8").splitlines() if line.strip()]
        if not rows:
            raise ValueError("result file is empty")
        counts: Counter[str] = Counter()
        target_classifications: Counter[str] = Counter()
        for line_number, row in enumerate(rows, 1):
            if "evaluation_error" in row:
                raise ValueError(f"results.jsonl:{line_number}: evaluation error row")
            if row.get("guarantee_config") != config.to_dict():
                raise ValueError(f"results.jsonl:{line_number}: guarantee configuration mismatch")
            if row.get("reachability_assessment") != config.assess(row["namespace_outcomes"]):
                raise ValueError(f"results.jsonl:{line_number}: reachability assessment mismatch")
            if row.get("reachability") != "unproven":
                raise ValueError(f"results.jsonl:{line_number}: unexpected reachability label")
            classification = str(row["classification"])
            counts[classification] += 1
            if classification == "pass" and row.get("recovery_error"):
                counts["unrequired_recovery_error"] += 1
            if row.get("idempotent") is False:
                counts["idempotence_failure"] += 1
            if row["reachability_assessment"]["filesystems"]["ext4"]["matches_control_target"]:
                target_classifications[classification] += 1
        if summary.get("counts") != dict(sorted(counts.items())):
            raise ValueError("summary counts mismatch")
        if audit.get("status") != "pass" or audit.get("checked_outcomes") != len(rows):
            raise ValueError("guarantee audit coverage mismatch")
        if audit.get("configuration") != config.to_dict():
            raise ValueError("guarantee audit configuration mismatch")
        if audit.get("configuration_source_sha256") != sha256(config_bytes):
            raise ValueError("guarantee audit configuration source hash mismatch")
        if audit.get("stale_current_target_matches") != sum(target_classifications.values()):
            raise ValueError("guarantee audit target count mismatch")
        if audit.get("stale_current_target_classifications") != dict(sorted(target_classifications.items())):
            raise ValueError("guarantee audit target classification mismatch")
        if audit.get("stale_current_true_violations") != target_classifications.get("true_violation", 0):
            raise ValueError("guarantee audit violation count mismatch")
        if audit.get("physical_reachability") != "not-established":
            raise ValueError("guarantee audit overstates physical reachability")
        if verification.get("schema") != "crosslayer-deterministic-revalidation-v3":
            raise ValueError("unexpected verification schema")
        if verification.get("status") != "pass" or verification.get("errors") != []:
            raise ValueError("deterministic verification did not pass")
        if verification.get("results_sha256") != sha256(results_bytes):
            raise ValueError("verification result hash mismatch")
        trace_bytes = archive.read("run/trace.jsonl")
        if verification.get("trace_sha256") != sha256(trace_bytes):
            raise ValueError("verification trace hash mismatch")
        if summary.get("trace_sha256") != sha256(trace_bytes):
            raise ValueError("summary trace hash mismatch")
        if verification.get("counts") != summary.get("counts"):
            raise ValueError("verification counts mismatch")
        for field in ("outcomes_attempted", "outcomes_checked", "outcomes_evaluated"):
            if verification.get(field) != len(rows):
                raise ValueError(f"verification {field} mismatch")
        if verification.get("worker_replays") != 2 * len(rows):
            raise ValueError("verification worker replay count mismatch")
        for field in ("enumeration_errors", "evaluation_errors", "crash_cuts_omitted"):
            if verification.get(field) != 0:
                raise ValueError(f"verification reports nonzero {field}")
        run_auth = manifest.get("run_authentication")
        if not isinstance(run_auth, dict):
            raise ValueError("manifest run authentication is absent")
        expected_run_auth = {
            "outcomes": len(rows),
            "counts": dict(sorted(counts.items())),
            "stale_current_target_matches": sum(target_classifications.values()),
            "stale_current_target_classifications": dict(sorted(target_classifications.items())),
            "trace_sha256": summary["trace_sha256"],
            "results_sha256": sha256(results_bytes),
            "worker_replays": verification["worker_replays"],
            "physical_reachability": "not-established",
        }
        if run_auth != expected_run_auth:
            raise ValueError("manifest run authentication mismatch")
        return {
            "schema": "crosslayer-guarantee-archive-verification-v1",
            "status": "pass",
            "archive": str(archive_path),
            "archive_bytes": len(archive_bytes),
            "archive_sha256": sha256(archive_bytes),
            "zip_entries": len(names),
            "manifest_files": len(entries),
            "zip_crc": "pass",
            "per_file_sha256": "pass",
            "source_bundle": source_check,
            "run_authentication": expected_run_auth,
            "worker_binary_reexecution": "not-performed",
            "scope": (
                "Archive integrity, trusted configuration identity, raw-row recomputation, and "
                "recorded shared-core verification receipts. This verifier does not reexecute the "
                "Linux worker or establish physical reachability."
            ),
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=ROOT / "config" / "qwen-new-filesystem-guarantees.json")
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = verify_archive(args.archive, args.config, args.source_root)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, tarfile.TarError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"error: {exc}\n")
    if args.output is not None:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
