from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import zipfile

import pytest

from crosslayer_contract.filesystem import load_guarantee_configuration


ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SOURCE_FILES = {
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


def load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def encode_json(payload: object) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode()


def encode_jsonl(payload: object) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()


def source_bundle() -> tuple[bytes, dict[str, object]]:
    tree_hash = hashlib.sha256()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name in sorted(REQUIRED_SOURCE_FILES):
            payload = name.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
            tree_hash.update(name.encode("utf-8") + b"\0" + sha256(payload).encode("ascii") + b"\n")
    payload = stream.getvalue()
    return payload, {
        "leveldb_revision": "29465588d3dfdc80fba5e198037582b8fdb5dd60",
        "leveldb_tree": "a" * 40,
        "leveldb_worktree_clean": True,
        "source_bundle_bytes": len(payload),
        "source_bundle_sha256": sha256(payload),
        "source_bundle_files": len(REQUIRED_SOURCE_FILES),
        "source_tree_sha256": tree_hash.hexdigest(),
        "method": "synthetic test fixture",
    }


def archive_files() -> dict[str, bytes]:
    config_path = ROOT / "config" / "qwen-new-filesystem-guarantees.json"
    config = load_guarantee_configuration(config_path)
    bundle, source_auth = source_bundle()
    worker = b"worker"
    preload = b"preload"
    trace = b"{}\n"
    row = {
        "classification": "pass",
        "guarantee_config": config.to_dict(),
        "namespace_outcomes": {},
        "recovery_error": "expected open error before a durable requirement",
        "reachability": "unproven",
        "reachability_assessment": config.assess({}),
    }
    results = encode_jsonl(row)
    summary = {
        "counts": {"pass": 1, "unrequired_recovery_error": 1},
        "guarantee_config": config.to_dict(),
        "preload_sha256": sha256(preload),
        "trace_sha256": sha256(trace),
        "worker_sha256": sha256(worker),
    }
    audit = {
        "checked_outcomes": 1,
        "configuration": config.to_dict(),
        "configuration_source_sha256": sha256(config_path.read_bytes()),
        "physical_reachability": "not-established",
        "stale_current_target_classifications": {},
        "stale_current_target_matches": 0,
        "stale_current_true_violations": 0,
        "status": "pass",
    }
    verification = {
        "counts": {"pass": 1, "unrequired_recovery_error": 1},
        "crash_cuts_omitted": 0,
        "enumeration_errors": 0,
        "errors": [],
        "evaluation_errors": 0,
        "outcomes_attempted": 1,
        "outcomes_checked": 1,
        "outcomes_evaluated": 1,
        "results_sha256": sha256(results),
        "schema": "crosslayer-deterministic-revalidation-v3",
        "status": "pass",
        "trace_sha256": sha256(trace),
        "worker_replays": 2,
    }
    run_auth = {
        "counts": {"pass": 1, "unrequired_recovery_error": 1},
        "outcomes": 1,
        "physical_reachability": "not-established",
        "results_sha256": sha256(results),
        "stale_current_target_classifications": {},
        "stale_current_target_matches": 0,
        "trace_sha256": sha256(trace),
        "worker_replays": 2,
    }
    return {
        "binaries/leveldb_worker": worker,
        "binaries/libcrosslayer_syscall.so": preload,
        "config/qwen-new-filesystem-guarantees.json": config_path.read_bytes(),
        "qwen-new-guarantee-environment.json": encode_json({
            "source_bundle": {
                "bytes": len(bundle),
                "sha256": sha256(bundle),
            }
        }),
        "run/verification.json": encode_json(verification),
        "run/qwen-new-guarantee-audit.json": encode_json(audit),
        "run/results.jsonl": results,
        "run/summary.json": encode_json(summary),
        "run/trace.jsonl": trace,
        "source-authentication.json": encode_json(source_auth),
        "source/qwen-new-guarantee-probe-source.tgz": bundle,
        "manifest.json": encode_json({
            "files": [],
            "run_authentication": run_auth,
            "schema": "crosslayer-guarantee-evidence-archive-v1",
        }),
    }


def write_archive(path: Path, mutate=None) -> Path:
    files = archive_files()
    if mutate is not None:
        mutate(files)
    manifest = json.loads(files["manifest.json"])
    manifest["files"] = [
        {"path": name, "bytes": len(payload), "sha256": sha256(payload)}
        for name, payload in sorted(files.items())
        if name != "manifest.json"
    ]
    files["manifest.json"] = encode_json(manifest)
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in sorted(files.items()):
            archive.writestr(name, payload)
    return path


def load_packager(monkeypatch: pytest.MonkeyPatch, status: bytes = b""):
    packager = load_script("qwen-new-package_guarantee_evidence.py")

    def git(source: Path, *arguments: str) -> bytes:
        if arguments == ("rev-parse", "HEAD"):
            return b"29465588d3dfdc80fba5e198037582b8fdb5dd60\n"
        if arguments == ("rev-parse", "HEAD^{tree}"):
            return (b"a" * 40) + b"\n"
        if arguments == ("status", "--porcelain"):
            return status
        raise AssertionError(f"unexpected git arguments: {arguments}")

    monkeypatch.setattr(packager, "git", git)
    return packager


def test_packager_authenticates_bundle_against_local_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    packager = load_packager(monkeypatch)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name in sorted(REQUIRED_SOURCE_FILES):
            payload = (ROOT / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    bundle = tmp_path / "source.tgz"
    bundle.write_bytes(stream.getvalue())
    authentication, payload = packager.authenticate_source_bundle(bundle, ROOT)
    assert payload == bundle.read_bytes()
    assert authentication["leveldb_revision"] == "29465588d3dfdc80fba5e198037582b8fdb5dd60"
    assert authentication["source_bundle_files"] == len(REQUIRED_SOURCE_FILES)


def test_packager_rejects_changed_bundle_member(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    packager = load_packager(monkeypatch)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name in sorted(REQUIRED_SOURCE_FILES):
            payload = b"changed" if name == "CMakeLists.txt" else (ROOT / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    bundle = tmp_path / "source.tgz"
    bundle.write_bytes(stream.getvalue())
    with pytest.raises(RuntimeError, match="differs from local source"):
        packager.authenticate_source_bundle(bundle, ROOT)


def test_packager_rejects_dirty_leveldb_worktree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    packager = load_packager(monkeypatch, status=b" M db/filename.cc\n")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name in sorted(REQUIRED_SOURCE_FILES):
            payload = (ROOT / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    bundle = tmp_path / "source.tgz"
    bundle.write_bytes(stream.getvalue())
    with pytest.raises(RuntimeError, match="worktree is not clean"):
        packager.authenticate_source_bundle(bundle, ROOT)


def test_archive_verifier_accepts_consistent_synthetic_evidence(tmp_path: Path) -> None:
    verifier = load_script("qwen-new-verify_guarantee_archive.py")
    archive = write_archive(tmp_path / "evidence.zip")
    report = verifier.verify_archive(archive, ROOT / "config" / "qwen-new-filesystem-guarantees.json")
    assert report["status"] == "pass"
    assert report["zip_crc"] == "pass"
    assert report["per_file_sha256"] == "pass"
    assert report["run_authentication"]["outcomes"] == 1
    assert report["run_authentication"]["worker_replays"] == 2


def test_archive_verifier_rejects_unlisted_file(tmp_path: Path) -> None:
    verifier = load_script("qwen-new-verify_guarantee_archive.py")
    archive_path = write_archive(tmp_path / "evidence.zip")
    with zipfile.ZipFile(archive_path, "a") as archive:
        archive.writestr("unlisted.txt", b"unexpected")
    with pytest.raises(ValueError, match="unlisted files"):
        verifier.verify_archive(archive_path, ROOT / "config" / "qwen-new-filesystem-guarantees.json")


def test_archive_verifier_rejects_assessment_tampering(tmp_path: Path) -> None:
    verifier = load_script("qwen-new-verify_guarantee_archive.py")

    def mutate(files: dict[str, bytes]) -> None:
        row = json.loads(files["run/results.jsonl"])
        row["reachability_assessment"]["filesystems"]["ext4"]["physical_reachability"] = "reachable"
        files["run/results.jsonl"] = encode_jsonl(row)

    archive = write_archive(tmp_path / "evidence.zip", mutate)
    with pytest.raises(ValueError, match="reachability assessment mismatch"):
        verifier.verify_archive(archive, ROOT / "config" / "qwen-new-filesystem-guarantees.json")


def test_archive_verifier_rejects_binary_hash_drift(tmp_path: Path) -> None:
    verifier = load_script("qwen-new-verify_guarantee_archive.py")

    def mutate(files: dict[str, bytes]) -> None:
        files["binaries/leveldb_worker"] = b"changed-worker"

    archive = write_archive(tmp_path / "evidence.zip", mutate)
    with pytest.raises(ValueError, match="worker binary hash mismatch"):
        verifier.verify_archive(archive, ROOT / "config" / "qwen-new-filesystem-guarantees.json")


def test_archive_verifier_rejects_source_tree_hash_drift(tmp_path: Path) -> None:
    verifier = load_script("qwen-new-verify_guarantee_archive.py")

    def mutate(files: dict[str, bytes]) -> None:
        authentication = json.loads(files["source-authentication.json"])
        authentication["source_tree_sha256"] = "0" * 64
        files["source-authentication.json"] = encode_json(authentication)

    archive = write_archive(tmp_path / "evidence.zip", mutate)
    with pytest.raises(ValueError, match="source tree hash mismatch"):
        verifier.verify_archive(archive, ROOT / "config" / "qwen-new-filesystem-guarantees.json")
