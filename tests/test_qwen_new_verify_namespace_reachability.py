from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


producer = load("qwen_new_namespace_producer_for_verifier_test", "scripts/qwen-new-namespace_reachability.py")
verifier = load("qwen_new_namespace_verifier", "scripts/qwen-new-verify_namespace_reachability.py")


def make_log(records: list[tuple[int, int, bytes]]) -> bytes:
    sector_size = 512
    data = bytearray(sector_size)
    for sector, flags, payload in records:
        nr_sectors = len(payload) // sector_size if payload and not flags & producer.LOG_MARK_FLAG else 0
        data.extend(struct.pack("<QQQQ", sector, nr_sectors, flags, len(payload) if flags & producer.LOG_MARK_FLAG else 0))
        if flags & producer.LOG_MARK_FLAG:
            data.extend(payload)
        elif not flags & producer.LOG_DISCARD_FLAG:
            data.extend(b"\x00" * (sector_size - len(data) % sector_size))
            data.extend(payload)
        data.extend(b"\x00" * (-len(data) % sector_size))
    struct.pack_into("<QQQI", data, 0, producer.LOG_MAGIC, 1, len(records), sector_size)
    return bytes(data)


def make_artifact(root: Path) -> None:
    root.mkdir(exist_ok=True)
    (root / "snapshots").mkdir()
    data = b"C" * 512 + b"B" * 512 + bytes(512)
    (root / "data.img").write_bytes(data)
    log = make_log(
        [
            (1, 0, b"B" * 512),
            (0, producer.LOG_MARK_FLAG, b"baseline"),
            (0, 0, b"C" * 512),
            (0, producer.LOG_MARK_FLAG, b"unlink-settled"),
        ]
    )
    (root / "log.img").write_bytes(log)
    sector_size, entries = producer.parse_log(log)
    baseline = bytearray(len(data))
    producer.apply_entry(baseline, entries[0], sector_size)
    (root / "snapshots" / "baseline.img").write_bytes(baseline)
    (root / "snapshots" / "baseline-recovered.img").write_bytes(baseline)
    prefix = bytearray(baseline)
    producer.apply_entry(prefix, entries[2], sector_size)
    (root / "snapshots" / "state-1-other.img").write_bytes(prefix)
    (root / "snapshots" / "state-1-other-recovered.img").write_bytes(prefix)
    summary = {
        "schema": "crosslayer-namespace-prefix-reachability-v2",
        "status": "target_not_reached_in_bounded_prefixes",
        "target_reached": False,
        "environment": {"sector_size": sector_size},
        "baseline": {
            "image_sha256": hashlib.sha256(baseline).hexdigest(),
            "recovery": {
                "image_sha256_before_recovery": hashlib.sha256(baseline).hexdigest(),
                "image_sha256_after_recovery": hashlib.sha256(baseline).hexdigest(),
                "namespace_sha256": "baseline-ns",
                "namespace": {"classification": "baseline"},
            },
        },
        "dm_log_writes": {
            "marks": {"baseline": 1, "unlink-settled": 3},
            "entries_json": [entry.as_json() for entry in entries],
        },
        "prefix_records": [
            {
                "entry_index": 2,
                "classification": "other",
                "image_sha256": hashlib.sha256(prefix).hexdigest(),
                "recovered_image_sha256": hashlib.sha256(prefix).hexdigest(),
                "recovered_namespace_sha256": "other-ns",
            }
        ],
        "observed_states": [
            {
                "first_entry_index": 2,
                "classification": "other",
                "image_sha256": hashlib.sha256(prefix).hexdigest(),
                "snapshot": "state-1-other.img",
                "recovered_snapshot": "state-1-other-recovered.img",
                "recovery": {
                    "image_sha256_before_recovery": hashlib.sha256(prefix).hexdigest(),
                    "image_sha256_after_recovery": hashlib.sha256(prefix).hexdigest(),
                    "namespace_sha256": "other-ns",
                    "namespace": {"classification": "other"},
                },
            }
        ],
    }
    (root / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    manifest = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}  {path.stat().st_size}\n"
        for path in sorted(root.rglob("*"))
        if path.is_file()
    )
    (root / "SHA256SUMS").write_text(manifest, encoding="utf-8")


def test_verifier_accepts_independently_replayed_artifact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_artifact(tmp_path)
    monkeypatch.setattr(verifier, "recovered_namespace", lambda image, scratch: (hashlib.sha256(image).hexdigest(), "baseline", "baseline-ns") if image[:512] == bytes(512) else (hashlib.sha256(image).hexdigest(), "other", "other-ns"))

    assert verifier.verify(tmp_path) == {
        "status": "target_not_reached_in_bounded_prefixes",
        "entries": 4,
        "prefixes": 1,
    }


def test_verifier_rejects_modified_prefix_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_artifact(tmp_path)
    monkeypatch.setattr(verifier, "recovered_namespace", lambda image, scratch: (hashlib.sha256(image).hexdigest(), "baseline", "baseline-ns") if image[:512] == bytes(512) else (hashlib.sha256(image).hexdigest(), "other", "other-ns"))
    summary = json.loads((tmp_path / "summary.json").read_text())
    summary["prefix_records"][0]["image_sha256"] = "0" * 64
    (tmp_path / "summary.json").write_text(json.dumps(summary))
    (tmp_path / "SHA256SUMS").unlink()
    manifest = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(tmp_path).as_posix()}  {path.stat().st_size}\n"
        for path in sorted(tmp_path.rglob("*"))
        if path.is_file()
    )
    (tmp_path / "SHA256SUMS").write_text(manifest)

    with pytest.raises(ValueError, match="prefix 2 replay mismatch"):
        verifier.verify(tmp_path)


def test_verifier_rejects_modified_recovered_prefix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_artifact(tmp_path)
    monkeypatch.setattr(
        verifier,
        "recovered_namespace",
        lambda image, scratch: (hashlib.sha256(image).hexdigest(), "baseline", "baseline-ns")
        if image[:512] == bytes(512)
        else ("0" * 64, "other", "wrong-ns"),
    )

    with pytest.raises(ValueError, match="prefix 2 recovery mismatch"):
        verifier.verify(tmp_path)


def test_verifier_rejects_modified_observed_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_artifact(tmp_path)
    monkeypatch.setattr(
        verifier,
        "recovered_namespace",
        lambda image, scratch: (hashlib.sha256(image).hexdigest(), "baseline", "baseline-ns")
        if image[:512] == bytes(512)
        else (hashlib.sha256(image).hexdigest(), "other", "other-ns"),
    )
    summary = json.loads((tmp_path / "summary.json").read_text())
    summary["observed_states"][0]["recovery"]["namespace_sha256"] = "wrong-ns"
    (tmp_path / "summary.json").write_text(json.dumps(summary))
    (tmp_path / "SHA256SUMS").unlink()
    manifest = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(tmp_path).as_posix()}  {path.stat().st_size}\n"
        for path in sorted(tmp_path.rglob("*"))
        if path.is_file()
    )
    (tmp_path / "SHA256SUMS").write_text(manifest, encoding="utf-8")

    with pytest.raises(ValueError, match="does not match its first prefix"):
        verifier.verify(tmp_path)


def test_verifier_rejects_unmanifested_file(tmp_path: Path) -> None:
    make_artifact(tmp_path)
    (tmp_path / "extra.bin").write_bytes(b"extra")

    with pytest.raises(ValueError, match="manifest coverage"):
        verifier.verify(tmp_path)
