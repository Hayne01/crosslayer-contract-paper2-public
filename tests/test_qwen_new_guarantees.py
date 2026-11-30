from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from crosslayer_contract.filesystem import load_guarantee_configuration


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "qwen-new-filesystem-guarantees.json"
SPEC = importlib.util.spec_from_file_location(
    "qwen_new_audit_guarantees", ROOT / "scripts" / "qwen-new-audit_guarantees.py"
)
assert SPEC is not None and SPEC.loader is not None
AUDIT_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT_MODULE)
audit = AUDIT_MODULE.audit


def test_guarantee_configuration_declares_bounded_scope() -> None:
    config = load_guarantee_configuration(CONFIG)
    assessment = config.assess({"e15": True, "e32": False, "e33": True})
    assert set(assessment["filesystems"]) == {"ext4", "f2fs", "xfs"}
    assert assessment["filesystems"]["ext4"]["matches_control_target"] is True
    assert assessment["filesystems"]["ext4"]["physical_reachability"] == "not-established"
    assert assessment["filesystems"]["xfs"]["physical_reachability"] == "not-established"
    assert assessment["filesystems"]["f2fs"]["physical_reachability"] == "not-established"


def test_guarantee_configuration_rejects_duplicate_keys(tmp_path: Path) -> None:
    path = tmp_path / "guarantees.json"
    path.write_text('{"schema":"crosslayer-filesystem-guarantees-v1","schema":"duplicate"}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_guarantee_configuration(path)


def test_guarantee_configuration_rejects_unbounded_claim(tmp_path: Path) -> None:
    payload = json.loads(CONFIG.read_text(encoding="utf-8"))
    payload["controls"]["ext4-dm-log-writes-46291043965"]["status"] = "universally-unreachable"
    path = tmp_path / "guarantees.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid control status"):
        load_guarantee_configuration(path)


def _write_run(root: Path, config: object) -> None:
    root.mkdir()
    (root / "summary.json").write_text(json.dumps({"guarantee_config": config}), encoding="utf-8")
    row = {
        "namespace_outcomes": {"e15": True, "e32": False, "e33": True},
        "classification": "true_violation",
        "guarantee_config": config,
        "reachability_assessment": load_guarantee_configuration(CONFIG).assess(
            {"e15": True, "e32": False, "e33": True}
        ),
    }
    (root / "results.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")


def test_guarantee_audit_accepts_matching_records(tmp_path: Path) -> None:
    config = load_guarantee_configuration(CONFIG)
    run = tmp_path / "run"
    _write_run(run, config.to_dict())
    report = audit(run, CONFIG)
    assert report["status"] == "pass"
    assert report["checked_outcomes"] == 1
    assert report["stale_current_target_matches"] == 1
    assert report["stale_current_target_classifications"] == {"true_violation": 1}
    assert report["stale_current_true_violations"] == 1
    assert report["physical_reachability"] == "not-established"


def test_guarantee_audit_rejects_tampered_assessment(tmp_path: Path) -> None:
    config = load_guarantee_configuration(CONFIG)
    run = tmp_path / "run"
    _write_run(run, config.to_dict())
    path = run / "results.jsonl"
    row = json.loads(path.read_text(encoding="utf-8"))
    row["reachability_assessment"]["filesystems"]["ext4"]["physical_reachability"] = "reachable"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="reachability assessment mismatch"):
        audit(run, CONFIG)


def test_paired_probe_attaches_configuration_only_to_linux_closure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "qwen_new_paired_probe_guarantees", ROOT / "scripts" / "qwen-new-paired_probe.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls: list[tuple[str, object]] = []

    def fake_run_worker(_worker, _arguments, *, db, trace, preload, timeout):
        Path(trace).write_text("{}\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def fake_evaluate_trace(*args, profile, guarantee_config=None, **kwargs):
        calls.append((profile.name, guarantee_config))
        return {"trace_sha256": "0" * 64, "crash_cuts": [0], "counts": {}}

    monkeypatch.setattr(module, "run_worker", fake_run_worker)
    monkeypatch.setattr(module, "evaluate_trace", fake_evaluate_trace)
    monkeypatch.setattr(module.Trace, "from_jsonl", lambda _path: module.Trace(()))
    monkeypatch.setattr(module, "parse_golden_records", lambda _stdout: [])
    monkeypatch.setattr(module, "validate_supported_probe", lambda *_args: None)
    monkeypatch.setattr(module, "golden_log_at", lambda *_args, **_kwargs: object())
    worker = tmp_path / "worker"
    preload = tmp_path / "preload"
    worker.write_bytes(b"worker")
    preload.write_bytes(b"preload")
    args = SimpleNamespace(
        worker=worker,
        preload=preload,
        guarantee_config=CONFIG,
        output=tmp_path / "paired",
        count=3,
        mode="both",
        write_buffer=65536,
        max_cuts=32,
        max_outcomes=64,
        timeout=1,
    )
    result = module.run_paired(args)
    config = load_guarantee_configuration(CONFIG)
    assert result["guarantee_config"] == config.to_dict()
    assert [name for name, _config in calls] == [
        "unconstrained", "linux-sync-minimal", "unconstrained", "linux-sync-minimal"
    ]
    assert [value for _name, value in calls] == [None, config, None, config]
