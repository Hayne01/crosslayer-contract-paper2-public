from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, UNCONSTRAINED


pytest.importorskip("matplotlib")

FIGURE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-make_figures.py"
SPEC = importlib.util.spec_from_file_location("qwen_new_make_figures", FIGURE_PATH)
assert SPEC is not None and SPEC.loader is not None
figures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(figures)


def test_outcome_counts_use_versioned_diagnostics() -> None:
    rows = [
        {"classification": "pass", "recovery_error": None},
        {"classification": "pass", "recovery_error": "CURRENT does not exist"},
        {"classification": "true_violation", "diagnostic_code": "missing-current"},
        {"classification": "true_violation", "diagnostic_code": "missing-current-target"},
        {"classification": "oracle_policy_mismatch"},
        {"evaluation_error": "failed"},
    ]
    assert figures.outcome_counts(rows) == {
        "recovered": 1,
        "unrequired": 1,
        "missing": 1,
        "stale": 1,
        "oracle_mismatch": 1,
        "evaluation_error": 1,
    }


def test_current_namespace_events_are_derived_from_trace(tmp_path: Path) -> None:
    trace = tmp_path / "trace.jsonl"
    events = [
        {"event_id": "custom-a", "type": "rename", "return_code": 0, "metadata": {"new_path": "CURRENT"}},
        {"event_id": "custom-b", "type": "rename", "return_code": 0, "metadata": {"new_path": "CURRENT"}},
        {"event_id": "custom-c", "type": "unlink", "return_code": 0, "path": "MANIFEST-000001"},
    ]
    trace.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    assert figures.current_namespace_events(trace) == ("custom-a", "custom-b", "custom-c")


def _write_paired_fixture(root: Path) -> None:
    pairs = {}
    event = {"event_id": "e1", "seq": 1, "type": "open", "path": "CURRENT", "return_code": 0, "metadata": {}}
    record = {"seqno": 1, "key": "a", "value_hex": "31"}
    canonical_trace = json.dumps(event, sort_keys=True) + "\n"
    canonical_records = json.dumps(record, sort_keys=True) + "\n"
    trace_sha256 = hashlib.sha256(canonical_trace.encode()).hexdigest()
    for mode in ("async", "sync"):
        population = root / f"leveldb-probe-{mode}"
        population.mkdir()
        (population / "trace.jsonl").write_text(json.dumps(event, separators=(",", ":")) + "\n", encoding="utf-8")
        (population / "populate.stdout.jsonl").write_text(json.dumps(record, separators=(",", ":")) + "\n", encoding="utf-8")
        runs = {}
        for profile in ("unconstrained", "linux-sync-minimal"):
            directory = root / f"leveldb-probe-{mode}-{profile}"
            directory.mkdir()
            (directory / "trace.jsonl").write_bytes(canonical_trace.encode("utf-8"))
            (directory / "populate.stdout.jsonl").write_bytes(canonical_records.encode("utf-8"))
            results = directory / "results.jsonl"
            results.write_text("{}\n", encoding="utf-8")
            digest = hashlib.sha256(results.read_bytes()).hexdigest()
            (directory / "verification.json").write_text(
                json.dumps({"status": "pass", "errors": [], "results_sha256": digest}),
                encoding="utf-8",
            )
            runs[profile] = {
                "directory": directory.name,
                "results": "results.jsonl",
                "profile": (UNCONSTRAINED if profile == "unconstrained" else LINUX_SYNC_MINIMAL).to_dict(),
                "trace_sha256": trace_sha256,
                "crash_cuts": [1, 2],
            }
        pairs[mode] = {
            "equal_trace": True,
            "trace_sha256": trace_sha256,
            "population_trace_sha256": hashlib.sha256((population / "trace.jsonl").read_bytes()).hexdigest(),
            "population_records_sha256": hashlib.sha256((population / "populate.stdout.jsonl").read_bytes()).hexdigest(),
            "crash_cuts": [1, 2],
            "runs": runs,
        }
    (root / "paired-summary.json").write_text(
        json.dumps({"schema": "crosslayer-fresh-paired-probe-v2", "pairs": pairs}),
        encoding="utf-8",
    )


def test_paired_loader_rejects_legacy_and_post_verification_tampering(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_verify(directory: Path, **kwargs) -> dict[str, object]:
        return {
            "status": "pass",
            "errors": [],
            "results_sha256": hashlib.sha256((directory / "results.jsonl").read_bytes()).hexdigest(),
        }

    monkeypatch.setattr(figures, "_load_verifier", lambda: SimpleNamespace(verify_run=fake_verify))
    parameters = {"worker": tmp_path / "worker", "preload": tmp_path / "preload", "max_cuts": 32, "max_outcomes": 2048}
    with pytest.raises(ValueError, match="fresh paired evidence"):
        figures.load_paired_summary(tmp_path, **parameters)
    _write_paired_fixture(tmp_path)
    assert figures.load_paired_summary(tmp_path, **parameters)["schema"] == "crosslayer-fresh-paired-probe-v2"
    results = tmp_path / "leveldb-probe-sync-linux-sync-minimal" / "results.jsonl"
    results.write_text("{}\n{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="verification receipt does not match fresh recomputation"):
        figures.load_paired_summary(tmp_path, **parameters)


def test_profile_figure_consumes_fresh_v4_without_post_hoc_filtering(tmp_path: Path) -> None:
    modes = {}
    for mode in ("async", "sync"):
        modes[mode] = {
            "trace_sha256": f"{mode}-trace",
            "unconstrained": {"counts": {"pass": 4, "true_violation": 1}, "results_sha256": f"{mode}-u"},
            "linux_sync_minimal": {"counts": {"pass": 3, "true_violation": 2}, "results_sha256": f"{mode}-l"},
        }
    profile_path = tmp_path / "profile.json"
    profile_path.write_text(json.dumps({"schema": "crosslayer-fresh-profile-ablation-v4", "modes": modes}), encoding="utf-8")
    bound_paths = {}
    for key, suffix in (("unconstrained", "u"), ("linux-sync-minimal", "l")):
        data = {
            "schema": "crosslayer-bound-audit-v2",
            "trace_sha256": "sync-trace",
            "results_sha256": f"sync-{suffix}",
            "profile_skipped": 0,
            "outcomes_total": 5,
            "outcomes_evaluated": 5,
            "evaluation_errors": 0,
            "enumeration_errors": 0,
            "audits": {
                audit: {"counts": {"pass": 3, "violation": 1, "unmapped": 1}}
                for audit in ("A03", "A05", "A06", "A06-defense")
            },
        }
        path = tmp_path / f"{key}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        bound_paths[key] = path
    figures.profile_figure(tmp_path, profile_path, bound_paths["unconstrained"], bound_paths["linux-sync-minimal"])
    assert (tmp_path / "qwen-new-profile.pdf").is_file()
    assert (tmp_path / "qwen-new-profile.svg").is_file()

    constrained = json.loads(bound_paths["linux-sync-minimal"].read_text(encoding="utf-8"))
    constrained["profile_skipped"] = 1
    bound_paths["linux-sync-minimal"].write_text(json.dumps(constrained), encoding="utf-8")
    with pytest.raises(ValueError, match="post-hoc profile filtering"):
        figures.profile_figure(tmp_path, profile_path, bound_paths["unconstrained"], bound_paths["linux-sync-minimal"])


def test_repair_figure_labels_seeded_controls_not_natural_findings(tmp_path: Path) -> None:
    rows = [
        {
            "scenario": scenario,
            "mode": "repair-pause",
            "valid": 5,
            "current": 0,
            "key_both": 0,
            "outcome": "injected repair control",
        }
        for scenario in ("ext4-repair", "xfs-repair", "f2fs-repair")
    ]
    figures.physical_figure({"evaluation_valid": True, "trials_per_scenario": 5, "scenarios": rows}, tmp_path)
    svg = (tmp_path / "qwen-new-physical.svg").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "qwen-new-physical-data.json").read_text(encoding="utf-8"))
    assert "T1 candidate" not in svg
    assert "seeded stimulus, not natural discovery" in svg
    assert all(row["outcome"] == "injected repair control" for row in data["scenarios"])


def test_architecture_figure_uses_current_evidence_labels(tmp_path: Path) -> None:
    figures.architecture_figure(tmp_path)
    svg = (tmp_path / "qwen-new-architecture.svg").read_text(encoding="utf-8")
    assert "reachability tier" not in svg
    assert "unproven / candidate" not in svg
    assert "reachability status" in svg
    assert "seeded is not natural" in svg
