from __future__ import annotations

import base64
from dataclasses import fields
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

from crosslayer_contract.enumerate import enumerate_outcomes
from crosslayer_contract.events import Event, EventType, Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qwen-new-selection_baseline.py"
SPEC = importlib.util.spec_from_file_location("qwen_new_selection_baseline", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
baseline = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = baseline
SPEC.loader.exec_module(baseline)


def _trace() -> Trace:
    return Trace(
        (
            Event("w", 1, EventType.WRITE, path="wal", data_b64=base64.b64encode(b"abc").decode("ascii")),
            Event("first", 2, EventType.RENAME, path="CURRENT.tmp1", metadata={"new_path": "CURRENT"}),
            Event("second", 3, EventType.RENAME, path="CURRENT.tmp2", metadata={"new_path": "CURRENT"}),
            Event("old-manifest", 4, EventType.UNLINK, path="MANIFEST-000001"),
        )
    )


def _write_run(root: Path) -> tuple[Trace, list[dict[str, object]]]:
    run = root / "run"
    run.mkdir()
    trace = _trace()
    trace.to_jsonl(run / "trace.jsonl")
    outcomes = list(enumerate_outcomes(trace, 4, profile=LINUX_SYNC_MINIMAL))
    rows = []
    for outcome in outcomes:
        namespace = outcome.durability.namespace_outcomes
        positive = namespace == {"first": True, "second": False, "old-manifest": True}
        rows.append(
            {
                "cut": outcome.cut,
                "index": outcome.index,
                "write_prefixes": dict(outcome.durability.write_prefixes),
                "namespace_outcomes": dict(namespace),
                "metadata_outcomes": {},
                "classification": "true_violation" if positive else "pass",
                "diagnostic_code": "missing-current-target" if positive else None,
                "recovery_error": None,
                "engine_replay": {"label_sensitive": positive},
                "manifest": {"label_sensitive": positive},
                "audit_id": "A06" if positive else "other",
            }
        )
    raw = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows).encode("utf-8")
    (run / "results.jsonl").write_bytes(raw)
    trace_digest = hashlib.sha256((run / "trace.jsonl").read_bytes()).hexdigest()
    summary = {
        "profile": LINUX_SYNC_MINIMAL.to_dict(),
        "crash_cuts": [4],
        "crash_cuts_omitted": 0,
        "max_outcomes": 64,
    }
    (run / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    receipt = {
        "schema": "crosslayer-deterministic-revalidation-v3",
        "status": "pass",
        "errors": [],
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "trace_sha256": trace_digest,
    }
    (run / "verification.json").write_text(json.dumps(receipt), encoding="utf-8")
    return trace, rows


def test_pool_matches_fresh_enumeration_and_rejects_tampering(tmp_path: Path) -> None:
    trace, rows = _write_run(tmp_path)
    run = tmp_path / "run"
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    candidates = baseline.build_pool(trace, summary, rows)
    assert len(candidates) == 16
    assert [item.key for item in candidates] == [(4, index) for index in range(16)]
    assert not {"classification", "diagnostic_code", "recovery_error", "engine_replay", "manifest", "audit_id"} & {item.name for item in fields(baseline.Candidate)}
    changed = json.loads(json.dumps(rows))
    changed[0]["namespace_outcomes"]["first"] = not changed[0]["namespace_outcomes"]["first"]
    with pytest.raises(ValueError, match="durability vector differs"):
        baseline.build_pool(trace, summary, changed)
    summary["crash_cuts_omitted"] = 1
    with pytest.raises(ValueError, match="complete cut coverage"):
        baseline.build_pool(trace, summary, rows)


def test_selectors_are_deterministic_distinct_and_budgeted(tmp_path: Path) -> None:
    trace, rows = _write_run(tmp_path)
    summary = json.loads((tmp_path / "run" / "summary.json").read_text(encoding="utf-8"))
    candidates = baseline.build_pool(trace, summary, rows)
    white = baseline.white_box_select(candidates, 4)
    assert white == baseline.white_box_select(candidates, 4)
    assert [item.risk_score for item in white] == sorted((item.risk_score for item in white), reverse=True)
    generic = baseline.generic_select(candidates, 4)
    assert generic == baseline.generic_select(candidates, 4)
    assert [item.generic_score for item in generic] == sorted((item.generic_score for item in generic), reverse=True)
    assert len({item.key for item in generic}) == 4
    random = baseline.random_select(candidates, 4, 123)
    assert random == baseline.random_select(candidates, 4, 123)
    assert len({item.key for item in random}) == len(random) == 4
    assert random != baseline.random_select(candidates, 4, 124)
    with pytest.raises(ValueError, match="within the candidate pool"):
        baseline.random_select(candidates, 17, 123)


def test_anchor_is_derived_from_event_ids() -> None:
    assert baseline.namespace_anchor(_trace()) == ("first", "second", "old-manifest")


def test_analysis_isolates_labels_and_reports_correct_random_reference(tmp_path: Path) -> None:
    _, rows = _write_run(tmp_path)
    run = tmp_path / "run"
    parameters = {"budgets": [4], "trials": 40, "seed": 123, "synthetic_positives": 3}
    original = baseline.analyze(run, **parameters)
    assert original["pool_size"] == 16
    assert original["true_violations"] == original["anchor"]["size"] == original["positive_anchor_overlap"] == 2
    original_budget = original["budgets"]["4"]
    assert original_budget["random"]["exact_expected_recall"] == 4 / 16
    assert original_budget["random"]["synthetic_positive_random_reference_recall"] == 4 / 14
    assert original_budget["white_box"]["synthetic_positive_random_reference_recall"] == 4 / 14
    for selector in ("random", "white_box"):
        assert 0 <= original_budget[selector]["synthetic_positive_mean_recall"] <= 1
        assert 0 <= original_budget[selector]["synthetic_positive_stdev_recall"] <= 1
    serialized_input = json.dumps(original["selector"], sort_keys=True)
    assert "missing-current-target" not in serialized_input
    assert "A06" not in serialized_input

    for row in rows:
        row["classification"] = "pass"
        row["diagnostic_code"] = "permuted"
        row["recovery_error"] = "permuted"
        row["engine_replay"] = {"permuted": True}
        row["manifest"] = {"permuted": True}
        row["audit_id"] = "permuted"
    raw = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows).encode("utf-8")
    (run / "results.jsonl").write_bytes(raw)
    receipt = json.loads((run / "verification.json").read_text(encoding="utf-8"))
    receipt["results_sha256"] = hashlib.sha256(raw).hexdigest()
    (run / "verification.json").write_text(json.dumps(receipt), encoding="utf-8")
    permuted = baseline.analyze(run, **parameters)
    assert permuted["selector"] == original["selector"]
    permuted_budget = permuted["budgets"]["4"]
    assert permuted_budget["white_box"]["selection_sha256"] == original_budget["white_box"]["selection_sha256"]
    assert permuted_budget["generic"]["selection_sha256"] == original_budget["generic"]["selection_sha256"]
    assert permuted_budget["white_box"]["synthetic_positive_mean_recall"] == original_budget["white_box"]["synthetic_positive_mean_recall"]
    assert permuted_budget["generic"]["synthetic_positive_mean_recall"] == original_budget["generic"]["synthetic_positive_mean_recall"]
    assert permuted_budget["random"]["synthetic_positive_mean_recall"] == original_budget["random"]["synthetic_positive_mean_recall"]
    assert permuted_budget["random"]["seed_sequence_sha256"] == original_budget["random"]["seed_sequence_sha256"]


def test_analysis_rejects_trace_digest_mismatch(tmp_path: Path) -> None:
    _write_run(tmp_path)
    run = tmp_path / "run"
    receipt = json.loads((run / "verification.json").read_text(encoding="utf-8"))
    receipt["trace_sha256"] = "0" * 64
    (run / "verification.json").write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError, match="trace-file digest"):
        baseline.analyze(run, budgets=[4], trials=2, seed=1, synthetic_positives=1)


def test_analysis_rejects_result_digest_mismatch_and_failed_rows(tmp_path: Path) -> None:
    trace, rows = _write_run(tmp_path)
    run = tmp_path / "run"
    raw = (run / "results.jsonl").read_bytes()
    (run / "results.jsonl").write_bytes(raw + b"\n")
    with pytest.raises(ValueError, match="result-file digest"):
        baseline.analyze(run, budgets=[4], trials=2, seed=1, synthetic_positives=1)
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    failed = json.loads(json.dumps(rows))
    failed[0]["evaluation_error"] = "injected failure"
    with pytest.raises(ValueError, match="incomplete or failed"):
        baseline.build_pool(trace, summary, failed)


def test_manuscript_table_matches_committed_baseline_json() -> None:
    root = Path(__file__).resolve().parents[1]
    data = json.loads((root / "paper" / "figures" / "qwen-new-selection-baseline.json").read_text(encoding="utf-8"))
    manuscript = (root / "paper" / "sections" / "evaluation.tex").read_text(encoding="utf-8")
    for budget in (8, 16, 24, 36):
        result = data["budgets"][str(budget)]
        expected = (
            f"{budget} & {result['random']['exact_expected_hits']:.2f} & "
            f"{result['white_box']['hits']}/6 & {result['generic']['hits']}/6 & "
            f"{result['random']['mean_non_violation_rate']:.3f} \\\\"
        )
        normalized_manuscript = " ".join(manuscript.split())
        normalized_expected = " ".join(expected.split())
        assert normalized_expected in normalized_manuscript
    assert "precision at budget 16 is therefore 0.375" in manuscript
    assert "recalls 0.0 at budget 8 and 0.097 at budget 16" in manuscript
