from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "qwen-new-pebble_seeded.py"
SPEC = importlib.util.spec_from_file_location("qwen_new_pebble_seeded", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
seeded = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = seeded
SPEC.loader.exec_module(seeded)


def test_committed_seeded_fault_results_are_complete() -> None:
    data = json.loads(
        (ROOT / "paper" / "figures" / "qwen-new-pebble-seeded.json").read_text(
            encoding="utf-8"
        )
    )
    assert data["schema"] == "crosslayer-pebble-seeded-fault-v2"
    assert "receives no expected outcome" in data["observation_policy"]
    assert data["pre_commit"] == "b85224b9fa3053881a4e12120cb0aa1ed44fda91"
    assert data["post_commit"] == "58c7aae89a3c4617bce06e567d34eade0a54cd20"
    assert data["trials"] == 3
    assert data["golden_manifest_sha256"] == (
        "1bf8cf2bb6d92e3d5a9bcc98c72598ecfbf589c1fe5c63d5b1e697c676769d6e"
    )
    for trial in data["results"]:
        assert all(trial["checks"].values())
        pre = trial["pre"]
        post = trial["post"]
        control = trial["control"]
        assert pre["first_open_error"] == post["first_open_error"] == "input/output error"
        assert pre["reopen_error"] == (
            'pebble: comparer name from file "" != comparer name from options '
            '"leveldb.BytewiseComparator"'
        )
        assert pre["second_reopen_error"] == pre["reopen_error"]
        assert pre["after_second_reopen_sha256"] == pre["after_injection_sha256"]
        assert post["reopen_error"] == ""
        assert post["value"] == "value"
        assert post["second_reopen_error"] == ""
        assert post["second_value"] == "value"
        assert control["injected"] is False
        assert control["first_open_error"] == ""
        assert control["reopen_error"] == ""
        assert control["value"] == "value"
        assert control["second_reopen_error"] == ""
        assert control["second_value"] == "value"


def test_probe_has_no_expected_outcome_input_or_assertions() -> None:
    probe = (ROOT / "native" / "qwen-new-pebble-options-probe_test.go").read_text(
        encoding="utf-8"
    )
    assert "QWEN_NEW_PEBBLE_EXPECT_REOPEN" not in probe
    assert "Expected" not in probe
    assert "expected pre-fix" not in probe
    assert "expected post-fix" not in probe


def test_manuscript_seeded_fault_table_matches_json() -> None:
    data = json.loads(
        (ROOT / "paper" / "figures" / "qwen-new-pebble-seeded.json").read_text(
            encoding="utf-8"
        )
    )
    manuscript = (ROOT / "paper" / "sections" / "evaluation.tex").read_text(
        encoding="utf-8"
    )
    assert data["golden_manifest_sha256"] in manuscript
    assert "Pre-fix  & Torn write & \\code{EIO} & Comparer mismatch & Unavailable" in manuscript
    assert "Post-fix & Torn write & \\code{EIO} & Success & \\code{value}" in manuscript
    assert "Pre-fix  & None & Success & Success & \\code{value}" in manuscript
    assert "Each row reproduced 3/3 trials" in manuscript
    assert "neither a physical crash-reachability result" in manuscript
