from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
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
    assert data["schema"] == "crosslayer-pebble-seeded-fault-v3"
    assert data["sources"]["pre"]["commit"] == data["pre_commit"]
    assert data["sources"]["post"]["commit"] == data["post_commit"]
    assert data["sources"]["pre"]["tree"] == "ebf3d8bf748c2aaa6452d7ef34e797db98029731"
    assert data["sources"]["post"]["tree"] == "152a65121dc811b5bd9ca8c71128e043c2f4b212"
    assert all(source["clean_worktree_before_probe"] for source in data["sources"].values())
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
        assert pre["source"]["commit"] == data["pre_commit"]
        assert post["source"]["commit"] == data["post_commit"]
        assert control["source"]["commit"] == data["pre_commit"]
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


def _git_source(root: Path) -> str:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    (root / "open.go").write_text("package pebble\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "open.go"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "fixture"], check=True)
    return subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()


def test_verify_source_authenticates_clean_commit(tmp_path: Path) -> None:
    commit = _git_source(tmp_path)
    result = seeded.verify_source(tmp_path, commit)
    assert result["commit"] == commit
    assert result["clean_worktree_before_probe"] is True
    assert len(result["tree"]) == 40
    assert len(result["open_go_sha256"]) == 64


def test_verify_source_rejects_wrong_commit(tmp_path: Path) -> None:
    _git_source(tmp_path)
    try:
        seeded.verify_source(tmp_path, "0" * 40)
    except RuntimeError as error:
        assert "does not match expected" in str(error)
    else:
        raise AssertionError("wrong source commit was accepted")


def test_verify_source_rejects_dirty_worktree(tmp_path: Path) -> None:
    commit = _git_source(tmp_path)
    (tmp_path / "open.go").write_text("package pebble\n// dirty\n", encoding="utf-8")
    try:
        seeded.verify_source(tmp_path, commit)
    except RuntimeError as error:
        assert "must be clean" in str(error)
    else:
        raise AssertionError("dirty source worktree was accepted")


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
