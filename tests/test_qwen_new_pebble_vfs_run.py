from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "qwen_new_pebble_vfs_run",
    ROOT / "scripts" / "qwen-new-pebble_vfs_run.py",
)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def git(source: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(source), *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def init_source(source: Path) -> tuple[str, str]:
    source.mkdir()
    (source / "open.go").write_bytes(b"package pebble\n")
    git(source, "init", "-q")
    git(source, "-c", "core.autocrlf=false", "add", "-A")
    git(
        source,
        "-c",
        "user.name=Qwen New Test",
        "-c",
        "user.email=qwen-new@example.invalid",
        "commit",
        "-q",
        "-m",
        "fixture",
    )
    return git(source, "rev-parse", "HEAD"), git(source, "rev-parse", "HEAD^{tree}")


def test_default_cuts_include_named_transitions_and_sst_creation() -> None:
    events = [
        {"seq": 1, "op": "write", "path": "LOG"},
        {"seq": 2, "op": "rename", "path": "CURRENT"},
        {"seq": 3, "op": "create", "path": "000005.sst"},
        {"seq": 4, "op": "rename", "path": "OPTIONS-000003"},
    ]
    assert runner.select_cuts(events, None) == [0, 1, 2, 3, 4]


def test_explicit_cuts_are_sorted_deduplicated_and_bounded() -> None:
    events = [{"seq": 1, "op": "sync", "path": "."}]
    assert runner.select_cuts(events, [1, 0, 1]) == [0, 1]
    with pytest.raises(ValueError, match="between 0 and 1"):
        runner.select_cuts(events, [2])
    with pytest.raises(ValueError, match="between 0 and 1"):
        runner.select_cuts(events, [-1])


def test_trace_validation_rejects_wrong_schema_and_sequence() -> None:
    with pytest.raises(ValueError, match="unsupported trace schema"):
        runner.validate_trace({"schema": "other", "events": []})
    with pytest.raises(ValueError, match="events must be a list"):
        runner.validate_trace({"schema": "crosslayer-pebble-vfs-trace-v1"})
    with pytest.raises(ValueError, match="invalid event sequence"):
        runner.validate_trace(
            {"schema": "crosslayer-pebble-vfs-trace-v1", "events": [{"seq": 2}]}
        )


def test_worktree_tree_detects_modified_and_untracked_files(tmp_path: Path) -> None:
    source = tmp_path / "source"
    _, tree = init_source(source)
    assert runner.worktree_tree(source) == tree
    (source / "open.go").write_bytes(b"package changed\n")
    assert runner.worktree_tree(source) != tree
    (source / "open.go").write_bytes(b"package pebble\n")
    (source / "untracked").write_bytes(b"new\n")
    assert runner.worktree_tree(source) != tree


def test_verify_source_accepts_exact_extracted_tree_without_mutating_index(tmp_path: Path) -> None:
    source = tmp_path / "source"
    commit, tree = init_source(source)
    git(source, "update-ref", "-d", "HEAD")
    before = (source / ".git" / "index").read_bytes()
    verified, info = runner.verify_source(source, commit, tree)
    assert verified == source.resolve()
    assert info["tree"] == tree
    assert info["source_verified_before_probe"] is True
    assert (source / ".git" / "index").read_bytes() == before


def test_verify_source_rejects_tree_mismatch_and_later_mutation(tmp_path: Path) -> None:
    source = tmp_path / "source"
    commit, tree = init_source(source)
    git(source, "update-ref", "-d", "HEAD")
    with pytest.raises(RuntimeError, match="does not match expected"):
        runner.verify_source(source, commit, "0" * 40)
    _, info = runner.verify_source(source, commit, tree)
    (source / "open.go").write_text("package changed\n", encoding="utf-8")
    assert runner.worktree_tree(source) != info["tree"]


def test_tree_comparison_allows_only_executable_bit_changes(tmp_path: Path) -> None:
    source = tmp_path / "source"
    init_source(source)
    script = source / "tool.sh"
    script.write_bytes(b"#!/bin/sh\n")
    git(source, "-c", "core.autocrlf=false", "add", "tool.sh")
    git(source, "update-index", "--chmod=+x", "tool.sh")
    git(
        source,
        "-c",
        "user.name=Qwen New Test",
        "-c",
        "user.email=qwen-new@example.invalid",
        "commit",
        "-q",
        "-m",
        "executable fixture",
    )
    expected = git(source, "rev-parse", "HEAD^{tree}")
    os.chmod(script, 0o644)
    actual = runner.worktree_tree(source)
    assert runner.allowed_tree_mode_differences(source, expected, actual) == ["tool.sh"]
    _, info = runner.verify_source(source, git(source, "rev-parse", "HEAD"), expected)
    assert info["tree"] == expected
    assert info["worktree_tree"] == actual
    assert info["executable_bit_only_differences"] == ["tool.sh"]
    script.write_bytes(b"#!/bin/sh\necho changed\n")
    changed = runner.worktree_tree(source)
    with pytest.raises(RuntimeError, match="content differs"):
        runner.allowed_tree_mode_differences(source, expected, changed)


def test_verify_source_rejects_wrong_commit_and_dirty_worktree(tmp_path: Path) -> None:
    source = tmp_path / "source"
    commit, _ = init_source(source)
    with pytest.raises(RuntimeError, match="does not match expected"):
        runner.verify_source(source, "0" * 40, None)
    (source / "untracked").write_text("new\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="worktree must be clean"):
        runner.verify_source(source, commit, None)
