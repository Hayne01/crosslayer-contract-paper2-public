from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "qwen_new_pebble_vfs_recovery",
    ROOT / "scripts" / "qwen-new-pebble_vfs_recovery.py",
)
assert SPEC is not None and SPEC.loader is not None
recovery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recovery)
compare_recovery = recovery.compare_recovery


def result(observations: list[dict[str, object]]) -> dict[str, object]:
    return {"schema": "crosslayer-pebble-vfs-probe-v1", "observations": observations}


def success(values: dict[str, str]) -> dict[str, object]:
    return {"values": values, "namespace_sha256": {"CURRENT": "a" * 64}}


def test_stable_success_requires_identical_logical_state() -> None:
    report = compare_recovery(result([success({"key": "value"}), success({"key": "value"})]))
    assert report["status"] == "stable_success"
    assert report["checks"]["logical_state_is_stable"] is True


def test_empty_successful_state_is_stable() -> None:
    report = compare_recovery(result([success({}), success({})]))
    assert report["status"] == "stable_success"


def test_missing_values_on_success_is_an_evaluation_error() -> None:
    observation = success({})
    del observation["values"]
    assert compare_recovery(result([observation, success({})]))["status"] == "unstable_or_evaluation_error"


def test_logical_state_change_is_not_stable_success() -> None:
    report = compare_recovery(result([success({"key": "old"}), success({"key": "new"})]))
    assert report["status"] == "unstable_or_evaluation_error"


def test_stable_failed_open_allows_only_regular_volatile_drift() -> None:
    first = {"open_error": "missing", "namespace_sha256": {"CURRENT": "a" * 64, "LOG": "b" * 64}}
    second = {"open_error": "missing", "namespace_sha256": {"CURRENT": "a" * 64, "LOG": "c" * 64}}
    report = compare_recovery(result([first, second]))
    assert report["status"] == "stable_open_failure"
    assert report["checks"]["protected_namespace_is_stable"] is True


def test_failed_open_namespace_mutation_is_not_stable() -> None:
    first = {"open_error": "missing", "namespace_sha256": {"CURRENT": "a" * 64}}
    second = {"open_error": "missing", "namespace_sha256": {"CURRENT": "b" * 64}}
    report = compare_recovery(result([first, second]))
    assert report["status"] == "unstable_or_evaluation_error"


def test_failed_open_nonregular_volatile_drift_is_not_stable() -> None:
    first = {"open_error": "missing", "namespace_sha256": {"LOG": "b" * 64}}
    second = {"open_error": "missing", "namespace_sha256": {"LOG": "non-regular:symlink"}}
    report = compare_recovery(result([first, second]))
    assert report["status"] == "unstable_or_evaluation_error"


def test_changed_failure_diagnostic_is_not_stable() -> None:
    first = {"open_error": "missing", "namespace_sha256": {}}
    second = {"open_error": "corrupt", "namespace_sha256": {}}
    assert compare_recovery(result([first, second]))["status"] == "unstable_or_evaluation_error"


def test_read_error_prevents_success_classification() -> None:
    first = success({"key": "value"})
    second = success({"key": "value"})
    second["read_error"] = "checksum mismatch"
    assert compare_recovery(result([first, second]))["status"] == "unstable_or_evaluation_error"


def test_missing_second_restart_is_an_error() -> None:
    with pytest.raises(ValueError, match="exactly two"):
        compare_recovery(result([success({"key": "value"})]))


def test_wrong_schema_is_an_error() -> None:
    with pytest.raises(ValueError, match="unsupported"):
        compare_recovery({"schema": "other", "observations": []})


def test_input_is_not_mutated() -> None:
    observation = success({"key": "value"})
    original = copy.deepcopy(observation)
    compare_recovery(result([observation, copy.deepcopy(observation)]))
    assert observation == original
