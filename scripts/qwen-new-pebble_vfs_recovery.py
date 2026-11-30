from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


VOLATILE_ROOT_FILES = {"LOCK", "LOG", "LOG.old"}


def is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def compare_recovery(result: dict[str, Any]) -> dict[str, Any]:
    if result.get("schema") != "crosslayer-pebble-vfs-probe-v1":
        raise ValueError("unsupported observation schema")
    observations = result.get("observations")
    if not isinstance(observations, list) or len(observations) != 2:
        raise ValueError("exactly two recovery observations are required")

    def successful(observation: dict[str, Any]) -> bool:
        return (
            observation.get("open_error", "") == ""
            and observation.get("read_error", "") == ""
            and observation.get("close_error", "") == ""
            and isinstance(observation.get("values"), dict)
        )

    first, second = observations
    if not all(isinstance(observation, dict) for observation in observations):
        raise ValueError("recovery observations must be objects")
    if not all(isinstance(observation.get("open_error", ""), str) for observation in observations):
        raise ValueError("open_error must be a string")
    if not all(isinstance(observation.get("namespace_sha256", {}), dict) for observation in observations):
        raise ValueError("namespace_sha256 must be an object")
    checks = {
        "first_observation_well_formed": isinstance(first.get("values"), dict) or bool(first.get("open_error")),
        "two_restarts_recorded": len(observations) == 2,
    }
    status = "unstable_or_evaluation_error"
    if first.get("open_error") and first["open_error"] == second.get("open_error"):
        before = first.get("namespace_sha256", {})
        after = second.get("namespace_sha256", {})
        drift = {
            name
            for name in set(before) | set(after)
            if before.get(name) != after.get(name)
        }
        regular_drift = all(
            name in VOLATILE_ROOT_FILES
            and is_sha256(before.get(name))
            and is_sha256(after.get(name))
            for name in drift
        )
        checks["failed_open_error_is_stable"] = True
        checks["protected_namespace_is_stable"] = regular_drift
        checks["failed_open_has_no_successful_recovery"] = not second.get("values")
        if regular_drift and not second.get("values"):
            status = "stable_open_failure"
    elif successful(first) and successful(second):
        checks["logical_state_is_stable"] = first["values"] == second["values"]
        if first["values"] == second["values"]:
            status = "stable_success"

    return {
        "schema": "crosslayer-pebble-vfs-recovery-v1",
        "status": status,
        "checks": checks,
        "namespace_drift_allowed": sorted(VOLATILE_ROOT_FILES),
        "scope": "Two-restart policy stability only. Stable success is not a proof of durability; stable failure is not automatically a contract violation or a reachable defect.",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = json.loads(args.result.read_text(encoding="utf-8"))
    try:
        report = compare_recovery(result)
    except ValueError as exc:
        report = {
            "schema": "crosslayer-pebble-vfs-recovery-v1",
            "status": "evaluation_error",
            "error": str(exc),
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report))
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "checks": report["checks"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
