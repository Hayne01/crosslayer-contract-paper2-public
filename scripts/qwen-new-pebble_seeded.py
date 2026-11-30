from __future__ import annotations

import argparse
import atexit
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROBE = ROOT / "native" / "qwen-new-pebble-options-probe_test.go"


def run_command(
    command: list[str], *, env: dict[str, str], log_path: Path, cwd: Path
) -> None:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    log_path.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"command failed ({completed.returncode}); see {log_path}")


def verify_source(source: Path, expected_commit: str) -> dict[str, Any]:
    resolved = source.resolve(strict=True)

    def git(*arguments: str) -> str:
        completed = subprocess.run(
            ["git", "-C", str(resolved), *arguments],
            text=True,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"source verification failed for {resolved}: {completed.stderr.strip()}")
        return completed.stdout.strip()

    commit = git("rev-parse", "HEAD")
    if commit != expected_commit:
        raise RuntimeError(f"source HEAD {commit} does not match expected {expected_commit}")
    status = git("status", "--porcelain")
    if status:
        raise RuntimeError(f"source worktree must be clean before probe injection: {resolved}")
    return {
        "path": str(resolved),
        "commit": commit,
        "tree": git("rev-parse", "HEAD^{tree}"),
        "open_go_sha256": hashlib.sha256((resolved / "open.go").read_bytes()).hexdigest(),
        "clean_worktree_before_probe": True,
    }


def load_result(path: Path) -> dict[str, Any]:
    result = json.loads(path.read_text(encoding="utf-8"))
    required = {
        "injected",
        "first_open_error",
        "reopen_error",
        "second_reopen_error",
        "value",
        "second_value",
        "before_injection_sha256",
        "after_injection_sha256",
        "after_reopen_sha256",
        "after_second_reopen_sha256",
        "golden_manifest_sha256",
    }
    missing = required - result.keys()
    if missing:
        raise ValueError(f"result missing fields: {sorted(missing)}")
    return result


def added_files(before: dict[str, str], after: dict[str, str]) -> dict[str, str]:
    return {name: digest for name, digest in after.items() if name not in before}


def validate_trial(
    pre: dict[str, Any], post: dict[str, Any], control: dict[str, Any]
) -> dict[str, bool]:
    checks = {
        "same_golden_image": (
            pre["golden_manifest_sha256"]
            == post["golden_manifest_sha256"]
            == control["golden_manifest_sha256"]
        ),
        "same_pre_injection_namespace": (
            pre["before_injection_sha256"]
            == post["before_injection_sha256"]
            == control["before_injection_sha256"]
        ),
        "same_injected_error": (
            pre["first_open_error"] == post["first_open_error"] == "input/output error"
        ),
        "pre_fix_reopen_fails": (
            pre["injected"]
            and pre["reopen_error"] == 'pebble: comparer name from file "" != comparer name from options "leveldb.BytewiseComparator"'
            and pre["value"] == ""
        ),
        "pre_fix_failed_reopen_is_stable": (
            pre["reopen_error"] == pre["second_reopen_error"]
            and pre["after_reopen_sha256"] == pre["after_injection_sha256"]
            and pre["after_second_reopen_sha256"] == pre["after_injection_sha256"]
        ),
        "post_fix_reopen_succeeds": (
            post["injected"]
            and post["reopen_error"] == ""
            and post["value"] == "value"
            and post["second_reopen_error"] == ""
            and post["second_value"] == "value"
        ),
        "uninjected_pre_fix_control_succeeds": (
            not control["injected"]
            and control["first_open_error"] == ""
            and control["reopen_error"] == ""
            and control["value"] == "value"
            and control["second_reopen_error"] == ""
            and control["second_value"] == "value"
        ),
    }
    before = pre["before_injection_sha256"]
    pre_added = added_files(before, pre["after_injection_sha256"])
    post_added = added_files(before, post["after_injection_sha256"])
    pre_options = {name: digest for name, digest in pre_added.items() if name.startswith("OPTIONS-")}
    post_temp = {
        name: digest
        for name, digest in post_added.items()
        if name.startswith("temporary.") and name.endswith(".dbtmp")
    }
    checks["pre_fix_publishes_partial_final_options"] = len(pre_options) == 1
    checks["post_fix_writes_only_temporary_options"] = (
        len(post_temp) == 1
        and not any(name.startswith("OPTIONS-") for name in post_added)
    )
    checks["same_partial_options_bytes"] = (
        len(pre_options) == 1
        and len(post_temp) == 1
        and next(iter(pre_options.values())) == next(iter(post_temp.values()))
    )
    checks["post_fix_removes_temporary_on_reopen"] = not any(
        name.startswith("temporary.") and name.endswith(".dbtmp")
        for name in post["after_reopen_sha256"]
    )
    checks["post_fix_publishes_complete_options_on_reopen"] = any(
        name.startswith("OPTIONS-") and name not in before
        for name in post["after_reopen_sha256"]
    )
    return checks


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pre-source", type=Path, required=True)
    parser.add_argument("--post-source", type=Path, required=True)
    parser.add_argument("--pre-commit", default="b85224b9fa3053881a4e12120cb0aa1ed44fda91")
    parser.add_argument("--post-commit", default="58c7aae89a3c4617bce06e567d34eade0a54cd20")
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--probe", type=Path, default=DEFAULT_PROBE)
    parser.add_argument("--work-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--goproxy", default="https://proxy.golang.org,direct")
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be positive")
    for path in (args.pre_source, args.post_source, args.go, args.probe):
        if not path.exists():
            parser.error(f"path does not exist: {path}")
    pre_source = verify_source(args.pre_source, args.pre_commit)
    post_source = verify_source(args.post_source, args.post_commit)

    args.work_root.mkdir(parents=True, exist_ok=True)
    run_root = Path(tempfile.mkdtemp(prefix="qwen-new-pebble-seeded-", dir=args.work_root))
    golden = run_root / "golden"
    logs = run_root / "logs"
    logs.mkdir()
    for source in (args.pre_source, args.post_source):
        injected_probe = source / "qwen_new_seeded_test.go"
        shutil.copy2(args.probe, injected_probe)
        atexit.register(injected_probe.unlink, missing_ok=True)

    base_env = dict(os.environ)
    base_env["GOPROXY"] = args.goproxy
    base_env["QWEN_NEW_PEBBLE_GOLDEN"] = str(golden)
    go_version = subprocess.run(
        [str(args.go), "version"], text=True, capture_output=True, check=True
    ).stdout.strip()

    def run_case(
        *, label: str, source: Path, source_info: dict[str, Any], expected: str, inject: bool
    ) -> dict[str, Any]:
        case_root = run_root / label
        case_root.mkdir()
        result_path = case_root / "result.json"
        env = dict(base_env)
        env.update(
            {
                "QWEN_NEW_PEBBLE_WORK_ROOT": str(case_root / "work"),
                "QWEN_NEW_PEBBLE_RESULT": str(result_path),
                "QWEN_NEW_PEBBLE_INJECT": "1" if inject else "0",
            }
        )
        command = [
            str(args.go),
            "test",
            "-run",
            "^TestQwenNewOptionsCrash$",
            "-count=1",
            "-v",
            ".",
        ]
        run_command(command, env=env, log_path=logs / f"{label}.log", cwd=source)
        return {"expected": expected, "source": source_info, **load_result(result_path)}

    trials = []
    for index in range(1, args.trials + 1):
        pre = run_case(
            label=f"trial-{index}-pre",
            source=args.pre_source,
            source_info=pre_source,
            expected="failure",
            inject=True,
        )
        post = run_case(
            label=f"trial-{index}-post",
            source=args.post_source,
            source_info=post_source,
            expected="success",
            inject=True,
        )
        control = run_case(
            label=f"trial-{index}-control",
            source=args.pre_source,
            source_info=pre_source,
            expected="success",
            inject=False,
        )
        checks = validate_trial(pre, post, control)
        if not all(checks.values()):
            raise RuntimeError(f"trial {index} failed validation: {checks}")
        trials.append({"trial": index, "pre": pre, "post": post, "control": control, "checks": checks})

    output = {
        "schema": "crosslayer-pebble-seeded-fault-v3",
        "case": "Pebble #1243: interrupted OPTIONS write",
        "issue_url": "https://github.com/cockroachdb/pebble/issues/1243",
        "fix_url": "https://github.com/cockroachdb/pebble/pull/1264",
        "pre_commit": args.pre_commit,
        "post_commit": args.post_commit,
        "sources": {"pre": pre_source, "post": post_source},
        "go_version": go_version,
        "goproxy": args.goproxy,
        "trials": len(trials),
        "golden_manifest_sha256": trials[0]["pre"]["golden_manifest_sha256"],
        "results": trials,
        "validation": "all trials passed",
        "observation_policy": (
            "The probe receives no expected outcome and contains no expected-outcome assertions; "
            "the offline orchestrator attaches case labels after reading the raw observations."
        ),
        "evidence_scope": (
            "Deterministic VFS write-error injection on a real filesystem, with the same golden "
            "database image reused across pre-fix, post-fix, and uninjected controls. Source HEADs, "
            "tree IDs, clean pre-injection worktrees, and open.go hashes are authenticated before "
            "execution. This is not physical power-loss evidence and does not show CrossLayerCrash "
            "detecting the defect."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "run_root": str(run_root), "trials": len(trials)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
