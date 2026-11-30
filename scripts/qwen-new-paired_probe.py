from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from crosslayer_contract.events import Trace
from crosslayer_contract.filesystem import (
    LINUX_SYNC_MINIMAL,
    UNCONSTRAINED,
    load_guarantee_configuration,
)
from crosslayer_contract.leveldb_adapter import golden_log_at, parse_golden_records, run_worker, validate_supported_probe
from run_leveldb_probe import evaluate_trace


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_paired(args: argparse.Namespace) -> dict[str, object]:
    if args.preload is None or not args.preload.is_file():
        raise ValueError("a Linux syscall-shim shared library is required")
    output = args.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    worker = args.worker.resolve()
    preload = args.preload.resolve()
    guarantee_config = load_guarantee_configuration(args.guarantee_config)
    modes = ("async", "sync") if args.mode == "both" else (args.mode,)
    pairs: dict[str, object] = {}
    for mode in modes:
        synchronous = mode == "sync"
        population = output / f"leveldb-probe-{mode}"
        population.mkdir()
        source = population / "source-db"
        trace_path = population / "trace.jsonl"
        populated = run_worker(
            worker,
            ("populate", str(source), str(args.count), mode, str(args.write_buffer)),
            db=source,
            trace=trace_path,
            preload=preload,
            timeout=args.timeout,
        )
        (population / "populate.stdout.jsonl").write_text(populated.stdout, encoding="utf-8")
        (population / "populate.stderr.txt").write_text(populated.stderr, encoding="utf-8")
        if populated.returncode != 0:
            raise RuntimeError(f"{mode} populate failed with exit code {populated.returncode}: {populated.stderr.strip()}")
        records = parse_golden_records(populated.stdout)
        trace = Trace.from_jsonl(trace_path)
        validate_supported_probe(trace, golden_log_at(records, trace, len(trace.events), synchronous=synchronous, require_complete=True))
        runs: dict[str, object] = {}
        for profile in (UNCONSTRAINED, LINUX_SYNC_MINIMAL):
            run_output = output / f"leveldb-probe-{mode}-{profile.name}"
            runs[profile.name] = {**evaluate_trace(
                run_output,
                run_output / "snapshot",
                trace,
                records,
                worker=worker,
                preload=preload,
                synchronous=synchronous,
                profile=profile,
                max_cuts=args.max_cuts,
                max_outcomes=args.max_outcomes,
                timeout=args.timeout,
                populate_stderr=populated.stderr,
                guarantee_config=(
                    guarantee_config if profile.name == LINUX_SYNC_MINIMAL.name else None
                ),
            ), "directory": run_output.name}
        unconstrained = runs["unconstrained"]
        constrained = runs["linux-sync-minimal"]
        equal_trace = (
            unconstrained["trace_sha256"] == constrained["trace_sha256"]
            and unconstrained["crash_cuts"] == constrained["crash_cuts"]
        )
        if not equal_trace:
            raise RuntimeError(f"{mode} paired runs did not use an identical trace and cut set")
        pairs[mode] = {
            "fresh_population": True,
            "equal_trace": equal_trace,
            "trace_sha256": unconstrained["trace_sha256"],
            "population_trace_sha256": _sha256(trace_path),
            "population_records_sha256": _sha256(population / "populate.stdout.jsonl"),
            "crash_cuts": unconstrained["crash_cuts"],
            "runs": runs,
        }
    result = {
        "schema": "crosslayer-fresh-paired-probe-v2",
        "worker_sha256": _sha256(worker),
        "preload_sha256": _sha256(preload),
        "guarantee_config": guarantee_config.to_dict(),
        "pairs": pairs,
        "interpretation": (
            "Each profile is enumerated and materially evaluated from the same freshly recorded trace and cut set. "
            "The constrained run applies necessary Linux closure before enumeration; reachability remains unproven."
        ),
    }
    (output / "paired-summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--write-buffer", type=int, default=65536)
    parser.add_argument("--mode", choices=("async", "sync", "both"), default="both")
    parser.add_argument("--max-cuts", type=int, default=32)
    parser.add_argument("--max-outcomes", type=int, default=2048)
    parser.add_argument(
        "--guarantee-config",
        type=Path,
        default=Path("config/qwen-new-filesystem-guarantees.json"),
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()
    try:
        result = run_paired(args)
    except (ValueError, RuntimeError) as exc:
        parser.exit(1, f"error: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    failed = False
    for pair in result["pairs"].values():
        for run in pair["runs"].values():
            failed = failed or bool(run["counts"].get("evaluation_error", 0)) or bool(run["counts"].get("enumeration_error", 0))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
