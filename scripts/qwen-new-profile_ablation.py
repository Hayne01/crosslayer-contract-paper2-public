from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

from crosslayer_contract.events import Trace
from crosslayer_contract.filesystem import LINUX_SYNC_MINIMAL, UNCONSTRAINED
from crosslayer_contract.leveldb_adapter import parse_golden_records


def _load_verifier():
    path = Path(__file__).with_name("qwen-new-verify_results.py")
    spec = importlib.util.spec_from_file_location("qwen_new_verify_results", path)
    if spec is None or spec.loader is None:
        raise ValueError("cannot load deterministic revalidator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyze(run_root: Path, *, worker: Path, preload: Path, max_cuts: int = 32, max_outcomes: int = 2048) -> dict[str, object]:
    paired_path = run_root / "paired-summary.json"
    if not paired_path.is_file():
        raise ValueError("fresh paired evidence is required; archived post-hoc filtering is not accepted")
    paired = json.loads(paired_path.read_text(encoding="utf-8"))
    if paired.get("schema") != "crosslayer-fresh-paired-probe-v2":
        raise ValueError("invalid fresh paired probe schema")
    verifier = _load_verifier()
    modes: dict[str, object] = {}
    for mode in ("async", "sync"):
        pair = paired["pairs"].get(mode)
        if pair is None:
            continue
        runs = pair["runs"]
        unconstrained = runs["unconstrained"]
        constrained = runs["linux-sync-minimal"]
        if not pair["equal_trace"] or unconstrained["trace_sha256"] != constrained["trace_sha256"]:
            raise ValueError(f"{mode}: paired profiles do not share an identical trace")
        if unconstrained["crash_cuts"] != constrained["crash_cuts"]:
            raise ValueError(f"{mode}: paired profiles do not share an identical cut set")
        population = run_root / f"leveldb-probe-{mode}"
        population_trace = population / "trace.jsonl"
        population_records = population / "populate.stdout.jsonl"
        if _sha256(population_trace) != pair["population_trace_sha256"] or _sha256(population_records) != pair["population_records_sha256"]:
            raise ValueError(f"{mode}: original population hash mismatch")
        expected_trace = Trace.from_jsonl(population_trace)
        expected_records = parse_golden_records(population_records.read_text(encoding="utf-8"))
        verified_runs: dict[str, object] = {}
        for label, archived in (("unconstrained", unconstrained), ("linux_sync_minimal", constrained)):
            directory = run_root / str(archived["directory"])
            expected_profile = UNCONSTRAINED if label == "unconstrained" else LINUX_SYNC_MINIMAL
            verification = verifier.verify_run(
                directory,
                expected_profile=expected_profile,
                max_cuts=max_cuts,
                max_outcomes=max_outcomes,
                worker=worker,
                preload=preload,
            )
            if verification["status"] != "pass":
                raise ValueError(f"{directory.name}: deterministic revalidation failed: {verification['errors'][:3]}")
            if verification["enumeration_errors"] or verification["evaluation_errors"]:
                raise ValueError(f"{directory.name}: revalidation contains enumeration or evaluation errors")
            if archived["counts"] != verification["counts"]:
                raise ValueError(f"{directory.name}: paired-summary counts differ from verified result rows")
            if archived["trace_sha256"] != verification["trace_sha256"] or archived["crash_cuts"] != json.loads((directory / "summary.json").read_text(encoding="utf-8"))["crash_cuts"]:
                raise ValueError(f"{directory.name}: paired-summary trace or cuts differ from verified run")
            if Trace.from_jsonl(directory / "trace.jsonl") != expected_trace:
                raise ValueError(f"{directory.name}: evaluated trace differs from the original population")
            if parse_golden_records((directory / "populate.stdout.jsonl").read_text(encoding="utf-8")) != expected_records:
                raise ValueError(f"{directory.name}: golden records differ from the original population")
            results = directory / str(archived["results"])
            verification_path = directory / "verification.json"
            verification_path.write_text(json.dumps(verification, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            verified_runs[label] = {
                "profile": archived["profile"],
                "counts": verification["counts"],
                "results_sha256": _sha256(results),
                "verification_sha256": _sha256(verification_path),
                "verification": verification,
            }
        modes[mode] = {
            "fresh_population": pair["fresh_population"],
            "equal_trace": pair["equal_trace"],
            "trace_sha256": pair["trace_sha256"],
            "crash_cuts": pair["crash_cuts"],
            **verified_runs,
        }
    return {
        "schema": "crosslayer-fresh-profile-ablation-v4",
        "paired_summary_sha256": _sha256(paired_path),
        "profiles": {"unconstrained": UNCONSTRAINED.to_dict(), "linux_sync_minimal": LINUX_SYNC_MINIMAL.to_dict()},
        "modes": modes,
        "interpretation": (
            "Both profiles are freshly enumerated and evaluated from the same trace and cut set. "
            "The Linux profile applies necessary synchronization closure before enumeration; "
            "counts do not establish physical reachability."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path, required=True)
    parser.add_argument("--max-cuts", type=int, default=32)
    parser.add_argument("--max-outcomes", type=int, default=2048)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = analyze(args.run_root, worker=args.worker, preload=args.preload, max_cuts=args.max_cuts, max_outcomes=args.max_outcomes)
    except ValueError as exc:
        parser.exit(1, f"error: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
