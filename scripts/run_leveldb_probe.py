from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from crosslayer_contract.enumerate import crash_cuts, enumerate_outcomes
from crosslayer_contract.events import Trace
from crosslayer_contract.leveldb_adapter import check_recovery, golden_log_at, outcome_to_dict, parse_golden_records, run_worker
from crosslayer_contract.materialize import materialize_crash_image, render_crash_files


def select_cuts(cuts: list[int], maximum: int) -> list[int]:
    if maximum < 1:
        raise ValueError("max-cuts must be positive")
    if len(cuts) <= maximum:
        return cuts
    indices = sorted({round(index * (len(cuts) - 1) / (maximum - 1)) for index in range(maximum)}) if maximum > 1 else [len(cuts) // 2]
    return [cuts[index] for index in indices]


def run_probe(args: argparse.Namespace) -> dict[str, object]:
    if args.preload is None or not args.preload.is_file():
        raise ValueError("a Linux syscall-shim shared library is required")
    output = args.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    snapshot = output / "snapshot"
    snapshot.mkdir()
    source = output / "source-db"
    trace_path = output / "trace.jsonl"
    worker = args.worker.resolve()
    preload = args.preload.resolve()
    populated = run_worker(
        worker,
        ("populate", str(source), str(args.count), "sync" if args.sync else "async", str(args.write_buffer)),
        db=source,
        trace=trace_path,
        preload=preload,
        timeout=args.timeout,
    )
    (output / "populate.stdout.jsonl").write_text(populated.stdout, encoding="utf-8")
    (output / "populate.stderr.txt").write_text(populated.stderr, encoding="utf-8")
    if populated.returncode != 0:
        raise RuntimeError(f"populate failed with exit code {populated.returncode}: {populated.stderr.strip()}")
    records = parse_golden_records(populated.stdout)
    trace = Trace.from_jsonl(trace_path)
    all_cuts = crash_cuts(trace)
    cuts = select_cuts(all_cuts, args.max_cuts)
    counts: Counter[str] = Counter()
    result_path = output / "results.jsonl"
    with result_path.open("w", encoding="utf-8", newline="\n") as handle:
        for cut in cuts:
            prefix = Trace(trace.events[:cut])
            log = golden_log_at(records, prefix, cut, synchronous=args.sync)
            try:
                outcomes = list(enumerate_outcomes(prefix, cut, max_outcomes=args.max_outcomes))
            except ValueError as exc:
                counts["enumeration_error"] += 1
                handle.write(json.dumps({"cut": cut, "evaluation_error": str(exc)}, sort_keys=True) + "\n")
                continue
            for outcome in outcomes:
                image = output / "images" / f"cut-{cut:06d}-outcome-{outcome.index:06d}"
                record: dict[str, object] = {"cut": cut, **outcome_to_dict(outcome)}
                try:
                    manifest = materialize_crash_image(snapshot, prefix, outcome.durability, image)
                    record["manifest"] = manifest.to_dict()
                    expected_files, _ = render_crash_files(snapshot, prefix, outcome.durability)
                    check = check_recovery(worker, image, log, expected_files=expected_files, preload=preload, timeout=args.timeout)
                    record.update(
                        {
                            "classification": check.classification.value,
                            "reasons": list(check.result.reasons),
                            "legal_set_size": check.result.legal_set_size,
                            "actual": {key.hex(): value.hex() for key, value in check.actual.items()},
                            "second_actual": None if check.second_actual is None else {key.hex(): value.hex() for key, value in check.second_actual.items()},
                            "recovery_error": check.recovery_error,
                            "idempotent": check.idempotent,
                            "engine_replay": check.replay.to_dict(),
                        }
                    )
                    counts[check.classification.value] += 1
                    if check.idempotent is False:
                        counts["idempotence_failure"] += 1
                    if check.recovery_error and not any(mutation.durable_required for mutation in log.mutations):
                        counts["unrequired_recovery_error"] += 1
                except Exception as exc:
                    counts["evaluation_error"] += 1
                    record["evaluation_error"] = f"{type(exc).__name__}: {exc}"
                handle.write(json.dumps(record, sort_keys=True) + "\n")
                handle.flush()
    summary = {
        "trace_events": len(trace.events),
        "crash_cuts_total": len(all_cuts),
        "crash_cuts_selected": len(cuts),
        "crash_cuts_omitted": len(all_cuts) - len(cuts),
        "counts": dict(sorted(counts.items())),
        "results": str(result_path),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--write-buffer", type=int, default=65536)
    parser.add_argument("--sync", action="store_true")
    parser.add_argument("--max-cuts", type=int, default=32)
    parser.add_argument("--max-outcomes", type=int, default=64)
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()
    try:
        summary = run_probe(args)
    except (ValueError, RuntimeError) as exc:
        parser.exit(1, f"error: {exc}\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if summary["counts"].get("evaluation_error", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
