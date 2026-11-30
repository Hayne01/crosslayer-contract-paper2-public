from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
from typing import Mapping, Sequence

from crosslayer_contract.enumerate import crash_cuts, enumerate_outcomes
from crosslayer_contract.events import Trace
from crosslayer_contract.filesystem import (
    GuaranteeConfiguration,
    GuaranteeProfile,
    LINUX_SYNC_MINIMAL,
    UNCONSTRAINED,
    load_guarantee_configuration,
)
from crosslayer_contract.leveldb_adapter import (
    SUPPORTED_SUBSET,
    check_recovery,
    golden_log_at,
    outcome_to_dict,
    parse_golden_records,
    run_worker,
    validate_supported_probe,
)
from crosslayer_contract.materialize import materialize_crash_image, render_crash_files


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def select_cuts(cuts: list[int], maximum: int) -> list[int]:
    if maximum < 1:
        raise ValueError("max-cuts must be positive")
    if len(cuts) <= maximum:
        return cuts
    indices = sorted({round(index * (len(cuts) - 1) / (maximum - 1)) for index in range(maximum)}) if maximum > 1 else [len(cuts) // 2]
    return [cuts[index] for index in indices]


def evaluate_trace(
    output: Path,
    snapshot: Path,
    trace: Trace,
    records: Sequence[Mapping[str, object]],
    *,
    worker: Path,
    preload: Path,
    synchronous: bool,
    profile: GuaranteeProfile,
    max_cuts: int,
    max_outcomes: int,
    timeout: float,
    output_ready: bool = False,
    populate_stderr: str = "",
    guarantee_config: GuaranteeConfiguration | None = None,
) -> dict[str, object]:
    output = output.resolve()
    if not output_ready and output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
    snapshot.mkdir(exist_ok=True)
    trace_path = output / "trace.jsonl"
    trace.to_jsonl(trace_path)
    (output / "populate.stdout.jsonl").write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records), encoding="utf-8"
    )
    (output / "populate.stderr.txt").write_text(populate_stderr, encoding="utf-8")
    full_log = golden_log_at(records, trace, len(trace.events), synchronous=synchronous, require_complete=True)
    validate_supported_probe(trace, full_log)
    all_cuts = crash_cuts(trace)
    cuts = select_cuts(all_cuts, max_cuts)
    honor_syncs = profile.file_sync_closure
    counts: Counter[str] = Counter()
    result_path = output / "results.jsonl"
    with result_path.open("w", encoding="utf-8", newline="\n") as handle:
        for cut in cuts:
            prefix = Trace(trace.events[:cut])
            log = golden_log_at(records, prefix, cut, synchronous=synchronous)
            try:
                outcomes = list(enumerate_outcomes(prefix, cut, max_outcomes=max_outcomes, profile=profile))
            except ValueError as exc:
                counts["enumeration_error"] += 1
                handle.write(json.dumps({"cut": cut, "evaluation_error": str(exc)}, sort_keys=True) + "\n")
                continue
            for outcome in outcomes:
                image = output / "images" / f"cut-{cut:06d}-outcome-{outcome.index:06d}"
                record: dict[str, object] = {"cut": cut, "profile": profile.to_dict(), **outcome_to_dict(outcome)}
                if guarantee_config is not None:
                    record["guarantee_config"] = guarantee_config.to_dict()
                    record["reachability_assessment"] = guarantee_config.assess(outcome.durability.namespace_outcomes)
                try:
                    manifest = materialize_crash_image(snapshot, prefix, outcome.durability, image, honor_syncs=honor_syncs)
                    record["manifest"] = manifest.to_dict()
                    expected_files, _ = render_crash_files(snapshot, prefix, outcome.durability, honor_syncs=honor_syncs)
                    recovery_name = f"cut-{cut:06d}-outcome-{outcome.index:06d}"
                    recovery_image = output / "recovery-images" / recovery_name
                    first_recovery_image = output / "first-recovery-images" / recovery_name
                    shutil.copytree(image, recovery_image)
                    check = check_recovery(
                        worker,
                        recovery_image,
                        log,
                        expected_files=expected_files,
                        preload=preload,
                        timeout=timeout,
                        first_snapshot=first_recovery_image,
                    )
                    record.update(
                        {
                            "recovery_image": recovery_image.relative_to(output).as_posix(),
                            "first_recovery_image": first_recovery_image.relative_to(output).as_posix(),
                            "classification": check.classification.value,
                            "reasons": list(check.result.reasons),
                            "legal_set_size": check.result.legal_set_size,
                            "actual": {key.hex(): value.hex() for key, value in check.actual.items()},
                            "second_actual": None if check.second_actual is None else {key.hex(): value.hex() for key, value in check.second_actual.items()},
                            "recovery_error": check.recovery_error,
                            "second_recovery_error": check.second_recovery_error,
                            "second_returncode": check.second_returncode,
                            "first_returncode": check.first_returncode,
                            "first_stdout": check.first_stdout,
                            "first_stderr": check.first_stderr,
                            "second_stdout": check.second_stdout,
                            "second_stderr": check.second_stderr,
                            "diagnostic_code": check.diagnostic_code,
                            "diagnostic_policy_version": check.diagnostic_policy_version,
                            "recovery_stability_policy_version": check.recovery_stability_policy_version,
                            "pre_namespace_sha256": check.pre_namespace_sha256,
                            "first_namespace_sha256": check.first_namespace_sha256,
                            "second_namespace_sha256": check.second_namespace_sha256,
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
        "profile": profile.to_dict(),
        "guarantee_config": None if guarantee_config is None else guarantee_config.to_dict(),
        "supported_subset": SUPPORTED_SUBSET,
        "synchronous": synchronous,
        "trace_sha256": hashlib.sha256(trace_path.read_bytes()).hexdigest(),
        "trace_events": len(trace.events),
        "worker_sha256": _sha256(worker),
        "preload_sha256": None if preload is None else _sha256(preload),
        "worker_timeout": timeout,
        "crash_cuts": cuts,
        "max_cuts": max_cuts,
        "max_outcomes": max_outcomes,
        "crash_cuts_total": len(all_cuts),
        "crash_cuts_selected": len(cuts),
        "crash_cuts_omitted": len(all_cuts) - len(cuts),
        "counts": dict(sorted(counts.items())),
        "results": result_path.relative_to(output).as_posix(),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def run_probe(args: argparse.Namespace) -> dict[str, object]:
    if args.preload is None or not args.preload.is_file():
        raise ValueError("a Linux syscall-shim shared library is required")
    profile = LINUX_SYNC_MINIMAL if args.profile == "linux-sync-minimal" else UNCONSTRAINED
    guarantee_config = (
        load_guarantee_configuration(args.guarantee_config)
        if profile.name == LINUX_SYNC_MINIMAL.name
        else None
    )
    output = args.output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True)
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
    if populated.returncode != 0:
        raise RuntimeError(f"populate failed with exit code {populated.returncode}: {populated.stderr.strip()}")
    records = parse_golden_records(populated.stdout)
    trace = Trace.from_jsonl(trace_path)
    return evaluate_trace(
        output,
        output / "snapshot",
        trace,
        records,
        worker=worker,
        preload=preload,
        synchronous=args.sync,
        profile=profile,
        max_cuts=args.max_cuts,
        max_outcomes=args.max_outcomes,
        timeout=args.timeout,
        output_ready=True,
        populate_stderr=populated.stderr,
        guarantee_config=guarantee_config,
    )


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
    parser.add_argument("--profile", choices=("linux-sync-minimal", "unconstrained"), default="linux-sync-minimal")
    parser.add_argument(
        "--guarantee-config",
        type=Path,
        default=Path("config/qwen-new-filesystem-guarantees.json"),
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()
    try:
        summary = run_probe(args)
    except (ValueError, RuntimeError) as exc:
        parser.exit(1, f"error: {exc}\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if summary["counts"].get("evaluation_error", 0) or summary["counts"].get("enumeration_error", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
