from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
from typing import Mapping

from crosslayer_contract.enumerate import crash_cuts, enumerate_outcomes
from crosslayer_contract.events import DurabilityVector, Trace
from crosslayer_contract.filesystem import GuaranteeProfile, outcome_satisfies_profile
from crosslayer_contract.leveldb_adapter import (
    RECOVERY_STABILITY_POLICY_VERSION,
    golden_log_at,
    namespace_digest,
    namespace_snapshot,
    parse_golden_records,
    protected_namespace_digest,
    unexpected_recovery_paths,
)
from crosslayer_contract.leveldb_replay import replay_leveldb_files
from crosslayer_contract.materialize import render_crash_files
from crosslayer_contract.oracle import (
    DIAGNOSTIC_POLICY_VERSION,
    Classification,
    OracleResult,
    RecoveryOracle,
    diagnostic_code,
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _profile(raw: Mapping[str, object]) -> GuaranteeProfile:
    return GuaranteeProfile(
        name=str(raw["name"]),
        version=str(raw["version"]),
        file_sync_closure=bool(raw["file_sync_closure"]),
        directory_sync_closure=bool(raw["directory_sync_closure"]),
        description=str(raw["description"]),
        references=tuple(str(item) for item in raw["references"]),
        scope=str(raw["scope"]),
        claim=str(raw["claim"]),
    )


def _state(raw: object) -> dict[bytes, bytes]:
    if raw is None:
        return {}
    return {bytes.fromhex(key): bytes.fromhex(value) for key, value in raw.items()}


def _manifest_digest(files: Mapping[str, str]) -> str:
    digest = hashlib.sha256(b"crosslayer-namespace-v1\0")
    for name in sorted(files):
        relative = name.encode("utf-8")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(b"file")
        payload = bytes.fromhex(files[name])
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def _select_cuts(cuts: list[int], maximum: int) -> list[int]:
    if maximum < 1:
        raise ValueError("max-cuts must be positive")
    if len(cuts) <= maximum:
        return cuts
    indices = sorted({round(index * (len(cuts) - 1) / (maximum - 1)) for index in range(maximum)}) if maximum > 1 else [len(cuts) // 2]
    return [cuts[index] for index in indices]


def _base_result(log, replay) -> OracleResult:
    if replay.error is not None:
        if any(mutation.durable_required for mutation in log.mutations):
            return OracleResult(
                Classification.TRUE_VIOLATION,
                (f"engine replay predicts recovery error after durable requirement: {replay.error}",),
                0,
            )
        code = diagnostic_code(replay.error)
        if code is None:
            return OracleResult(
                Classification.ORACLE_POLICY_MISMATCH,
                (f"unrecognized recovery diagnostic under {DIAGNOSTIC_POLICY_VERSION}: {replay.error}",),
                0,
            )
        return OracleResult(Classification.PASS, (), 0)
    return RecoveryOracle().classify(replay.state, log, observed_seqnos=replay.seqnos)


def _with_stability(result: OracleResult, stable: bool, reason: str) -> OracleResult:
    if stable:
        return result
    classification = result.classification
    if classification != Classification.TRUE_VIOLATION:
        classification = Classification.ORACLE_POLICY_MISMATCH
    return OracleResult(classification, result.reasons + (reason,), result.legal_set_size)


def _safe_artifact(run: Path, relative: object, locator: str, errors: list[str]) -> Path | None:
    if not isinstance(relative, str):
        errors.append(f"{locator}: recovery snapshot path is not a string")
        return None
    candidate = (run / relative).resolve()
    try:
        candidate.relative_to(run)
    except ValueError:
        errors.append(f"{locator}: recovery snapshot path escapes run directory")
        return None
    if not candidate.is_dir():
        errors.append(f"{locator}: recovery snapshot directory is missing")
        return None
    return candidate


def verify_run(run: Path) -> dict[str, object]:
    run = run.resolve()
    errors: list[str] = []
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    trace = Trace.from_jsonl(run / "trace.jsonl")
    records = parse_golden_records((run / "populate.stdout.jsonl").read_text(encoding="utf-8"))
    profile = _profile(summary["profile"])
    if profile.digest() != summary["profile"]["digest"]:
        errors.append("profile digest mismatch")
    trace_digest = _sha256(run / "trace.jsonl")
    if trace_digest != summary["trace_sha256"]:
        errors.append("trace digest mismatch")
    if summary["trace_events"] != len(trace.events):
        errors.append("trace event count mismatch")
    all_cuts = crash_cuts(trace)
    expected_cuts = _select_cuts(all_cuts, int(summary["max_cuts"]))
    if summary["crash_cuts"] != expected_cuts:
        errors.append("selected crash cuts do not match deterministic selection")
    if summary["crash_cuts_total"] != len(all_cuts):
        errors.append("total crash-cut count mismatch")
    if summary["crash_cuts_selected"] != len(expected_cuts):
        errors.append("selected crash-cut count mismatch")
    if summary["crash_cuts_omitted"] != len(all_cuts) - len(expected_cuts):
        errors.append("omitted crash-cut count mismatch")
    rows = [json.loads(line) for line in (run / "results.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    by_cut: dict[int, list[dict[str, object]]] = defaultdict(list)
    evaluation_rows: dict[int, list[tuple[int, dict[str, object]]]] = defaultdict(list)
    counts: Counter[str] = Counter()
    snapshot = run / "snapshot"
    if any(path.is_file() for path in snapshot.rglob("*")):
        errors.append("supported empty-snapshot run has a nonempty snapshot")

    expected_outcomes: dict[int, list[object]] = {}
    enumeration_errors: dict[int, str] = {}
    for cut in expected_cuts:
        try:
            expected_outcomes[cut] = list(enumerate_outcomes(Trace(trace.events[:cut]), cut, max_outcomes=int(summary["max_outcomes"]), profile=profile))
        except Exception as exc:
            enumeration_errors[cut] = str(exc)
            counts["enumeration_error"] += 1

    for line_number, row in enumerate(rows, 1):
        try:
            cut = int(row["cut"])
        except Exception:
            errors.append(f"results.jsonl:{line_number}: row has no valid crash cut")
            continue
        if "evaluation_error" in row:
            evaluation_rows[cut].append((line_number, row))
            if cut not in enumeration_errors:
                counts["evaluation_error"] += 1
        else:
            by_cut[cut].append(row)

    for cut in sorted(set(by_cut) | set(evaluation_rows)):
        if cut not in expected_cuts:
            errors.append(f"cut {cut}: unexpected crash cut")
    for cut, message in enumeration_errors.items():
        observed = evaluation_rows.get(cut, [])
        if len(observed) != 1 or observed[0][1]["evaluation_error"] != message:
            errors.append(f"cut {cut}: enumeration error row does not match recomputed failure")
    for cut, observed in evaluation_rows.items():
        if cut not in enumeration_errors:
            for line_number, row in observed:
                errors.append(f"results.jsonl:{line_number}: evaluation error although enumeration succeeds: {row['evaluation_error']}")

    for cut in expected_cuts:
        if cut in enumeration_errors:
            continue
        expected = expected_outcomes[cut]
        observed = by_cut.get(cut, [])
        if len(observed) != len(expected):
            errors.append(f"cut {cut}: outcome count {len(observed)} != {len(expected)}")
        for outcome, row in zip(expected, observed):
            if int(row["index"]) != outcome.index:
                errors.append(f"cut {cut}: outcome index/order mismatch")
            if DurabilityVector(row["write_prefixes"], row["namespace_outcomes"], row["metadata_outcomes"]) != outcome.durability:
                errors.append(f"cut {cut}: outcome {outcome.index} durability vector mismatch")

    seen: set[tuple[object, ...]] = set()
    for line_number, row in enumerate(rows, 1):
        locator = f"results.jsonl:{line_number}"
        if "evaluation_error" in row:
            continue
        try:
            cut = int(row["cut"])
            if cut not in expected_cuts or cut in enumeration_errors:
                continue
            prefix = Trace(trace.events[:cut])
            durability = DurabilityVector(
                write_prefixes={str(key): int(value) for key, value in row["write_prefixes"].items()},
                namespace_outcomes={str(key): bool(value) for key, value in row["namespace_outcomes"].items()},
                metadata_outcomes={str(key): bool(value) for key, value in row["metadata_outcomes"].items()},
            )
            durability.validate(prefix)
            if not outcome_satisfies_profile(prefix, durability, profile):
                errors.append(f"{locator}: outcome violates its declared profile")
            if row["profile"] != summary["profile"]:
                errors.append(f"{locator}: row profile differs from summary")
            if row["evidence_origin"] != "materialized_crash_image" or row["reachability"] != "unproven":
                errors.append(f"{locator}: evidence origin or reachability label changed")
            identity = (
                cut,
                tuple(sorted(durability.write_prefixes.items())),
                tuple(sorted(durability.namespace_outcomes.items())),
                tuple(sorted(durability.metadata_outcomes.items())),
            )
            if identity in seen:
                errors.append(f"{locator}: duplicate durability vector")
            seen.add(identity)
            expected_files, persisted_bytes = render_crash_files(snapshot, prefix, durability, honor_syncs=profile.file_sync_closure)
            expected_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in expected_files.items()}
            expected_manifest = {"files": expected_hashes, "event_count": cut, "persisted_write_bytes": persisted_bytes}
            if row["manifest"] != expected_manifest:
                errors.append(f"{locator}: manifest does not match re-rendered files")
            name = f"cut-{cut:06d}-outcome-{int(row['index']):06d}"
            image = run / "images" / name
            first_image = _safe_artifact(run, row["first_recovery_image"], locator, errors)
            second_image = _safe_artifact(run, row["recovery_image"], locator, errors)
            if row["first_recovery_image"] != f"first-recovery-images/{name}" or row["recovery_image"] != f"recovery-images/{name}":
                errors.append(f"{locator}: recovery snapshot path does not match outcome identity")
            actual_files = {
                path.relative_to(image).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in image.rglob("*")
                if path.is_file()
            }
            if actual_files != expected_hashes:
                errors.append(f"{locator}: pristine image bytes do not match manifest")
            pre_snapshot = namespace_snapshot(image)
            pre_namespace = _manifest_digest(expected_hashes)
            if row["pre_namespace_sha256"] != pre_namespace:
                errors.append(f"{locator}: pre-recovery namespace digest mismatch")
            if first_image is None or second_image is None:
                continue
            first_snapshot = namespace_snapshot(first_image)
            second_snapshot = namespace_snapshot(second_image)
            first_namespace = namespace_digest(first_image)
            second_namespace = namespace_digest(second_image)
            if row["first_namespace_sha256"] != first_namespace or row["second_namespace_sha256"] != second_namespace:
                errors.append(f"{locator}: post-recovery namespace digest mismatch")
            replay = replay_leveldb_files(expected_files)
            if row["engine_replay"] != replay.to_dict():
                errors.append(f"{locator}: engine replay differs from independent replay")
            log = golden_log_at(records, prefix, cut, synchronous=summary["synchronous"])
            first_returncode = int(row["first_returncode"])
            second_returncode = int(row["second_returncode"])
            first_error = row["recovery_error"] if first_returncode != 0 else None
            second_error = row["second_recovery_error"] if second_returncode != 0 else None
            first_code = diagnostic_code(first_error)
            if row["diagnostic_code"] != first_code:
                errors.append(f"{locator}: diagnostic code mismatch")
            if row["diagnostic_policy_version"] != DIAGNOSTIC_POLICY_VERSION:
                errors.append(f"{locator}: diagnostic policy version mismatch")
            if row["recovery_stability_policy_version"] != RECOVERY_STABILITY_POLICY_VERSION:
                errors.append(f"{locator}: recovery stability policy version mismatch")
            result = _base_result(log, replay)
            if first_returncode != 0:
                if replay.error is None:
                    errors.append(f"{locator}: worker failed although replay succeeded")
                stable = (
                    first_code is not None
                    and second_returncode != 0
                    and first_code == diagnostic_code(second_error)
                    and first_error == second_error
                    and protected_namespace_digest(pre_snapshot)
                    == protected_namespace_digest(first_snapshot)
                    == protected_namespace_digest(second_snapshot)
                )
                if first_code != diagnostic_code(replay.error):
                    result = OracleResult(
                        Classification.ORACLE_POLICY_MISMATCH,
                        (f"worker and replay diagnostics disagree: worker={first_code!r}, replay={diagnostic_code(replay.error)!r}",),
                        result.legal_set_size,
                    )
                result = _with_stability(result, stable, "failed recovery is not stable under the protected-namespace policy")
                actual = {}
            else:
                if replay.error is not None:
                    errors.append(f"{locator}: worker succeeded although replay failed")
                actual = _state(row["actual"])
                if actual != replay.state:
                    errors.append(f"{locator}: worker state differs from replay")
                if second_returncode != 0:
                    result = _with_stability(result, False, "second recovery restart failed")
                    stable = False
                else:
                    second_actual = _state(row["second_actual"])
                    unexpected = unexpected_recovery_paths(first_snapshot) + unexpected_recovery_paths(second_snapshot)
                    stable = actual == second_actual and not unexpected
                    result = _with_stability(result, stable, "second recovery restart did not preserve a stable supported recovery state")
            if row["idempotent"] is not stable:
                errors.append(f"{locator}: recovery stability result mismatch")
            if row["classification"] != result.classification.value:
                errors.append(f"{locator}: classification {row['classification']} != {result.classification.value}")
            if row["reasons"] != list(result.reasons):
                errors.append(f"{locator}: classification reasons mismatch")
            if row["legal_set_size"] != result.legal_set_size:
                errors.append(f"{locator}: legal-set size mismatch")
            counts[result.classification.value] += 1
            if not stable:
                counts["idempotence_failure"] += 1
            if first_error and not any(mutation.durable_required for mutation in log.mutations):
                counts["unrequired_recovery_error"] += 1
        except Exception as exc:
            errors.append(f"{locator}: {type(exc).__name__}: {exc}")

    if dict(sorted(counts.items())) != summary["counts"]:
        errors.append(f"summary counts mismatch: recomputed={dict(sorted(counts.items()))}, archived={summary['counts']}")
    return {
        "schema": "crosslayer-independent-verification-v2",
        "run": str(run),
        "status": "pass" if not errors else "fail",
        "trace_sha256": trace_digest,
        "results_sha256": _sha256(run / "results.jsonl"),
        "outcomes_checked": len(rows),
        "crash_cuts_total": len(all_cuts),
        "crash_cuts_selected": len(expected_cuts),
        "crash_cuts_omitted": len(all_cuts) - len(expected_cuts),
        "counts": dict(sorted(counts.items())),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = verify_run(args.run)
    if args.output is None:
        args.output = args.run / "verification.json"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
