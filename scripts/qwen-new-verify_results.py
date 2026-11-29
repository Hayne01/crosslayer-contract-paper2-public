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
from crosslayer_contract.leveldb_adapter import golden_log_at, parse_golden_records
from crosslayer_contract.leveldb_replay import replay_leveldb_files
from crosslayer_contract.materialize import render_crash_files
from crosslayer_contract.oracle import Classification, RecoveryOracle, diagnostic_code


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
    selected = [int(cut) for cut in summary["crash_cuts"]]
    expected_cuts = sorted(set(selected))
    all_cuts = crash_cuts(trace)
    if any(cut not in all_cuts for cut in expected_cuts):
        errors.append("selected cut is not a successful persistence-event cut")
    rows = [json.loads(line) for line in (run / "results.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    by_cut: dict[int, list[dict[str, object]]] = defaultdict(list)
    seen: set[tuple[object, ...]] = set()
    counts: Counter[str] = Counter()
    snapshot = run / "snapshot"
    if any(path.is_file() for path in snapshot.rglob("*")):
        errors.append("supported empty-snapshot run has a nonempty snapshot")

    for line_number, row in enumerate(rows, 1):
        locator = f"results.jsonl:{line_number}"
        if "evaluation_error" in row:
            errors.append(f"{locator}: {row['evaluation_error']}")
            continue
        try:
            cut = int(row["cut"])
            by_cut[cut].append(row)
            if cut not in expected_cuts:
                errors.append(f"{locator}: unexpected cut {cut}")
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
            identity = (
                cut,
                tuple(sorted(durability.write_prefixes.items())),
                tuple(sorted(durability.namespace_outcomes.items())),
                tuple(sorted(durability.metadata_outcomes.items())),
            )
            if identity in seen:
                errors.append(f"{locator}: duplicate durability vector")
            seen.add(identity)
            expected_files, _ = render_crash_files(snapshot, prefix, durability, honor_syncs=profile.file_sync_closure)
            manifest = row["manifest"]
            expected_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in expected_files.items()}
            if manifest["files"] != expected_hashes:
                errors.append(f"{locator}: manifest does not match re-rendered files")
            image = run / "images" / f"cut-{cut:06d}-outcome-{int(row['index']):06d}"
            actual_files = {
                path.relative_to(image).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in image.rglob("*")
                if path.is_file()
            }
            if actual_files != manifest["files"]:
                errors.append(f"{locator}: image bytes do not match manifest")
            if row["pre_namespace_sha256"] != _manifest_digest(manifest["files"]):
                errors.append(f"{locator}: pre-recovery namespace digest mismatch")
            replay = replay_leveldb_files(expected_files)
            if row["engine_replay"] != replay.to_dict():
                errors.append(f"{locator}: engine replay differs from independent replay")
            log = golden_log_at(records, prefix, cut, synchronous=summary["synchronous"])
            first_returncode = int(row["first_returncode"])
            second_returncode = int(row["second_returncode"])
            first_error = row["recovery_error"]
            second_error = row["second_recovery_error"]
            first_code = diagnostic_code(first_error)
            if first_returncode != 0:
                if replay.error is None:
                    errors.append(f"{locator}: worker failed although replay succeeded")
                idempotent = (
                    first_code is not None
                    and first_code == diagnostic_code(second_error)
                    and first_error == second_error
                    and row["pre_namespace_sha256"] == row["first_namespace_sha256"] == row["second_namespace_sha256"]
                )
                expected_classification = Classification.PASS
                if any(mutation.durable_required for mutation in log.mutations):
                    expected_classification = Classification.TRUE_VIOLATION
                elif diagnostic_code(replay.error) is None:
                    expected_classification = Classification.ORACLE_POLICY_MISMATCH
                if first_code != diagnostic_code(replay.error):
                    expected_classification = Classification.ORACLE_POLICY_MISMATCH
                actual = {}
            else:
                if replay.error is not None:
                    errors.append(f"{locator}: worker succeeded although replay failed")
                actual = _state(row["actual"])
                if actual != replay.state:
                    errors.append(f"{locator}: worker state differs from replay")
                second_actual = _state(row["second_actual"])
                idempotent = (
                    second_returncode == 0
                    and actual == second_actual
                    and row["first_namespace_sha256"] == row["second_namespace_sha256"]
                )
                expected_classification = RecoveryOracle().classify(
                    replay.state, log, observed_seqnos=replay.seqnos
                ).classification
            if not idempotent and expected_classification != Classification.TRUE_VIOLATION:
                expected_classification = Classification.ORACLE_POLICY_MISMATCH
            if row["idempotent"] is not idempotent:
                errors.append(f"{locator}: idempotence result mismatch")
            if row["classification"] != expected_classification.value:
                errors.append(f"{locator}: classification {row['classification']} != {expected_classification.value}")
            if row["diagnostic_policy_version"] != "leveldb-recovery-diagnostic-v1":
                errors.append(f"{locator}: diagnostic policy version mismatch")
            counts[str(row["classification"])] += 1
            if not idempotent:
                counts["idempotence_failure"] += 1
            if first_error and not any(mutation.durable_required for mutation in log.mutations):
                counts["unrequired_recovery_error"] += 1
        except Exception as exc:
            errors.append(f"{locator}: {type(exc).__name__}: {exc}")

    for cut in expected_cuts:
        try:
            expected = list(enumerate_outcomes(Trace(trace.events[:cut]), cut, max_outcomes=int(summary["max_outcomes"]), profile=profile))
        except Exception as exc:
            errors.append(f"cut {cut}: independent enumeration failed: {exc}")
            continue
        observed = by_cut.get(cut, [])
        if len(observed) != len(expected):
            errors.append(f"cut {cut}: outcome count {len(observed)} != {len(expected)}")
        for outcome, row in zip(expected, observed):
            if int(row["index"]) != outcome.index:
                errors.append(f"cut {cut}: outcome index/order mismatch")
            if DurabilityVector(row["write_prefixes"], row["namespace_outcomes"], row["metadata_outcomes"]) != outcome.durability:
                errors.append(f"cut {cut}: outcome {outcome.index} durability vector mismatch")
    if dict(sorted(counts.items())) != summary["counts"]:
        errors.append(f"summary counts mismatch: recomputed={dict(sorted(counts.items()))}, archived={summary['counts']}")
    return {
        "schema": "crosslayer-independent-verification-v1",
        "run": str(run),
        "status": "pass" if not errors else "fail",
        "trace_sha256": trace_digest,
        "results_sha256": _sha256(run / "results.jsonl"),
        "outcomes_checked": len(rows),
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
