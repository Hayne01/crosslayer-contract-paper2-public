from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import tempfile
from typing import Mapping

from crosslayer_contract.enumerate import crash_cuts, enumerate_outcomes
from crosslayer_contract.events import DurabilityVector, Event, Trace
from crosslayer_contract.filesystem import (
    GuaranteeProfile, LINUX_SYNC_MINIMAL, UNCONSTRAINED, outcome_satisfies_profile,
)
from crosslayer_contract.leveldb_adapter import (
    DIAGNOSTIC_POLICY_VERSION, RECOVERY_STABILITY_POLICY_VERSION, RUNTIME_ARTIFACTS,
    SUPPORTED_SUBSET, golden_log_at, namespace_digest, namespace_objects_supported,
    namespace_snapshot, parse_golden_records, protected_namespace_digest, run_worker,
    unexpected_recovery_paths, validate_supported_probe,
)
from crosslayer_contract.leveldb_replay import replay_leveldb_files
from crosslayer_contract.materialize import render_crash_files
from crosslayer_contract.oracle import (
    Classification, OracleResult, RecoveryOracle, diagnostic_code,
)

VERIFICATION_SCOPE = (
    "trusted invocation parameters + worker transcript rerun + shared-core deterministic recomputation"
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"non-finite JSON number: {value}")
    return number


def _strict_json(text: str) -> object:
    return json.loads(
        text, object_pairs_hook=_unique_object,
        parse_constant=_reject_constant, parse_float=_finite_float,
    )


def _strict_jsonl(text: str) -> list[object]:
    values = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip():
            try:
                values.append(_strict_json(line))
            except ValueError as exc:
                raise ValueError(f"invalid JSON on line {number}: {exc}") from exc
    return values


def _same_json(actual: object, expected: object) -> bool:
    # Avoid Python's bool/int and int/float equality coercions.
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _same_json(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _same_json(a, b) for a, b in zip(actual, expected)
        )
    return actual == expected


def _positive_int(value: object, locator: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{locator} must be a strict positive integer")
    return value


def _integer(value: object, locator: str, minimum: int | None = 0) -> int:
    if type(value) is not int or (minimum is not None and value < minimum):
        raise ValueError(f"{locator} must be an integer" + (f" >= {minimum}" if minimum is not None else ""))
    return value


def _boolean(value: object, locator: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{locator} must be Boolean")
    return value


def _mapping(value: object, locator: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{locator} must be a JSON object")
    return value


def _parse_trace(text: str) -> Trace:
    events = []
    for number, raw in enumerate(_strict_jsonl(text), 1):
        locator = f"trace.jsonl event {number}"
        row = _mapping(raw, locator)
        if not isinstance(row.get("event_id"), str) or not isinstance(row.get("type"), str):
            raise ValueError(f"{locator}: event_id and type must be strings")
        _integer(row.get("seq"), f"{locator} seq")
        _integer(row.get("return_code", 0), f"{locator} return_code", None)
        for key in ("fd", "offset", "length"):
            if row.get(key) is not None:
                _integer(row[key], f"{locator} {key}")
        for key in ("path", "data_b64"):
            if row.get(key) is not None and not isinstance(row[key], str):
                raise ValueError(f"{locator}: {key} must be a string")
        metadata = _mapping(row.get("metadata", {}), f"{locator} metadata")
        if "seqno" in metadata:
            _integer(metadata["seqno"], f"{locator} metadata seqno", 1)
        events.append(Event.from_dict(row))
    return Trace(tuple(events))


def _state(raw: object) -> dict[bytes, bytes]:
    if raw is None:
        return {}
    result = {}
    for key, value in _mapping(raw, "worker state").items():
        if not isinstance(value, str):
            raise ValueError("worker state values must be hexadecimal strings")
        result[bytes.fromhex(key)] = bytes.fromhex(value)
    return result


def _select_cuts(cuts: list[int], maximum: int) -> list[int]:
    _positive_int(maximum, "max_cuts")
    if len(cuts) <= maximum:
        return cuts
    indices = (
        sorted({round(i * (len(cuts) - 1) / (maximum - 1)) for i in range(maximum)})
        if maximum > 1 else [len(cuts) // 2]
    )
    return [cuts[index] for index in indices]


def _base_result(log, replay) -> OracleResult:
    if replay.error is not None:
        if any(mutation.durable_required for mutation in log.mutations):
            return OracleResult(
                Classification.TRUE_VIOLATION,
                (f"engine replay predicts recovery error after durable requirement: {replay.error}",), 0,
            )
        code = diagnostic_code(replay.error)
        if code is None:
            return OracleResult(
                Classification.ORACLE_POLICY_MISMATCH,
                (f"unrecognized recovery diagnostic under {DIAGNOSTIC_POLICY_VERSION}: {replay.error}",), 0,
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
    """Confine a relative artifact and never follow symlink components."""
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        errors.append(f"{locator}: invalid snapshot path")
        return None
    posix, windows = PurePosixPath(relative), PureWindowsPath(relative)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        errors.append(f"{locator}: snapshot path must be relative")
        return None
    if "\\" in relative:
        errors.append(f"{locator}: invalid snapshot path")
        return None
    if any(part in {"", ".", ".."} for part in relative.split("/")):
        errors.append(f"{locator}: snapshot path contains an unsafe component")
        return None
    candidate = run
    try:
        for part in posix.parts:
            candidate = candidate / part
            if candidate.is_symlink():
                errors.append(f"{locator}: snapshot path contains a symlink")
                return None
        if not candidate.is_dir():
            errors.append(f"{locator}: snapshot directory is missing")
            return None
    except OSError as exc:
        errors.append(f"{locator}: cannot inspect snapshot path: {exc}")
        return None
    return candidate


def _check_snapshot(snapshot: Mapping[str, tuple[str, str]], locator: str, errors: list[str]) -> None:
    if not namespace_objects_supported(snapshot):
        errors.append(f"{locator}: snapshot contains symlinks, directories, special files, or nested paths")
    for name, (kind, _) in snapshot.items():
        if name in RUNTIME_ARTIFACTS and kind != "file":
            errors.append(f"{locator}: runtime artifact {name} must be a regular root file")


def _same_recovery_namespace(
    actual: Mapping[str, tuple[str, str]],
    expected: Mapping[str, tuple[str, str]],
) -> bool:
    actual_protected = {name: entry for name, entry in actual.items() if name not in RUNTIME_ARTIFACTS}
    expected_protected = {name: entry for name, entry in expected.items() if name not in RUNTIME_ARTIFACTS}
    return actual_protected == expected_protected and all(
        kind == "file" for name, (kind, _) in actual.items() if name in RUNTIME_ARTIFACTS
    )


def _authenticate_file(path: Path | None, digest: object, locator: str, errors: list[str]) -> None:
    if not isinstance(digest, str) or len(digest) != 64:
        errors.append(f"{locator}: missing or invalid SHA-256 in summary")
        return
    if path is None or not path.is_file() or path.is_symlink():
        errors.append(f"{locator}: trusted file is missing or not regular")
        return
    try:
        if _sha256(path) != digest:
            errors.append(f"{locator}: trusted file SHA-256 does not match summary")
    except OSError as exc:
        errors.append(f"{locator}: cannot hash trusted file: {exc}")


def _validate_manifest(value: object, locator: str) -> Mapping[str, object]:
    manifest = _mapping(value, f"{locator} manifest")
    for name, digest in _mapping(manifest.get("files"), "manifest files").items():
        if "/" in name or name in {"", ".", ".."} or "\\" in name:
            raise ValueError(f"{locator}: unsafe manifest path")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError(f"{locator}: invalid manifest digest")
    _integer(manifest.get("event_count"), "manifest event_count", 1)
    _integer(manifest.get("persisted_write_bytes"), "manifest persisted_write_bytes")
    return manifest


def _durability(row: Mapping[str, object], locator: str) -> DurabilityVector:
    return DurabilityVector(
        {key: _integer(value, f"{locator} write prefix") for key, value in _mapping(row.get("write_prefixes"), "write_prefixes").items()},
        {key: _boolean(value, f"{locator} namespace outcome") for key, value in _mapping(row.get("namespace_outcomes"), "namespace_outcomes").items()},
        {key: _boolean(value, f"{locator} metadata outcome") for key, value in _mapping(row.get("metadata_outcomes"), "metadata_outcomes").items()},
    )


def _normalized_transcript(text: str, *paths: Path) -> str:
    variants = set()
    for path in paths:
        for value in (str(path), os.path.relpath(path)):
            variants.update((value, value.replace("\\", "/")))
    for value in sorted(variants, key=len, reverse=True):
        text = text.replace(value, "<IMAGE>")
    return text


def _replay_transcripts(
    row, image, original_image, name, locator, worker, preload, timeout, errors,
    first_snapshot, second_snapshot,
) -> int:
    if worker is None:
        errors.append(f"{locator}: worker is required for transcript rerun")
        return 0
    transcripts = {}
    for key in ("first_stdout", "first_stderr", "second_stdout", "second_stderr"):
        if not isinstance(row.get(key), str):
            raise ValueError(f"{locator}: {key} must be a string")
        transcripts[key] = row[key]
    calls = 0
    with tempfile.TemporaryDirectory(prefix=f"crosslayer-{name}-") as temporary:
        replay_image = Path(temporary) / "image"
        shutil.copytree(image, replay_image)
        for phase in ("first", "second"):
            try:
                calls += 1
                completed = run_worker(
                    worker, ("scan", str(replay_image)), db=replay_image, preload=preload, timeout=timeout,
                )
            except Exception as exc:
                errors.append(f"{locator}: {phase} worker rerun failed: {type(exc).__name__}: {exc}")
                continue
            _integer(completed.returncode, f"{locator}: {phase} rerun returncode", None)
            if not isinstance(completed.stdout, str) or not isinstance(completed.stderr, str):
                errors.append(f"{locator}: {phase} worker rerun transcripts must be text")
                continue
            archived = _integer(row.get(f"{phase}_returncode"), f"{locator}: {phase}_returncode", None)
            if completed.returncode != archived:
                errors.append(f"{locator}: {phase} worker return code differs from transcript")
            for stream in ("stdout", "stderr"):
                rerun = _normalized_transcript(getattr(completed, stream), image, original_image, replay_image)
                archived = _normalized_transcript(transcripts[f"{phase}_{stream}"], image, original_image, replay_image)
                if rerun != archived:
                    errors.append(f"{locator}: {phase}_{stream} differs from archived transcript: rerun={rerun!r}, archived={archived!r}")
            expected_snapshot = first_snapshot if phase == "first" else second_snapshot
            if expected_snapshot is not None and not _same_recovery_namespace(namespace_snapshot(replay_image), expected_snapshot):
                errors.append(f"{locator}: {phase} rerun namespace differs from archived snapshot")
    return calls


def verify_run(
    run: Path, *, expected_profile: GuaranteeProfile, max_cuts: int, max_outcomes: int,
    worker: Path | None, preload: Path | None,
) -> dict[str, object]:
    run = Path(run).resolve()
    _positive_int(max_cuts, "max_cuts")
    _positive_int(max_outcomes, "max_outcomes")
    if expected_profile not in (UNCONSTRAINED, LINUX_SYNC_MINIMAL):
        raise ValueError("expected_profile must be an allowlisted GuaranteeProfile")
    errors: list[str] = []
    counts: Counter[str] = Counter()
    rows: list[object] = []
    summary: Mapping[str, object] = {}
    try:
        summary = _mapping(_strict_json((run / "summary.json").read_text(encoding="utf-8")), "summary.json")
    except Exception as exc:
        errors.append(f"summary.json: {type(exc).__name__}: {exc}")

    archived_profile = summary.get("profile")
    allowed_profiles = (UNCONSTRAINED, LINUX_SYNC_MINIMAL)
    if not any(_same_json(archived_profile, profile.to_dict()) for profile in allowed_profiles):
        errors.append("summary profile is not an allowlisted GuaranteeProfile")
    if not _same_json(archived_profile, expected_profile.to_dict()):
        errors.append("summary profile differs from trusted expected profile")
    if not _same_json(summary.get("supported_subset"), SUPPORTED_SUBSET):
        errors.append("supported subset differs from the trusted supported subset")
    try:
        synchronous = _boolean(summary.get("synchronous"), "summary synchronous")
    except ValueError as exc:
        synchronous = False
        errors.append(str(exc))
    for key, trusted in (("max_cuts", max_cuts), ("max_outcomes", max_outcomes)):
        try:
            archived = _positive_int(summary.get(key), f"summary {key}")
        except ValueError as exc:
            errors.append(str(exc))
        else:
            if archived != trusted:
                errors.append(f"summary {key} does not match trusted invocation parameter")
    try:
        worker_timeout = summary.get("worker_timeout")
        if type(worker_timeout) not in (int, float) or not math.isfinite(worker_timeout) or worker_timeout <= 0:
            raise ValueError("summary worker_timeout must be finite and positive")
        worker_timeout = float(worker_timeout)
    except ValueError as exc:
        worker_timeout = 60.0
        errors.append(str(exc))
    _authenticate_file(worker, summary.get("worker_sha256"), "worker_sha256", errors)
    _authenticate_file(preload, summary.get("preload_sha256"), "preload_sha256", errors)
    if summary.get("results") != "results.jsonl":
        errors.append("summary results path does not identify results.jsonl")

    try:
        trace = _parse_trace((run / "trace.jsonl").read_text(encoding="utf-8"))
        trace_digest = _sha256(run / "trace.jsonl")
        if trace_digest != summary.get("trace_sha256"):
            errors.append("trace digest mismatch")
        if type(summary.get("trace_events")) is not int or summary["trace_events"] != len(trace.events):
            errors.append("trace event count mismatch")
    except Exception as exc:
        errors.append(f"trace.jsonl: {type(exc).__name__}: {exc}")
        trace, trace_digest = Trace(()), None

    records: list[dict[str, object]] = []
    try:
        records_text = (run / "populate.stdout.jsonl").read_text(encoding="utf-8")
        _strict_jsonl(records_text)
        records = parse_golden_records(records_text)
        for record in records:
            _integer(record.get("seqno"), "golden seqno", 1)
            if not isinstance(record.get("value_hex"), str) or not isinstance(record.get("key"), str):
                raise ValueError("golden key and value_hex must be strings")
    except Exception as exc:
        errors.append(f"populate.stdout.jsonl: {type(exc).__name__}: {exc}")

    try:
        full_log = golden_log_at(records, trace, len(trace.events), synchronous=synchronous, require_complete=True)
        validate_supported_probe(trace, full_log)
    except Exception as exc:
        errors.append(f"supported-probe gate: {type(exc).__name__}: {exc}")

    try:
        all_cuts = crash_cuts(trace)
    except Exception as exc:
        errors.append(f"crash-cut enumeration: {type(exc).__name__}: {exc}")
        all_cuts = []
    expected_cuts = _select_cuts(all_cuts, max_cuts)
    archived_cuts = summary.get("crash_cuts")
    if not isinstance(archived_cuts, list) or not all(type(cut) is int for cut in archived_cuts):
        errors.append("summary crash cuts must be a list of integers")
    elif archived_cuts != expected_cuts:
        errors.append("selected crash cuts do not match deterministic selection using trusted max_cuts")
    for key, expected in (
        ("crash_cuts_total", len(all_cuts)), ("crash_cuts_selected", len(expected_cuts)),
        ("crash_cuts_omitted", len(all_cuts) - len(expected_cuts)),
    ):
        if type(summary.get(key)) is not int or summary[key] != expected:
            errors.append(f"summary {key} mismatch")

    try:
        rows = _strict_jsonl((run / "results.jsonl").read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"results.jsonl: {type(exc).__name__}: {exc}")
    by_cut: dict[int, list[tuple[int, Mapping[str, object]]]] = defaultdict(list)
    evaluation_rows: dict[int, list[tuple[int, Mapping[str, object]]]] = defaultdict(list)
    for number, raw_row in enumerate(rows, 1):
        locator = f"results.jsonl:{number}"
        try:
            row = _mapping(raw_row, locator)
            cut = _integer(row.get("cut"), f"{locator} cut", 1)
            if "evaluation_error" in row:
                if not isinstance(row["evaluation_error"], str):
                    raise ValueError(f"{locator}: evaluation_error must be a string")
                evaluation_rows[cut].append((number, row))
            else:
                by_cut[cut].append((number, row))
        except Exception as exc:
            errors.append(f"{locator}: {type(exc).__name__}: {exc}")

    snapshot = _safe_artifact(run, "snapshot", "snapshot", errors)
    if snapshot is not None:
        _check_snapshot(namespace_snapshot(snapshot), "snapshot", errors)
        if any(snapshot.iterdir()):
            errors.append("supported empty-snapshot run has a nonempty snapshot")

    expected_outcomes: dict[int, list[object]] = {}
    enumeration_errors: dict[int, str] = {}
    for cut in expected_cuts:
        try:
            expected_outcomes[cut] = list(enumerate_outcomes(
                Trace(trace.events[:cut]), cut, max_outcomes=max_outcomes, profile=expected_profile,
            ))
        except Exception as exc:
            enumeration_errors[cut] = str(exc)
            counts["enumeration_error"] += 1
            errors.append(f"cut {cut}: outcome enumeration failed: {exc}")
    for cut in set(by_cut) | set(evaluation_rows):
        if cut not in expected_cuts:
            errors.append(f"cut {cut}: unexpected crash cut")
    for cut, message in enumeration_errors.items():
        observed = evaluation_rows.get(cut, [])
        if len(observed) != 1 or observed[0][1]["evaluation_error"] != message:
            errors.append(f"cut {cut}: enumeration error row does not match recomputed failure")
    for cut, observed in evaluation_rows.items():
        if cut not in enumeration_errors:
            for number, row in observed:
                counts["evaluation_error"] += 1
                errors.append(f"results.jsonl:{number}: evaluation error although enumeration succeeds: {row['evaluation_error']}")

    for cut, expected in expected_outcomes.items():
        observed = by_cut.get(cut, [])
        if len(observed) != len(expected):
            errors.append(f"cut {cut}: outcome count {len(observed)} != {len(expected)}")
        for outcome, (number, row) in zip(expected, observed):
            try:
                index = _integer(row.get("index"), f"results.jsonl:{number} index")
                if index != outcome.index:
                    errors.append(f"cut {cut}: outcome index/order mismatch")
                if _durability(row, f"results.jsonl:{number}") != outcome.durability:
                    errors.append(f"cut {cut}: outcome {outcome.index} durability vector mismatch")
            except Exception as exc:
                errors.append(f"results.jsonl:{number}: {type(exc).__name__}: {exc}")

    seen = set()
    worker_replays = 0
    for number, raw_row in enumerate(rows, 1):
        locator = f"results.jsonl:{number}"
        try:
            row = _mapping(raw_row, locator)
            if "evaluation_error" in row:
                continue
            cut = _integer(row.get("cut"), f"{locator} cut", 1)
            index = _integer(row.get("index"), f"{locator} index")
            for key in ("first_returncode", "second_returncode"):
                _integer(row.get(key), f"{locator}: {key}", None)
            _integer(row.get("legal_set_size"), f"{locator}: legal_set_size")
            for key in ("first_stdout", "first_stderr", "second_stdout", "second_stderr"):
                if not isinstance(row.get(key), str):
                    raise ValueError(f"{locator}: {key} must be a string")
            if cut not in expected_cuts or cut in enumeration_errors:
                continue
            prefix = Trace(trace.events[:cut])
            durability = _durability(row, locator)
            durability.validate(prefix)
            if not outcome_satisfies_profile(prefix, durability, expected_profile):
                errors.append(f"{locator}: outcome violates its declared trusted profile")
            if not _same_json(row.get("profile"), expected_profile.to_dict()):
                errors.append(f"{locator}: row profile differs from trusted expected profile")
            if row.get("evidence_origin") != "materialized_crash_image" or row.get("reachability") != "unproven":
                errors.append(f"{locator}: evidence origin or reachability label changed")
            identity = (
                cut, tuple(sorted(durability.write_prefixes.items())),
                tuple(sorted(durability.namespace_outcomes.items())),
                tuple(sorted(durability.metadata_outcomes.items())),
            )
            if identity in seen:
                errors.append(f"{locator}: duplicate durability vector")
            seen.add(identity)
            expected_files, persisted_bytes = render_crash_files(
                snapshot, prefix, durability, honor_syncs=expected_profile.file_sync_closure,
            )
            expected_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in expected_files.items()}
            expected_manifest = {"files": expected_hashes, "event_count": cut, "persisted_write_bytes": persisted_bytes}
            if not _same_json(_validate_manifest(row.get("manifest"), locator), expected_manifest):
                errors.append(f"{locator}: manifest does not match re-rendered files")
            name = f"cut-{cut:06d}-outcome-{index:06d}"
            image = _safe_artifact(run, f"images/{name}", locator, errors)
            first_image = _safe_artifact(run, row.get("first_recovery_image"), locator, errors)
            second_image = _safe_artifact(run, row.get("recovery_image"), locator, errors)
            if row.get("first_recovery_image") != f"first-recovery-images/{name}" or row.get("recovery_image") != f"recovery-images/{name}":
                errors.append(f"{locator}: recovery snapshot path does not match outcome identity")
            first_snapshot = second_snapshot = None
            if first_image is not None and second_image is not None:
                first_snapshot, second_snapshot = namespace_snapshot(first_image), namespace_snapshot(second_image)
                _check_snapshot(first_snapshot, f"{locator} first recovery image", errors)
                _check_snapshot(second_snapshot, f"{locator} second recovery image", errors)
                if row.get("first_namespace_sha256") != namespace_digest(first_image) or row.get("second_namespace_sha256") != namespace_digest(second_image):
                    errors.append(f"{locator}: post-recovery namespace digest mismatch")
            if image is not None:
                pre_snapshot = namespace_snapshot(image)
                _check_snapshot(pre_snapshot, f"{locator} pristine image", errors)
                actual_files = {
                    name: payload for name, (kind, payload) in pre_snapshot.items() if kind == "file"
                }
                if actual_files != expected_hashes:
                    errors.append(f"{locator}: pristine image bytes do not match manifest")
                if row.get("pre_namespace_sha256") != namespace_digest(image):
                    errors.append(f"{locator}: pre-recovery namespace digest mismatch")
                if namespace_objects_supported(pre_snapshot):
                    worker_replays += _replay_transcripts(
                        row, image, second_image, name, locator, worker, preload, worker_timeout, errors,
                        first_snapshot, second_snapshot,
                    )
            if first_image is None or second_image is None:
                continue
            replay = replay_leveldb_files(expected_files)
            if not _same_json(row.get("engine_replay"), replay.to_dict()):
                errors.append(f"{locator}: engine replay differs from shared-core replay")
            log = golden_log_at(records, prefix, cut, synchronous=synchronous)
            first_returncode, second_returncode = row["first_returncode"], row["second_returncode"]
            first_error = row.get("recovery_error") if first_returncode != 0 else None
            second_error = row.get("second_recovery_error") if second_returncode != 0 else None
            first_code = diagnostic_code(first_error)
            if row.get("diagnostic_code") != first_code:
                errors.append(f"{locator}: diagnostic code mismatch")
            if row.get("diagnostic_policy_version") != DIAGNOSTIC_POLICY_VERSION:
                errors.append(f"{locator}: diagnostic policy version mismatch")
            if row.get("recovery_stability_policy_version") != RECOVERY_STABILITY_POLICY_VERSION:
                errors.append(f"{locator}: recovery stability policy version mismatch")
            result = _base_result(log, replay)
            if first_returncode != 0:
                if replay.error is None:
                    errors.append(f"{locator}: worker failed although replay succeeded")
                stable = (
                    first_code is not None and second_returncode != 0
                    and first_code == diagnostic_code(second_error) and first_error == second_error
                    and protected_namespace_digest(pre_snapshot) == protected_namespace_digest(first_snapshot) == protected_namespace_digest(second_snapshot)
                    and namespace_objects_supported(pre_snapshot) and namespace_objects_supported(first_snapshot) and namespace_objects_supported(second_snapshot)
                )
                if first_code != diagnostic_code(replay.error):
                    result = OracleResult(
                        Classification.ORACLE_POLICY_MISMATCH,
                        (f"worker and replay diagnostics disagree: worker={first_code!r}, replay={diagnostic_code(replay.error)!r}",),
                        result.legal_set_size,
                    )
                result = _with_stability(result, stable, "failed recovery is not stable under the protected-namespace policy")
            else:
                if replay.error is not None:
                    errors.append(f"{locator}: worker succeeded although replay failed")
                actual = _state(row.get("actual"))
                if actual != replay.state:
                    errors.append(f"{locator}: worker state differs from replay")
                if second_returncode != 0:
                    result = _with_stability(result, False, "second recovery restart failed")
                    stable = False
                else:
                    second_actual = _state(row.get("second_actual"))
                    unexpected = unexpected_recovery_paths(first_snapshot) + unexpected_recovery_paths(second_snapshot)
                    stable = actual == second_actual and not unexpected and namespace_objects_supported(first_snapshot) and namespace_objects_supported(second_snapshot)
                    result = _with_stability(result, stable, "second recovery restart did not preserve a stable supported recovery state")
            _boolean(row.get("idempotent"), f"{locator}: idempotent")
            if row["idempotent"] is not stable:
                errors.append(f"{locator}: recovery stability result mismatch")
            if row.get("classification") != result.classification.value:
                errors.append(f"{locator}: classification {row.get('classification')} != {result.classification.value}")
            if not _same_json(row.get("reasons"), list(result.reasons)):
                errors.append(f"{locator}: classification reasons mismatch")
            if row["legal_set_size"] != result.legal_set_size:
                errors.append(f"{locator}: legal-set size mismatch")
            counts[result.classification.value] += 1
            if not stable:
                counts["idempotence_failure"] += 1
            if first_error and not any(mutation.durable_required for mutation in log.mutations):
                counts["unrequired_recovery_error"] += 1
        except Exception as exc:
            counts["evaluation_error"] += 1
            errors.append(f"{locator}: {type(exc).__name__}: {exc}")

    if not _same_json(dict(sorted(counts.items())), summary.get("counts")):
        errors.append(f"summary counts mismatch: recomputed={dict(sorted(counts.items()))}, archived={summary.get('counts')}")
    if enumeration_errors:
        errors.append("outcome budget failures prevent a passing verification")
    try:
        results_digest = _sha256(run / "results.jsonl")
    except OSError:
        results_digest = None
    classified_count = sum(counts[item.value] for item in Classification)
    return {
        "schema": "crosslayer-deterministic-revalidation-v3",
        "verification_scope": VERIFICATION_SCOPE,
        "run": str(run), "status": "pass" if not errors else "fail",
        "trace_sha256": trace_digest, "results_sha256": results_digest,
        "outcomes_attempted": len(rows), "outcomes_evaluated": classified_count,
        "outcomes_checked": classified_count,
        "enumeration_errors": len(enumeration_errors), "evaluation_errors": counts["evaluation_error"],
        "worker_replays": worker_replays, "crash_cuts_total": len(all_cuts),
        "crash_cuts_selected": len(expected_cuts), "crash_cuts_omitted": len(all_cuts) - len(expected_cuts),
        "counts": dict(sorted(counts.items())), "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--profile", choices=("unconstrained", "linux-sync-minimal"), required=True)
    parser.add_argument("--max-cuts", type=int, required=True)
    parser.add_argument("--max-outcomes", type=int, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--preload", type=Path, required=True)
    args = parser.parse_args()
    if args.max_cuts < 1 or args.max_outcomes < 1:
        parser.error("--max-cuts and --max-outcomes must be positive")
    profile = UNCONSTRAINED if args.profile == "unconstrained" else LINUX_SYNC_MINIMAL
    result = verify_run(
        args.run, expected_profile=profile, max_cuts=args.max_cuts, max_outcomes=args.max_outcomes,
        worker=args.worker, preload=args.preload,
    )
    if args.output is None:
        args.output = args.run / "verification.json"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
