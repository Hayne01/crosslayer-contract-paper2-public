from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Mapping, Sequence

from .enumerate import CrashOutcome
from .events import EventType, Trace
from .leveldb_replay import ReplayResult, replay_leveldb_files, replay_leveldb_wal
from .oracle import (
    DIAGNOSTIC_POLICY_VERSION,
    Classification,
    GoldenLog,
    Mutation,
    OracleResult,
    RecoveryOracle,
    diagnostic_code,
)


RECOVERY_STABILITY_POLICY_VERSION = "leveldb-recovery-stability-v2"
RUNTIME_ARTIFACTS = frozenset({"LOCK", "LOG", "LOG.old"})
RECOVERY_PATH_PATTERN = re.compile(r"(?:LOG(?:\.old)?|LOCK|CURRENT|MANIFEST-\d+|\d+\.(?:dbtmp|log|ldb|sst))")


@dataclass(frozen=True)
class RecoveryCheck:
    classification: Classification
    result: OracleResult
    actual: Mapping[str, bytes]
    second_actual: Mapping[str, bytes] | None
    recovery_error: str | None
    idempotent: bool | None
    replay: ReplayResult
    pre_namespace_sha256: str
    first_namespace_sha256: str
    second_namespace_sha256: str
    diagnostic_code: str | None
    diagnostic_policy_version: str
    second_recovery_error: str | None
    first_returncode: int
    second_returncode: int
    first_stdout: str
    first_stderr: str
    second_stdout: str
    second_stderr: str
    recovery_stability_policy_version: str = RECOVERY_STABILITY_POLICY_VERSION


class ReplayMismatch(RuntimeError):
    pass


def worker_environment(db: Path, trace: Path | None = None, preload: Path | None = None) -> dict[str, str]:
    environment = os.environ.copy()
    if preload is not None:
        environment["LD_PRELOAD"] = str(preload.resolve())
        environment["CROSSLAYER_DB_ROOT"] = str(db.resolve())
    if trace is not None:
        environment["CROSSLAYER_TRACE"] = str(trace.resolve())
    return environment


def run_worker(
    worker: str | Path,
    arguments: Sequence[str],
    *,
    db: Path,
    trace: Path | None = None,
    preload: Path | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(worker), *arguments],
        env=worker_environment(db, trace, preload),
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def namespace_snapshot(root: Path) -> dict[str, tuple[str, str]]:
    root = root.resolve()
    snapshot: dict[str, tuple[str, str]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            snapshot[relative] = ("link", os.readlink(path))
        elif path.is_dir():
            snapshot[relative] = ("directory", "")
        elif path.is_file():
            snapshot[relative] = ("file", hashlib.sha256(path.read_bytes()).hexdigest())
        else:
            snapshot[relative] = ("other", "")
    return snapshot


def _namespace_digest(snapshot: Mapping[str, tuple[str, str]]) -> str:
    digest = hashlib.sha256(b"crosslayer-namespace-v1\0")
    for relative, (kind_name, payload_name) in sorted(snapshot.items()):
        relative_bytes = relative.encode("utf-8")
        kind = kind_name.encode("ascii")
        payload = bytes.fromhex(payload_name) if kind_name == "file" else payload_name.encode("utf-8", errors="surrogateescape")
        digest.update(len(relative_bytes).to_bytes(8, "big"))
        digest.update(relative_bytes)
        digest.update(kind)
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def namespace_digest(root: Path) -> str:
    return _namespace_digest(namespace_snapshot(root))


def protected_namespace_digest(snapshot: Mapping[str, tuple[str, str]]) -> str:
    return _namespace_digest({name: entry for name, entry in snapshot.items() if name not in RUNTIME_ARTIFACTS})


def namespace_objects_supported(snapshot: Mapping[str, tuple[str, str]]) -> bool:
    return all(kind == "file" and "/" not in name for name, (kind, _) in snapshot.items())


def unexpected_recovery_paths(snapshot: Mapping[str, tuple[str, str]]) -> list[str]:
    return sorted(name for name in snapshot if name not in RUNTIME_ARTIFACTS and RECOVERY_PATH_PATTERN.fullmatch(name) is None)


def parse_golden_records(output: str) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for line_number, line in enumerate(output.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            int(record["seqno"])
            bytes.fromhex(str(record["value_hex"]))
            records.append(record)
        except Exception as exc:
            raise ValueError(f"invalid golden record on line {line_number}: {exc}") from exc
    return records


def parse_scan(output: str) -> dict[str, bytes]:
    state: dict[str, bytes] = {}
    for line_number, line in enumerate(output.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            key = bytes.fromhex(record["key_hex"])
            state[key] = bytes.fromhex(record["value_hex"])
        except Exception as exc:
            raise ValueError(f"invalid scan record on line {line_number}: {exc}") from exc
    return state


def golden_log_at(
    records: Sequence[Mapping[str, object]],
    trace: Trace,
    cut: int,
    *,
    synchronous: bool | None = True,
    require_complete: bool = False,
) -> GoldenLog:
    prefix = Trace(trace.events[:cut])
    acknowledged = {
        int(event.metadata["seqno"])
        for event in prefix.events
        if event.type == EventType.ACK and event.return_code == 0
    }
    wal_writes = [
        event
        for event in prefix.events
        if event.return_code == 0
        and event.type in {EventType.WRITE, EventType.PWRITE}
        and (event.path or "").endswith(".log")
    ]
    if require_complete and len(wal_writes) != len(records):
        raise ValueError("supported subset requires one WAL write per golden record")
    if len(wal_writes) > len(records):
        raise ValueError("trace contains more WAL writes than golden records")
    record_seqnos = [int(record["seqno"]) for record in records]
    if record_seqnos != list(range(1, len(records) + 1)):
        raise ValueError("supported subset requires contiguous golden record sequence numbers")
    included = records[: len(wal_writes)]
    if acknowledged - set(range(1, len(wal_writes) + 1)):
        raise ValueError("successful acknowledgement has no preceding WAL write")
    if require_complete and acknowledged != set(record_seqnos):
        raise ValueError("supported subset requires one successful acknowledgement per golden record")

    def requires_sync(record: Mapping[str, object]) -> bool:
        if "sync" in record:
            if not isinstance(record["sync"], bool):
                raise ValueError("golden sync field must be Boolean")
            return record["sync"]
        if synchronous is None:
            raise ValueError("golden record is missing its sync field")
        return synchronous

    mutations = tuple(
        Mutation(
            seqno=int(record["seqno"]),
            key=str(record["key"]).encode("utf-8"),
            value=bytes.fromhex(str(record["value_hex"])),
            acknowledged=int(record["seqno"]) in acknowledged,
            durable_required=requires_sync(record) and int(record["seqno"]) in acknowledged,
        )
        for record in included
    )
    if any(seqno > max(acknowledged, default=0) and mutation.acknowledged for seqno, mutation in enumerate(mutations, 1)):
        raise AssertionError("internal error: acknowledgement precedes its WAL write")
    return GoldenLog({}, mutations)


SUPPORTED_SUBSET = {
    "version": "leveldb-empty-wal-v2",
    "snapshot": "empty",
    "comparator": "leveldb.BytewiseComparator",
    "compression": "none",
    "sst": False,
    "ingest": False,
    "wal_mapping": "one complete single-operation WriteBatch per syscall write",
    "post_recovery_sst": "allowed engine output; stability uses two logical scans, not SST model replay",
}


def validate_supported_probe(trace: Trace, log: GoldenLog) -> None:
    path_pattern = re.compile(r"(?:LOG(?:\.old)?|LOCK|CURRENT|MANIFEST-\d+|\d+\.(?:dbtmp|log))")
    for event in trace.events:
        if event.return_code != 0:
            continue
        paths = [event.path] if event.path is not None else []
        if event.type == EventType.RENAME:
            paths.append(str(event.metadata["new_path"]))
        for path in paths:
            if path != "." and path_pattern.fullmatch(path) is None:
                raise ValueError(f"unsupported LevelDB path in {event.event_id}: {path}")
    wal_writes = [
        event
        for event in trace.events
        if event.return_code == 0
        and event.type in {EventType.WRITE, EventType.PWRITE}
        and (event.path or "").endswith(".log")
    ]
    if len(wal_writes) != len(log.mutations):
        raise ValueError("supported subset requires one WAL write per golden mutation")
    for event, mutation in zip(wal_writes, log.mutations):
        replay = replay_leveldb_wal(event.data)
        expected = {} if mutation.value is None else {mutation.key: mutation.value}
        if replay.error is not None or replay.complete_batches != 1 or replay.seqnos != (mutation.seqno,) or replay.state != expected:
            raise ValueError(f"unsupported WAL record mapping at {event.event_id}: {replay.error or 'not one matching put'}")


def _classify_replay(log: GoldenLog, replay: ReplayResult) -> OracleResult:
    oracle = RecoveryOracle()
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
    return oracle.classify(replay.state, log, observed_seqnos=replay.seqnos)


def _with_idempotence(result: OracleResult, idempotent: bool, reason: str) -> OracleResult:
    if idempotent:
        return result
    if result.classification == Classification.TRUE_VIOLATION:
        return OracleResult(result.classification, result.reasons + (reason,), result.legal_set_size)
    return OracleResult(
        Classification.ORACLE_POLICY_MISMATCH,
        result.reasons + (reason,),
        result.legal_set_size,
    )


def check_recovery(
    worker: str | Path,
    image: Path,
    log: GoldenLog,
    *,
    expected_files: Mapping[str, bytes],
    preload: Path | None = None,
    timeout: float = 60.0,
    first_snapshot: Path | None = None,
) -> RecoveryCheck:
    replay = replay_leveldb_files(expected_files)
    result = _classify_replay(log, replay)
    pre_snapshot = namespace_snapshot(image)
    pre_namespace = _namespace_digest(pre_snapshot)
    first = run_worker(worker, ("scan", str(image)), db=image, preload=preload, timeout=timeout)
    first_state_snapshot = namespace_snapshot(image)
    first_namespace = _namespace_digest(first_state_snapshot)
    if first_snapshot is not None:
        first_snapshot.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(image, first_snapshot, dirs_exist_ok=True)
    first_actual = parse_scan(first.stdout) if first.returncode == 0 else {}
    second = run_worker(worker, ("scan", str(image)), db=image, preload=preload, timeout=timeout)
    second_state_snapshot = namespace_snapshot(image)
    second_namespace = _namespace_digest(second_state_snapshot)
    first_error = first.stderr.strip() or None
    second_error = second.stderr.strip() or None
    first_code = diagnostic_code(first_error)
    second_code = diagnostic_code(second_error)

    if first.returncode != 0:
        if replay.error is None:
            raise ReplayMismatch(f"worker failed but replay succeeded: {first_error}")
        replay_code = diagnostic_code(replay.error)
        idempotent = (
            first_code is not None
            and second.returncode != 0
            and first_code == second_code
            and first_error == second_error
            and protected_namespace_digest(pre_snapshot)
            == protected_namespace_digest(first_state_snapshot)
            == protected_namespace_digest(second_state_snapshot)
            and namespace_objects_supported(pre_snapshot)
            and namespace_objects_supported(first_state_snapshot)
            and namespace_objects_supported(second_state_snapshot)
        )
        if first_code != replay_code:
            result = OracleResult(
                Classification.ORACLE_POLICY_MISMATCH,
                (f"worker and replay diagnostics disagree: worker={first_code!r}, replay={replay_code!r}",),
                result.legal_set_size,
            )
        result = _with_idempotence(result, idempotent, "failed recovery is not stable under the protected-namespace policy")
        return RecoveryCheck(
            result.classification,
            result,
            {},
            None,
            first_error,
            idempotent,
            replay,
            pre_namespace,
            first_namespace,
            second_namespace,
            first_code,
            DIAGNOSTIC_POLICY_VERSION,
            second_error,
            first.returncode,
            second.returncode,
            first.stdout,
            first.stderr,
            second.stdout,
            second.stderr,
        )

    if replay.error is not None:
        raise ReplayMismatch(f"worker succeeded but replay predicted error: {replay.error}")
    actual = first_actual
    if actual != replay.state:
        raise ReplayMismatch("worker state differs from LevelDB WAL replay")
    if second.returncode != 0:
        result = _with_idempotence(result, False, "second recovery restart failed")
        return RecoveryCheck(
            result.classification,
            result,
            actual,
            None,
            None,
            False,
            replay,
            pre_namespace,
            first_namespace,
            second_namespace,
            None,
            DIAGNOSTIC_POLICY_VERSION,
            second_error,
            first.returncode,
            second.returncode,
            first.stdout,
            first.stderr,
            second.stdout,
            second.stderr,
        )
    second_actual = parse_scan(second.stdout)
    unexpected = unexpected_recovery_paths(first_state_snapshot) + unexpected_recovery_paths(second_state_snapshot)
    idempotent = (
        actual == second_actual
        and not unexpected
        and namespace_objects_supported(first_state_snapshot)
        and namespace_objects_supported(second_state_snapshot)
    )
    result = _with_idempotence(result, idempotent, "second recovery restart did not preserve a stable supported recovery state")
    return RecoveryCheck(
        result.classification,
        result,
        actual,
        second_actual,
        None,
        idempotent,
        replay,
        pre_namespace,
        first_namespace,
        second_namespace,
        None,
        DIAGNOSTIC_POLICY_VERSION,
        None,
        first.returncode,
        second.returncode,
        first.stdout,
        first.stderr,
        second.stdout,
        second.stderr,
    )


def outcome_to_dict(outcome: CrashOutcome) -> dict[str, object]:
    return {
        "index": outcome.index,
        "cut": outcome.cut,
        "evidence_origin": "materialized_crash_image",
        "reachability": "unproven",
        "write_prefixes": dict(outcome.durability.write_prefixes),
        "namespace_outcomes": dict(outcome.durability.namespace_outcomes),
        "metadata_outcomes": dict(outcome.durability.metadata_outcomes),
    }
