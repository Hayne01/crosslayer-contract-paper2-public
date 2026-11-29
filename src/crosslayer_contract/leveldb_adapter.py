from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
from typing import Mapping, Sequence

from .enumerate import CrashOutcome
from .events import EventType, Trace
from .oracle import Classification, GoldenLog, Mutation, OracleResult, RecoveryOracle


@dataclass(frozen=True)
class RecoveryCheck:
    classification: Classification
    result: OracleResult
    actual: Mapping[str, bytes]
    second_actual: Mapping[str, bytes] | None
    recovery_error: str | None
    idempotent: bool | None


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
    synchronous: bool = True,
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
    if len(wal_writes) > len(records):
        raise ValueError("trace contains more WAL writes than golden records")
    included = records[: len(wal_writes)]
    mutations = tuple(
        Mutation(
            seqno=int(record["seqno"]),
            key=str(record["key"]).encode("utf-8"),
            value=bytes.fromhex(str(record["value_hex"])),
            acknowledged=int(record["seqno"]) in acknowledged,
            durable_required=synchronous and int(record["seqno"]) in acknowledged,
        )
        for record in included
    )
    if any(seqno > max(acknowledged, default=0) and mutation.acknowledged for seqno, mutation in enumerate(mutations, 1)):
        raise AssertionError("internal error: acknowledgement precedes its WAL write")
    return GoldenLog({}, mutations)


def check_recovery(
    worker: str | Path,
    image: Path,
    log: GoldenLog,
    *,
    preload: Path | None = None,
    timeout: float = 60.0,
) -> RecoveryCheck:
    first = run_worker(worker, ("scan", str(image)), db=image, preload=preload, timeout=timeout)
    oracle = RecoveryOracle()
    if first.returncode != 0:
        if not any(mutation.acknowledged for mutation in log.mutations):
            result = oracle.classify({}, log)
            return RecoveryCheck(result.classification, result, {}, None, first.stderr.strip(), None)
        result = oracle.classify({}, log)
        return RecoveryCheck(result.classification, result, {}, None, first.stderr.strip(), None)
    actual = parse_scan(first.stdout)
    result = oracle.classify(actual, log)
    second = run_worker(worker, ("scan", str(image)), db=image, preload=preload, timeout=timeout)
    if second.returncode != 0:
        return RecoveryCheck(result.classification, result, actual, None, second.stderr.strip(), False)
    second_actual = parse_scan(second.stdout)
    return RecoveryCheck(result.classification, result, actual, second_actual, None, actual == second_actual)


def outcome_to_dict(outcome: CrashOutcome) -> dict[str, object]:
    return {
        "index": outcome.index,
        "cut": outcome.cut,
        "evidence_origin": "materialized_crash_image",
        "reachability": "T2",
        "write_prefixes": dict(outcome.durability.write_prefixes),
        "namespace_outcomes": dict(outcome.durability.namespace_outcomes),
        "metadata_outcomes": dict(outcome.durability.metadata_outcomes),
    }
