from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from itertools import product
from typing import Iterable, Mapping

from .events import DurabilityVector


class Classification(str, Enum):
    PASS = "pass"
    TRUE_VIOLATION = "true_violation"
    ORACLE_POLICY_MISMATCH = "oracle_policy_mismatch"
    DOCUMENTED_BEHAVIOR = "documented_behavior"


DIAGNOSTIC_POLICY_VERSION = "leveldb-recovery-diagnostic-v3"


def diagnostic_code(message: str | None) -> str | None:
    if message is None:
        return None
    text = message.strip()
    if text == "CURRENT does not exist" or (
        text.startswith("Invalid argument: ") and text.endswith(": does not exist (create_if_missing is false)")
    ):
        return "missing-current"
    if text == "CURRENT points to a non-existent file" or text.startswith(
        "Corruption: CURRENT points to a non-existent file:"
    ):
        return "missing-current-target"
    if text in {
        "CURRENT file does not end with newline",
        "Corruption: CURRENT file does not end with newline",
    }:
        return "corrupt-current-missing-newline"
    if text in {
        "no meta-nextfile entry in descriptor",
        "Corruption: no meta-nextfile entry in descriptor",
        "MANIFEST is missing required metadata",
    }:
        return "corrupt-manifest-nextfile"
    if text in {
        "no meta-lognumber entry in descriptor",
        "Corruption: no meta-lognumber entry in descriptor",
    }:
        return "corrupt-manifest-lognumber"
    if text in {
        "no last-sequence-number entry in descriptor",
        "Corruption: no last-sequence-number entry in descriptor",
    }:
        return "corrupt-manifest-lastsequence"
    if text in {
        "block checksum mismatch",
        "Corruption: block checksum mismatch",
        "SST data block: block checksum mismatch",
        "SST index block: block checksum mismatch",
    }:
        return "corrupt-sst-block-checksum"
    return None


@dataclass(frozen=True)
class Mutation:
    seqno: int
    key: str
    value: bytes | None
    acknowledged: bool
    durable_required: bool

    @property
    def deleted(self) -> bool:
        return self.value is None


@dataclass(frozen=True)
class GoldenLog:
    initial_state: Mapping[str, bytes]
    mutations: tuple[Mutation, ...]

    def __post_init__(self) -> None:
        seqnos = [mutation.seqno for mutation in self.mutations]
        if seqnos != sorted(seqnos) or len(seqnos) != len(set(seqnos)):
            raise ValueError("mutation seqnos must be strictly increasing")


@dataclass(frozen=True)
class OracleResult:
    classification: Classification
    reasons: tuple[str, ...]
    legal_set_size: int

    @property
    def passed(self) -> bool:
        return self.classification == Classification.PASS


def _apply(state: dict[str, bytes], mutation: Mutation) -> None:
    if mutation.deleted:
        state.pop(mutation.key, None)
    else:
        state[mutation.key] = mutation.value or b""


def _key_choices(log: GoldenLog, key: str) -> list[bytes | None]:
    initial = log.initial_state.get(key)
    relevant = [mutation for mutation in log.mutations if mutation.key == key]
    durable = [mutation for mutation in relevant if mutation.durable_required]
    required = durable[-1] if durable else None
    choices: list[bytes | None] = [required.value if required else initial]
    for mutation in relevant:
        if mutation.durable_required:
            continue
        if required is None or mutation.seqno > required.seqno:
            if mutation.value not in choices:
                choices.append(mutation.value)
    return choices


def legal_recovery_states(log: GoldenLog, max_states: int = 4096) -> list[dict[str, bytes]]:
    # This key-level abstraction permits independent persistence; it does not model WAL prefix coupling.
    keys = sorted(set(log.initial_state) | {mutation.key for mutation in log.mutations})
    choices = [_key_choices(log, key) for key in keys]
    count = 1
    for item in choices:
        count *= len(item)
    if count > max_states:
        raise ValueError(f"legal recovery set too large: {count} > {max_states}")
    states: list[dict[str, bytes]] = []
    for values in product(*choices):
        state: dict[str, bytes] = {}
        for key, value in zip(keys, values):
            if value is not None:
                state[key] = value
        states.append(state)
    return states


class RecoveryOracle:
    def __init__(self, no_orphan_patterns: Iterable[str] = ()) -> None:
        self.no_orphan_patterns = tuple(no_orphan_patterns)

    def classify(
        self,
        actual: Mapping[str, bytes],
        log: GoldenLog,
        durability: DurabilityVector | None = None,
        observed_seqnos: Iterable[int] = (),
        orphan_paths: Iterable[str] = (),
    ) -> OracleResult:
        if durability is not None:
            raise ValueError("trace durability requires the engine-replay oracle")
        legal = legal_recovery_states(log)
        normalized = dict(actual)
        reasons: list[str] = []
        if normalized not in legal:
            required: dict[str, bytes] = dict(log.initial_state)
            for mutation in log.mutations:
                if mutation.durable_required:
                    _apply(required, mutation)
            for key in sorted(set(required) | set(normalized)):
                if required.get(key) != normalized.get(key):
                    reasons.append(f"durable state mismatch for key {key!r}")
            if not reasons:
                reasons.append("state is outside the enumerated legal recovery set")

        seqnos = list(observed_seqnos)
        if seqnos != sorted(seqnos) or len(seqnos) != len(set(seqnos)):
            reasons.append("observed seqnos are not strictly increasing and unique")

        matched_orphans = [
            path
            for path in orphan_paths
            if any(_glob_match(path, pattern) for pattern in self.no_orphan_patterns)
        ]
        if matched_orphans:
            return OracleResult(
                Classification.ORACLE_POLICY_MISMATCH,
                tuple(reasons + [f"policy-dependent orphan paths: {matched_orphans}"]),
                len(legal),
            )
        if reasons:
            return OracleResult(Classification.TRUE_VIOLATION, tuple(reasons), len(legal))
        return OracleResult(Classification.PASS, (), len(legal))


def _glob_match(path: str, pattern: str) -> bool:
    from fnmatch import fnmatch

    return fnmatch(path, pattern)


def check_idempotent(before: Mapping[str, bytes], after: Mapping[str, bytes]) -> bool:
    return dict(before) == dict(after)
