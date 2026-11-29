from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatchcase
import re
from typing import Iterable, Mapping


class PredicateKind(str, Enum):
    PERSISTED_BEFORE = "persisted_before"
    ATOMIC = "atomic"
    SYNCED = "synced"
    MUST_SYNC = "must_sync"
    VISIBLE_AFTER = "visible_after"
    NO_ORPHAN = "no_orphan"


_ARITY = {
    PredicateKind.PERSISTED_BEFORE: 2,
    PredicateKind.ATOMIC: 1,
    PredicateKind.SYNCED: 2,
    PredicateKind.MUST_SYNC: 2,
    PredicateKind.VISIBLE_AFTER: 2,
    PredicateKind.NO_ORPHAN: 1,
}


@dataclass(frozen=True)
class Predicate:
    kind: PredicateKind
    args: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.kind not in _ARITY:
            raise ValueError(f"unsupported predicate: {self.kind}")
        if len(self.args) != _ARITY[self.kind]:
            raise ValueError(f"{self.kind.value} expects {_ARITY[self.kind]} arguments")
        if any(not isinstance(arg, str) or not arg.strip() for arg in self.args):
            raise ValueError("predicate arguments must be non-empty strings")

    @property
    def formula(self) -> str:
        return f"{self.kind.value}({', '.join(self.args)})"


@dataclass(frozen=True)
class ContractContext:
    aliases: Mapping[str, str] = field(default_factory=dict)
    durable_events: frozenset[str] = frozenset()
    visible_events: frozenset[str] = frozenset()
    atomic_events: frozenset[str] = frozenset()
    sync_points: Mapping[str, frozenset[str]] = field(default_factory=dict)
    orphan_paths: Iterable[str] = ()

    def resolve(self, operation: str) -> str:
        return self.aliases.get(operation, operation)

    def durable(self, operation: str) -> bool:
        return self.resolve(operation) in self.durable_events

    def visible(self, operation: str) -> bool:
        return self.resolve(operation) in self.visible_events


def evaluate(predicate: Predicate, context: ContractContext) -> bool:
    first, second = predicate.args if len(predicate.args) == 2 else (predicate.args[0], "")
    if predicate.kind == PredicateKind.PERSISTED_BEFORE:
        return not context.durable(second) or context.durable(first)
    if predicate.kind == PredicateKind.ATOMIC:
        return context.resolve(first) in context.atomic_events
    if predicate.kind in {PredicateKind.SYNCED, PredicateKind.MUST_SYNC}:
        return context.resolve(second) in context.sync_points.get(context.resolve(first), frozenset())
    if predicate.kind == PredicateKind.VISIBLE_AFTER:
        return not context.visible(second) or context.visible(first)
    if predicate.kind == PredicateKind.NO_ORPHAN:
        return not any(fnmatchcase(path, first) for path in context.orphan_paths)
    raise ValueError(f"unsupported predicate: {predicate.kind}")


class FSCoverage(str, Enum):
    COVERED = "covered"
    NOT_COVERED = "not_covered"
    CONFIG_DEPENDENT = "config_dependent"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class MappingStatus(str, Enum):
    COVERED = "covered"
    UNCOVERED = "uncovered"
    HEURISTIC_WARNING = "heuristic_warning"


class Reachability(str, Enum):
    T1_PHYSICALLY_REPRODUCED = "T1"
    T2_CONDITIONALLY_REACHABLE = "T2"
    T3_REQUIRES_FS_VIOLATION = "T3"


@dataclass(frozen=True)
class AuditItem:
    id: str
    predicate: Predicate
    source_location: str
    trigger: str
    fs_coverage: FSCoverage
    severity: Severity
    mapping_status: MappingStatus
    notes: str = ""

    def __post_init__(self) -> None:
        if not re.fullmatch(r"A\d{2}(?:-[a-z][a-z0-9-]*)?", self.id):
            raise ValueError(f"invalid audit id: {self.id}")
        if not self.source_location.strip():
            raise ValueError("source_location is required")
        if not self.trigger.strip():
            raise ValueError("trigger is required")

    @property
    def formula(self) -> str:
        return self.predicate.formula


@dataclass(frozen=True)
class ContractViolation:
    audit_id: str
    reachability: Reachability
    classification: str
    evidence: str
