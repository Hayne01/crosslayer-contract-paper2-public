from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re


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
        if not re.fullmatch(r"A\d{2}", self.id):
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
