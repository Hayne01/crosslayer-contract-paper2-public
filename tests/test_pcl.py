from __future__ import annotations

import pytest

from crosslayer_contract.catalog import CANDIDATE_AUDITS, summarize_audits
from crosslayer_contract.pcl import (
    AuditItem,
    ContractContext,
    FSCoverage,
    MappingStatus,
    Predicate,
    PredicateKind,
    Severity,
    evaluate,
)


def test_all_predicates_validate_arity() -> None:
    cases = [
        (PredicateKind.PERSISTED_BEFORE, ("a", "b")),
        (PredicateKind.ATOMIC, ("a",)),
        (PredicateKind.SYNCED, ("fd", "point")),
        (PredicateKind.MUST_SYNC, ("fd", "point")),
        (PredicateKind.VISIBLE_AFTER, ("a", "b")),
        (PredicateKind.NO_ORPHAN, ("*.tmp",)),
    ]
    for kind, args in cases:
        predicate = Predicate(kind, args)
        assert predicate.kind == kind
        assert predicate.formula.startswith(kind.value + "(")


@pytest.mark.parametrize(
    ("kind", "args"),
    [
        (PredicateKind.ATOMIC, ()),
        (PredicateKind.PERSISTED_BEFORE, ("a",)),
        (PredicateKind.SYNCED, ("a", "b", "c")),
        (PredicateKind.NO_ORPHAN, (" ",)),
    ],
)
def test_invalid_predicates_are_rejected(kind: PredicateKind, args: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        Predicate(kind, args)


def test_predicates_evaluate_against_explicit_observations() -> None:
    context = ContractContext(
        aliases={"source": "e1", "barrier": "e3"},
        durable_events=frozenset({"e1", "e2"}),
        visible_events=frozenset({"e2"}),
        atomic_events=frozenset({"e1"}),
        sync_points={"dir": frozenset({"e3"})},
        orphan_paths=("000001.dbtmp",),
    )
    assert evaluate(Predicate(PredicateKind.PERSISTED_BEFORE, ("source", "e2")), context)
    assert evaluate(Predicate(PredicateKind.ATOMIC, ("source",)), context)
    assert evaluate(Predicate(PredicateKind.SYNCED, ("dir", "barrier")), context)
    assert not evaluate(Predicate(PredicateKind.MUST_SYNC, ("dir", "missing")), context)
    assert not evaluate(Predicate(PredicateKind.VISIBLE_AFTER, ("source", "e2")), context)
    assert not evaluate(Predicate(PredicateKind.NO_ORPHAN, ("*.dbtmp",)), context)


def test_audit_requires_evidence_fields() -> None:
    with pytest.raises(ValueError):
        AuditItem("A1", Predicate(PredicateKind.ATOMIC, ("x",)), "", "t", FSCoverage.COVERED, Severity.HIGH, MappingStatus.COVERED)
    with pytest.raises(ValueError):
        AuditItem("A01", Predicate(PredicateKind.ATOMIC, ("x",)), "src", "", FSCoverage.COVERED, Severity.HIGH, MappingStatus.COVERED)


def test_catalog_is_unique_and_current_ordering_is_correct() -> None:
    assert len({item.id for item in CANDIDATE_AUDITS}) == len(CANDIDATE_AUDITS)
    by_id = {item.id: item for item in CANDIDATE_AUDITS}
    assert by_id["A06"].formula == "persisted_before(rename(CURRENT), fsync(dir(CURRENT)))"
    assert "sync=true" in by_id["A03"].trigger
    summary = summarize_audits()
    assert summary.total == len(CANDIDATE_AUDITS)
    assert summary.fs_not_covered == sum(item.fs_coverage == FSCoverage.NOT_COVERED for item in CANDIDATE_AUDITS)
    assert sum(summary.by_severity.values()) == summary.total
