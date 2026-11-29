from __future__ import annotations

from crosslayer_contract.enumerate import enumerate_outcomes
from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace
from crosslayer_contract.filesystem import (
    LINUX_SYNC_MINIMAL,
    UNCONSTRAINED,
    guarantee_truth_table,
    outcome_satisfies_profile,
    profile_violations,
    required_namespace_events,
)
from crosslayer_contract.materialize import render_crash_files


def _trace() -> Trace:
    return Trace(
        (
            Event("e1", 1, EventType.OPEN, path=".", fd=3),
            Event("e2", 2, EventType.OPEN, path="tmp", fd=4),
            Event("e3", 3, EventType.WRITE, path="tmp", fd=4, data_b64="YWJj"),
            Event("e4", 4, EventType.FDATASYNC, path="tmp", fd=4),
            Event("e5", 5, EventType.RENAME, path="tmp", metadata={"new_path": "CURRENT"}),
            Event("e6", 6, EventType.FSYC, path=".", fd=3),
        )
    )


def test_directory_sync_requires_prior_namespace_outcome() -> None:
    trace = _trace()
    assert required_namespace_events(Trace(trace.events[:5])) == set()
    assert required_namespace_events(trace) == {"e5"}
    partial = DurabilityVector(namespace_outcomes={"e5": False})
    assert profile_violations(Trace(trace.events[:5]), partial, LINUX_SYNC_MINIMAL) == ()
    assert profile_violations(trace, partial, LINUX_SYNC_MINIMAL) == ("directory-sync:e5",)


def test_profile_prunes_only_impossible_namespace_choice() -> None:
    trace = _trace()
    before = list(enumerate_outcomes(Trace(trace.events[:5]), 5, profile=LINUX_SYNC_MINIMAL))
    after = list(enumerate_outcomes(trace, 6, profile=LINUX_SYNC_MINIMAL))
    assert {outcome.durability.namespace_outcomes["e5"] for outcome in before} == {False, True}
    assert len(after) == 1
    assert after[0].durability.namespace_outcomes["e5"] is True


def test_file_sync_rejects_partial_prefix() -> None:
    trace = _trace()
    durability = DurabilityVector(write_prefixes={"e3": 1}, namespace_outcomes={"e5": True})
    assert not outcome_satisfies_profile(trace, durability, LINUX_SYNC_MINIMAL)
    assert outcome_satisfies_profile(trace, durability, UNCONSTRAINED)


def test_unconstrained_profile_can_materialize_partial_synced_write(tmp_path) -> None:
    (tmp_path / "snapshot").mkdir()
    trace = Trace(_trace().events[:4])
    durability = DurabilityVector(write_prefixes={"e3": 1})
    files, persisted = render_crash_files(tmp_path / "snapshot", trace, durability, honor_syncs=False)
    assert files["tmp"] == b"a"
    assert persisted == 1
    synced_files, synced_bytes = render_crash_files(tmp_path / "snapshot", trace, durability, honor_syncs=True)
    assert synced_files["tmp"] == b"abc"
    assert synced_bytes == 3


def test_file_sync_is_not_mistaken_for_directory_sync() -> None:
    trace = Trace(
        _trace().events[:6]
        + (
            Event("e7", 7, EventType.RENAME, path="other.tmp", metadata={"new_path": "OTHER"}),
            Event("e8", 8, EventType.OPEN, path="OTHER", fd=7),
            Event("e9", 9, EventType.FSYC, path="OTHER", fd=7),
        )
    )
    assert required_namespace_events(trace) == {"e5"}


def test_profile_digest_is_stable_and_sensitive() -> None:
    assert LINUX_SYNC_MINIMAL.digest() == LINUX_SYNC_MINIMAL.digest()
    assert LINUX_SYNC_MINIMAL.digest() != UNCONSTRAINED.digest()


def test_cross_directory_rename_requires_both_parent_syncs() -> None:
    prefix = (
        Event("e1", 1, EventType.OPEN, path="old/", fd=3),
        Event("e2", 2, EventType.OPEN, path="new/", fd=4),
        Event("e3", 3, EventType.RENAME, path="old/a", metadata={"new_path": "new/a"}),
        Event("e4", 4, EventType.FSYC, fd=3),
    )
    assert required_namespace_events(Trace(prefix)) == set()
    assert required_namespace_events(Trace(prefix + (Event("e5", 5, EventType.FSYC, fd=4),))) == {"e3"}


def test_root_directory_sync_does_not_sync_other_directories() -> None:
    trace = Trace(
        (
            Event("e1", 1, EventType.OPEN, path=".", fd=3),
            Event("e2", 2, EventType.RENAME, path="CURRENT.tmp", metadata={"new_path": "CURRENT"}),
            Event("e3", 3, EventType.RENAME, path="sub/a", metadata={"new_path": "sub/b"}),
            Event("e4", 4, EventType.FSYC, fd=3),
        )
    )
    assert required_namespace_events(trace) == {"e2"}


def test_truth_table_is_executable_and_profile_scoped() -> None:
    trace = _trace()
    rows = guarantee_truth_table(trace, LINUX_SYNC_MINIMAL)
    assert [(row.rule, row.event_id, row.required) for row in rows] == [
        ("file-sync", "e3", 3),
        ("directory-sync", "e5", True),
    ]
    legal = DurabilityVector(write_prefixes={"e3": 3}, namespace_outcomes={"e5": True})
    illegal = DurabilityVector(write_prefixes={"e3": 1}, namespace_outcomes={"e5": False})
    assert all(row.satisfied(legal) for row in rows)
    assert not any(row.satisfied(illegal) for row in rows)
    assert guarantee_truth_table(trace, UNCONSTRAINED) == ()
    assert LINUX_SYNC_MINIMAL.scope == "linux-documented-minimum"
    assert LINUX_SYNC_MINIMAL.claim == "necessary closure; not sufficient for reachability"
