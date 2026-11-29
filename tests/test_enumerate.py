from __future__ import annotations

import base64

import pytest

from crosslayer_contract.enumerate import crash_cuts, enumerate_outcomes
from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace
from crosslayer_contract.materialize import materialize_crash_image


def write(event_id: str, seq: int, data: bytes) -> Event:
    return Event(event_id, seq, EventType.WRITE, fd=3, path="wal", data_b64=base64.b64encode(data).decode("ascii"))


def test_crash_cuts_ignore_open_close_and_failures() -> None:
    trace = Trace(
        (
            Event("o", 1, EventType.OPEN, fd=3, path="wal"),
            write("w", 2, b"x"),
            Event("c", 3, EventType.CLOSE, fd=3),
            Event("bad", 4, EventType.UNLINK, path="wal", return_code=-1),
        )
    )
    assert crash_cuts(trace) == [2]


def test_synced_writes_are_not_enumeration_dimensions() -> None:
    trace = Trace((write("w1", 1, b"a"), Event("s", 2, EventType.FSYC, fd=3), write("w2", 3, b"bc")))
    outcomes = list(enumerate_outcomes(trace, 3))
    assert [outcome.durability.write_prefixes for outcome in outcomes] == [{"w2": 0}, {"w2": 2}]
    assert [outcome.index for outcome in outcomes] == [0, 1]


def test_namespace_outcomes_are_enumerated_explicitly(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "old").write_bytes(b"x")
    trace = Trace((Event("r", 1, EventType.RENAME, path="old", metadata={"new_path": "new"}),))
    outcomes = list(enumerate_outcomes(trace, 1))
    assert [outcome.durability.namespace_outcomes for outcome in outcomes] == [{"r": False}, {"r": True}]
    for outcome in outcomes:
        output = tmp_path / f"crash-{outcome.index}"
        materialize_crash_image(snapshot, Trace(trace.events[: outcome.cut]), outcome.durability, output)
    assert (tmp_path / "crash-0" / "old").exists()
    assert (tmp_path / "crash-1" / "new").exists()


def test_outcome_limit_is_explicit() -> None:
    trace = Trace((write("w1", 1, b"a"), write("w2", 2, b"b"), write("w3", 3, b"c")))
    with pytest.raises(ValueError, match="too large"):
        list(enumerate_outcomes(trace, 3, max_outcomes=7))


def test_custom_record_boundaries_are_honored() -> None:
    trace = Trace((write("w", 1, b"abcdef"),))
    outcomes = list(enumerate_outcomes(trace, 1, prefix_choices=lambda event: (0, 3, len(event.data))))
    assert [outcome.durability.write_prefixes["w"] for outcome in outcomes] == [0, 3, 6]
