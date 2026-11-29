from __future__ import annotations

import base64

import pytest

from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace


def event(event_id: str, seq: int, kind: EventType, **kwargs: object) -> Event:
    return Event(event_id, seq, kind, **kwargs)


def write_event(event_id: str, seq: int, data: bytes, **kwargs: object) -> Event:
    return event(
        event_id,
        seq,
        EventType.WRITE,
        data_b64=base64.b64encode(data).decode("ascii"),
        **kwargs,
    )


def test_trace_jsonl_round_trip(tmp_path) -> None:
    trace = Trace((write_event("w1", 1, b"abc", path="a.log", fd=3), event("s1", 2, EventType.FSYC, fd=3)))
    path = tmp_path / "trace.jsonl"
    trace.to_jsonl(path)
    assert Trace.from_jsonl(path) == trace


def test_write_length_is_inferred_and_pwrite_requires_offset() -> None:
    write = write_event("w1", 1, b"abc")
    assert write.length == 3
    with pytest.raises(ValueError, match="pwrite requires offset"):
        Event("w2", 2, EventType.PWRITE, data_b64=base64.b64encode(b"x").decode("ascii"))


def test_trace_rejects_duplicate_or_out_of_order_events() -> None:
    first = event("e1", 2, EventType.CLOSE, fd=3)
    with pytest.raises(ValueError, match="duplicate"):
        Trace((first, first))
    with pytest.raises(ValueError, match="strictly increasing"):
        Trace((first, event("e2", 2, EventType.CLOSE, fd=3)))


def test_durability_vector_validates_prefixes_and_references() -> None:
    trace = Trace((write_event("w1", 1, b"abcd", fd=3),))
    DurabilityVector(write_prefixes={"w1": 2}).validate(trace)
    with pytest.raises(ValueError, match="non-write"):
        DurabilityVector(write_prefixes={"missing": 1}).validate(trace)
    with pytest.raises(ValueError, match="invalid persisted prefix"):
        DurabilityVector(write_prefixes={"w1": 5}).validate(trace)


def test_namespace_and_metadata_outcomes_must_be_explicit() -> None:
    rename = event("r1", 1, EventType.RENAME, path="a", metadata={"new_path": "b"})
    truncate = event("t1", 2, EventType.TRUNCATE, path="a", length=0)
    trace = Trace((rename, truncate))
    with pytest.raises(ValueError, match="namespace outcomes"):
        DurabilityVector(metadata_outcomes={"t1": True}).validate(trace)
    with pytest.raises(ValueError, match="metadata outcomes"):
        DurabilityVector(namespace_outcomes={"r1": True}).validate(trace)
    durability = DurabilityVector(namespace_outcomes={"r1": True}, metadata_outcomes={"t1": False})
    durability.validate(trace)
    assert durability.namespace_persisted(rename)
    assert not durability.metadata_persisted(truncate)


def test_failed_namespace_and_metadata_events_need_no_outcomes() -> None:
    failed = (
        event("r1", 1, EventType.RENAME, path="a", metadata={"new_path": "b"}, return_code=-1),
        event("u1", 2, EventType.UNLINK, path="a", return_code=-1),
        event("t1", 3, EventType.TRUNCATE, path="a", length=0, return_code=-1),
    )
    trace = Trace(failed)
    durability = DurabilityVector()
    durability.validate(trace)
    assert durability.write_prefixes == {}
    assert durability.namespace_outcomes == {}
    assert durability.metadata_outcomes == {}
