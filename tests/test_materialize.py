from __future__ import annotations

import base64

import pytest

from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace
from crosslayer_contract.materialize import materialize_crash_image


def write(event_id: str, seq: int, data: bytes, *, fd: int = 3, path: str | None = "data.log", offset: int | None = None, rc: int = 0) -> Event:
    return Event(
        event_id,
        seq,
        EventType.WRITE,
        fd=fd,
        path=path,
        offset=offset,
        data_b64=base64.b64encode(data).decode("ascii"),
        return_code=rc,
    )


def test_synced_writes_persist_and_unsynced_writes_use_prefix(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    trace = Trace(
        (
            write("w1", 1, b"ab"),
            Event("s1", 2, EventType.FSYC, fd=3),
            write("w2", 3, b"cdef"),
            write("bad", 4, b"ignored", rc=-1),
        )
    )
    durability = DurabilityVector(write_prefixes={"w2": 2, "bad": 7})
    output = tmp_path / "crash"
    manifest = materialize_crash_image(snapshot, trace, durability, output)
    assert (output / "data.log").read_bytes() == b"abcd"
    assert manifest.persisted_write_bytes == 4
    assert manifest.files["data.log"]


def test_zero_prefix_keeps_file_established_by_successful_write(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    trace = Trace(
        (
            write("w1", 1, b"abc"),
            Event("s1", 2, EventType.FSYC, fd=3, return_code=-1),
        )
    )
    output = tmp_path / "crash"
    materialize_crash_image(snapshot, trace, DurabilityVector(write_prefixes={"w1": 0}), output)
    assert (output / "data.log").read_bytes() == b""


def test_zero_prefix_file_can_be_renamed_when_namespace_persists(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    trace = Trace(
        (
            write("w1", 1, b"CURRENT", path="000001.dbtmp"),
            Event("r1", 2, EventType.RENAME, path="000001.dbtmp", metadata={"new_path": "CURRENT"}),
        )
    )
    output = tmp_path / "crash"
    materialize_crash_image(
        snapshot,
        trace,
        DurabilityVector(write_prefixes={"w1": 0}, namespace_outcomes={"r1": True}),
        output,
    )
    assert (output / "CURRENT").read_bytes() == b""
    assert not (output / "000001.dbtmp").exists()


def test_pwrite_and_truncate_outcomes(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "data.log").write_bytes(b"012345")
    trace = Trace(
        (
            Event("w1", 1, EventType.PWRITE, fd=3, path="data.log", offset=2, data_b64=base64.b64encode(b"ab").decode("ascii")),
            Event("t1", 2, EventType.TRUNCATE, path="data.log", length=4),
        )
    )
    output = tmp_path / "crash"
    materialize_crash_image(snapshot, trace, DurabilityVector(write_prefixes={"w1": 2}, metadata_outcomes={"t1": True}), output)
    assert (output / "data.log").read_bytes() == b"01ab"


def test_namespace_outcomes_are_independent(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "old").write_bytes(b"x")
    (snapshot / "delete-me").write_bytes(b"y")
    trace = Trace(
        (
            Event("r1", 1, EventType.RENAME, path="old", metadata={"new_path": "new"}),
            Event("u1", 2, EventType.UNLINK, path="delete-me"),
        )
    )
    output = tmp_path / "crash"
    materialize_crash_image(snapshot, trace, DurabilityVector(namespace_outcomes={"r1": False, "u1": True}), output)
    assert sorted(path.name for path in output.iterdir()) == ["old"]


def test_missing_namespace_outcome_is_not_guessed(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "old").write_bytes(b"x")
    trace = Trace((Event("r1", 1, EventType.RENAME, path="old", metadata={"new_path": "new"}),))
    with pytest.raises(ValueError, match="missing explicit namespace"):
        materialize_crash_image(snapshot, trace, DurabilityVector(), tmp_path / "crash")


def test_nonempty_output_is_not_deleted(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    output = tmp_path / "crash"
    output.mkdir()
    (output / "keep").write_bytes(b"user data")
    with pytest.raises(FileExistsError, match="absent or empty"):
        materialize_crash_image(snapshot, Trace(()), DurabilityVector(), output)
    assert (output / "keep").read_bytes() == b"user data"


def test_rename_cannot_escape_output_directory(tmp_path) -> None:
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "old").write_bytes(b"x")
    trace = Trace((Event("r1", 1, EventType.RENAME, path="old", metadata={"new_path": "../escaped"}),))
    with pytest.raises(ValueError, match="escapes output"):
        materialize_crash_image(snapshot, trace, DurabilityVector(namespace_outcomes={"r1": True}), tmp_path / "crash")
