from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import base64
import json
from pathlib import Path
from typing import Any, Iterable, Mapping


class EventType(str, Enum):
    OPEN = "open"
    WRITE = "write"
    PWRITE = "pwrite"
    FSYC = "fsync"
    FDATASYNC = "fdatasync"
    RENAME = "rename"
    UNLINK = "unlink"
    TRUNCATE = "truncate"
    CLOSE = "close"
    ACK = "ack"


@dataclass(frozen=True)
class Event:
    event_id: str
    seq: int
    type: EventType
    path: str | None = None
    fd: int | None = None
    offset: int | None = None
    length: int | None = None
    data_b64: str | None = None
    return_code: int = 0
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.seq < 0:
            raise ValueError("event sequence must be non-negative")
        if not self.event_id:
            raise ValueError("event_id is required")
        if self.type in {EventType.WRITE, EventType.PWRITE}:
            if self.data_b64 is None:
                raise ValueError(f"{self.type.value} requires data_b64")
            decoded = base64.b64decode(self.data_b64, validate=True)
            if self.length is None:
                object.__setattr__(self, "length", len(decoded))
            elif self.length != len(decoded):
                raise ValueError("length does not match data_b64")
            if self.type == EventType.PWRITE and self.offset is None:
                raise ValueError("pwrite requires offset")
            if self.offset is not None and self.offset < 0:
                raise ValueError("offset must be non-negative")
        if self.type in {EventType.FSYC, EventType.FDATASYNC} and self.fd is None:
            raise ValueError(f"{self.type.value} requires fd")
        if self.type == EventType.RENAME:
            if not self.path or not self.metadata.get("new_path"):
                raise ValueError("rename requires path and new_path")

    @property
    def data(self) -> bytes:
        if self.data_b64 is None:
            return b""
        return base64.b64decode(self.data_b64, validate=True)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "event_id": self.event_id,
            "seq": self.seq,
            "type": self.type.value,
            "return_code": self.return_code,
            "metadata": dict(self.metadata),
        }
        for name in ("path", "fd", "offset", "length", "data_b64"):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Event":
        return cls(
            event_id=str(raw["event_id"]),
            seq=int(raw["seq"]),
            type=EventType(raw["type"]),
            path=raw.get("path"),
            fd=int(raw["fd"]) if raw.get("fd") is not None else None,
            offset=int(raw["offset"]) if raw.get("offset") is not None else None,
            length=int(raw["length"]) if raw.get("length") is not None else None,
            data_b64=raw.get("data_b64"),
            return_code=int(raw.get("return_code", 0)),
            metadata=dict(raw.get("metadata", {})),
        )


@dataclass(frozen=True)
class Trace:
    events: tuple[Event, ...]

    def __post_init__(self) -> None:
        ids: set[str] = set()
        last_seq = -1
        for event in self.events:
            if event.event_id in ids:
                raise ValueError(f"duplicate event_id: {event.event_id}")
            if event.seq <= last_seq:
                raise ValueError("event sequences must be strictly increasing")
            ids.add(event.event_id)
            last_seq = event.seq

    @classmethod
    def from_jsonl(cls, path: str | Path) -> "Trace":
        events = []
        with Path(path).open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    events.append(Event.from_dict(json.loads(line)))
                except Exception as exc:
                    raise ValueError(f"invalid trace line {line_number}: {exc}") from exc
        return cls(tuple(events))

    def to_jsonl(self, path: str | Path) -> None:
        with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
            for event in self.events:
                handle.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")

    def writes(self) -> Iterable[Event]:
        return (event for event in self.events if event.type in {EventType.WRITE, EventType.PWRITE})


@dataclass(frozen=True)
class DurabilityVector:
    write_prefixes: Mapping[str, int] = field(default_factory=dict)
    namespace_outcomes: Mapping[str, bool] = field(default_factory=dict)
    metadata_outcomes: Mapping[str, bool] = field(default_factory=dict)
    description: str = ""

    def validate(self, trace: Trace) -> None:
        writes = {event.event_id: event for event in trace.writes()}
        for event_id, prefix in self.write_prefixes.items():
            if event_id not in writes:
                raise ValueError(f"write_prefix references non-write event: {event_id}")
            if prefix < 0 or prefix > len(writes[event_id].data):
                raise ValueError(f"invalid persisted prefix for {event_id}: {prefix}")
        for event_id in self.namespace_outcomes:
            event = next((event for event in trace.events if event.event_id == event_id), None)
            if event is None or event.type not in {EventType.RENAME, EventType.UNLINK}:
                raise ValueError(f"namespace outcome references non-namespace event: {event_id}")
        namespace_events = {
            event.event_id
            for event in trace.events
            if event.type in {EventType.RENAME, EventType.UNLINK} and event.return_code == 0
        }
        missing_namespace = sorted(namespace_events - set(self.namespace_outcomes))
        if missing_namespace:
            raise ValueError(f"missing explicit namespace outcomes: {missing_namespace}")
        for event_id in self.metadata_outcomes:
            event = next((event for event in trace.events if event.event_id == event_id), None)
            if event is None or event.type != EventType.TRUNCATE:
                raise ValueError(f"metadata outcome references non-truncate event: {event_id}")
        metadata_events = {
            event.event_id
            for event in trace.events
            if event.type == EventType.TRUNCATE and event.return_code == 0
        }
        missing_metadata = sorted(metadata_events - set(self.metadata_outcomes))
        if missing_metadata:
            raise ValueError(f"missing explicit metadata outcomes: {missing_metadata}")

    def prefix_for(self, event: Event, synced: bool) -> int:
        if synced:
            return len(event.data)
        return int(self.write_prefixes.get(event.event_id, 0))

    def namespace_persisted(self, event: Event) -> bool:
        if event.event_id not in self.namespace_outcomes:
            raise ValueError(f"missing explicit namespace outcome for {event.event_id}")
        return bool(self.namespace_outcomes[event.event_id])

    def metadata_persisted(self, event: Event) -> bool:
        if event.event_id not in self.metadata_outcomes:
            raise ValueError(f"missing explicit metadata outcome for {event.event_id}")
        return bool(self.metadata_outcomes[event.event_id])
