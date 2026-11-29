from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from typing import Callable, Iterator

from .events import DurabilityVector, Event, EventType, Trace
from .filesystem import GuaranteeProfile, required_namespace_events, required_truncate_events
from .materialize import synced_write_ids


@dataclass(frozen=True)
class CrashOutcome:
    index: int
    cut: int
    durability: DurabilityVector


def crash_cuts(trace: Trace) -> list[int]:
    relevant = {
        EventType.WRITE,
        EventType.PWRITE,
        EventType.FSYC,
        EventType.FDATASYNC,
        EventType.RENAME,
        EventType.UNLINK,
        EventType.TRUNCATE,
    }
    return [index for index, event in enumerate(trace.events, 1) if event.return_code == 0 and event.type in relevant]


def _prefix_choices(event: Event, callback: Callable[[Event], tuple[int, ...]] | None) -> tuple[int, ...]:
    choices = callback(event) if callback is not None else (0, len(event.data))
    normalized = tuple(sorted(set(choices)))
    if not normalized or normalized[0] < 0 or normalized[-1] > len(event.data):
        raise ValueError(f"invalid prefix choices for {event.event_id}: {normalized}")
    return normalized


def enumerate_outcomes(
    trace: Trace,
    cut: int,
    *,
    max_outcomes: int = 4096,
    prefix_choices: Callable[[Event], tuple[int, ...]] | None = None,
    start_index: int = 0,
    profile: GuaranteeProfile | None = None,
) -> Iterator[CrashOutcome]:
    if max_outcomes < 1:
        raise ValueError("max_outcomes must be positive")
    if cut < 1 or cut > len(trace.events):
        raise ValueError(f"invalid crash cut: {cut}")
    prefix = Trace(trace.events[:cut])
    synced = synced_write_ids(prefix) if profile is None or profile.file_sync_closure else set()
    required_namespace = required_namespace_events(prefix) if profile is not None and profile.directory_sync_closure else set()
    required_truncates = required_truncate_events(prefix) if profile is not None and profile.file_sync_closure else set()
    dimensions: list[tuple[str, Event, tuple[object, ...]]] = []
    for event in prefix.events:
        if event.return_code != 0:
            continue
        if event.type in {EventType.WRITE, EventType.PWRITE} and event.event_id not in synced:
            dimensions.append(("write", event, _prefix_choices(event, prefix_choices)))
        elif event.type in {EventType.RENAME, EventType.UNLINK}:
            choices = (True,) if event.event_id in required_namespace else (False, True)
            dimensions.append(("namespace", event, choices))
        elif event.type == EventType.TRUNCATE:
            choices = (True,) if event.event_id in required_truncates else (False, True)
            dimensions.append(("metadata", event, choices))
    count = 1
    for _, _, choices in dimensions:
        count *= len(choices)
        if count > max_outcomes:
            raise ValueError(f"crash outcome space too large at cut {cut}: exceeds {max_outcomes}")
    for offset, values in enumerate(product(*(dimension[2] for dimension in dimensions))):
        writes: dict[str, int] = {}
        namespace: dict[str, bool] = {}
        metadata: dict[str, bool] = {}
        for (kind, event, _), value in zip(dimensions, values):
            if kind == "write":
                writes[event.event_id] = int(value)
            elif kind == "namespace":
                namespace[event.event_id] = bool(value)
            else:
                metadata[event.event_id] = bool(value)
        yield CrashOutcome(
            index=start_index + offset,
            cut=cut,
            durability=DurabilityVector(writes, namespace, metadata),
        )
