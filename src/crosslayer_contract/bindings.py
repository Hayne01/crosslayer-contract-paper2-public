from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from .events import DurabilityVector, Event, EventType, Trace
from .pcl import AuditItem, ContractContext, evaluate


class BindingError(ValueError):
    pass


@dataclass(frozen=True)
class SourceSite:
    path: str
    start_line: int
    end_line: int
    sha256: str
    tokens: tuple[str, ...]


@dataclass(frozen=True)
class EventSelector:
    types: tuple[EventType, ...]
    path: str | None = None
    not_path: str | None = None
    new_path: str | None = None
    seqno: int | None = None
    after: str | None = None
    before: str | None = None
    occurrence: int | None = None
    multiple: bool = False
    nearest_before: bool = False


@dataclass(frozen=True)
class ArgumentBinding:
    name: str
    selector: EventSelector
    resource: bool = False


@dataclass(frozen=True)
class BindingSpec:
    audit_id: str
    site: SourceSite
    arguments: tuple[ArgumentBinding, ...]
    anchor: EventSelector | None = None


@dataclass(frozen=True)
class BindingInstance:
    status: str
    aliases: Mapping[str, str]
    value: bool | None
    reason: str


def _tuple_enum(raw: Any, enum_type: type[EventType]) -> tuple[EventType, ...]:
    if not isinstance(raw, list) or not raw:
        raise BindingError("selector types must be a nonempty list")
    return tuple(enum_type(value) for value in raw)


def _selector(raw: Mapping[str, Any]) -> EventSelector:
    return EventSelector(
        types=_tuple_enum(raw["types"], EventType),
        path=raw.get("path"),
        not_path=raw.get("not_path"),
        new_path=raw.get("new_path"),
        seqno=int(raw["seqno"]) if raw.get("seqno") is not None else None,
        after=raw.get("after"),
        before=raw.get("before"),
        occurrence=int(raw["occurrence"]) if raw.get("occurrence") is not None else None,
        multiple=bool(raw.get("multiple", False)),
        nearest_before=bool(raw.get("nearest_before", False)),
    )


def load_binding_specs(path: str | Path) -> tuple[BindingSpec, ...]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if raw.get("schema") != "crosslayer-bindings-v2" or raw.get("hash_canonicalization") != "utf-8-lf":
        raise BindingError("unsupported binding schema or hash canonicalization")
    specs: list[BindingSpec] = []
    for item in raw["bindings"]:
        site_raw = item["source"]
        site = SourceSite(
            path=str(site_raw["path"]),
            start_line=int(site_raw["start_line"]),
            end_line=int(site_raw["end_line"]),
            sha256=str(site_raw["sha256"]),
            tokens=tuple(str(value) for value in site_raw["tokens"]),
        )
        arguments = []
        for argument in item["arguments"]:
            selector = _selector(argument["selector"])
            arguments.append(ArgumentBinding(str(argument["name"]), selector, resource=bool(argument.get("resource", False))))
        anchor = _selector(item["anchor"]) if item.get("anchor") is not None else None
        specs.append(BindingSpec(str(item["audit_id"]), site, tuple(arguments), anchor=anchor))
    return tuple(specs)


def validate_source_site(root: str | Path, site: SourceSite) -> None:
    path = (Path(root) / site.path).resolve()
    try:
        path.relative_to(Path(root).resolve())
    except ValueError as exc:
        raise BindingError(f"source path escapes root: {site.path}") from exc
    if not path.is_file():
        raise BindingError(f"source file does not exist: {site.path}")
    source = path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(source).hexdigest()
    if digest != site.sha256:
        raise BindingError(f"source hash mismatch: {site.path}")
    lines = source.decode("utf-8").splitlines()
    if site.start_line < 1 or site.end_line < site.start_line or site.end_line > len(lines):
        raise BindingError(f"invalid source range: {site.path}:{site.start_line}-{site.end_line}")
    excerpt = "\n".join(lines[site.start_line - 1 : site.end_line])
    missing = [token for token in site.tokens if token not in excerpt]
    if missing:
        raise BindingError(f"source tokens missing from {site.path}: {missing}")


def _matches(event: Event, selector: EventSelector) -> bool:
    if event.return_code != 0 or event.type not in selector.types:
        return False
    if selector.path is not None and (event.path is None or not fnmatchcase(event.path, selector.path)):
        return False
    if selector.not_path is not None and event.path is not None and fnmatchcase(event.path, selector.not_path):
        return False
    if selector.new_path is not None:
        new_path = str(event.metadata.get("new_path", ""))
        if not fnmatchcase(new_path, selector.new_path):
            return False
    if selector.seqno is not None and event.metadata.get("seqno") != selector.seqno:
        return False
    return True


def _select(selector: EventSelector, trace: Trace, bound: Mapping[str, Event]) -> list[Event]:
    events = [event for event in trace.events if _matches(event, selector)]
    if selector.after is not None:
        if selector.after not in bound:
            raise BindingError(f"unknown after argument: {selector.after}")
        events = [event for event in events if event.seq > bound[selector.after].seq]
    if selector.before is not None:
        if selector.before not in bound:
            raise BindingError(f"unknown before argument: {selector.before}")
        events = [event for event in events if event.seq < bound[selector.before].seq]
        if selector.nearest_before and events:
            return [max(events, key=lambda event: event.seq)]
    if selector.occurrence is not None:
        if selector.occurrence < 0 or selector.occurrence >= len(events):
            return []
        return [events[selector.occurrence]]
    if selector.multiple:
        return events
    if not events:
        return []
    if len(events) != 1:
        raise BindingError(f"selector expected one event, found {len(events)}")
    return events


def _durable_events(trace: Trace, durability: DurabilityVector) -> frozenset[str]:
    durable = {event.event_id for event in trace.events if event.type in {EventType.FSYC, EventType.FDATASYNC} and event.return_code == 0}
    for event in trace.writes():
        if durability.write_prefixes.get(event.event_id, 0) > 0:
            durable.add(event.event_id)
    durable.update(event_id for event_id, persisted in durability.namespace_outcomes.items() if persisted)
    durable.update(event_id for event_id, persisted in durability.metadata_outcomes.items() if persisted)
    return frozenset(durable)


def _context(trace: Trace, durability: DurabilityVector, point: Event, aliases: Mapping[str, str], not_before: Event | None = None) -> ContractContext:
    sync_by_path: dict[str, list[Event]] = {}
    fd_paths: dict[int, str] = {}
    for event in trace.events:
        if event.seq >= point.seq:
            break
        if event.return_code != 0:
            continue
        if event.type == EventType.OPEN and event.fd is not None and event.path is not None:
            fd_paths[event.fd] = event.path
        elif event.type == EventType.CLOSE and event.fd is not None:
            fd_paths.pop(event.fd, None)
        elif event.type in {EventType.FSYC, EventType.FDATASYNC}:
            if not_before is not None and event.seq <= not_before.seq:
                continue
            path = fd_paths.get(event.fd or -1)
            if path is not None:
                sync_by_path.setdefault(path, []).append(event)
    sync_points = {path: frozenset({point.event_id}) for path, events in sync_by_path.items() if events}
    return ContractContext(
        aliases=aliases,
        durable_events=_durable_events(trace, durability),
        visible_events=frozenset(event.event_id for event in trace.events if event.type == EventType.OPEN and event.return_code == 0),
        atomic_events=frozenset(event.event_id for event in trace.events if event.type == EventType.RENAME and event.return_code == 0),
        sync_points=sync_points,
    )


def bind_audit(audit: AuditItem, spec: BindingSpec, trace: Trace, durability: DurabilityVector, source_root: str | Path) -> tuple[BindingInstance, ...]:
    if audit.id != spec.audit_id:
        raise BindingError(f"audit id mismatch: {audit.id} != {spec.audit_id}")
    expected_args = set(audit.predicate.args)
    supplied_args = {argument.name for argument in spec.arguments}
    if expected_args != supplied_args:
        raise BindingError(f"argument mismatch for {audit.id}: {supplied_args} != {expected_args}")
    validate_source_site(source_root, spec.site)
    if spec.anchor is not None:
        driver_events = _select(spec.anchor, trace, {})
        driver = None
    else:
        drivers = [argument for argument in spec.arguments if argument.selector.multiple]
        if len(drivers) > 1:
            raise BindingError(f"multiple driving arguments are unsupported: {audit.id}")
        driver = drivers[0] if drivers else spec.arguments[0]
        driver_events = _select(driver.selector, trace, {})
    if not driver_events:
        return (BindingInstance("unmapped", {}, None, "driver selector matched no events"),)
    results: list[BindingInstance] = []
    for driver_event in driver_events:
        if spec.anchor is not None:
            bound = {"_anchor": driver_event}
            aliases: dict[str, str] = {}
        else:
            bound = {driver.name: driver_event}
            aliases = {driver.name: driver_event.path if driver.resource and driver_event.path else driver_event.event_id}
        try:
            pending = [argument for argument in spec.arguments if driver is None or argument.name != driver.name]
            while pending:
                deferred: list[ArgumentBinding] = []
                for argument in pending:
                    dependencies = {argument.selector.after, argument.selector.before} - {None}
                    if dependencies - set(bound):
                        deferred.append(argument)
                        continue
                    matches = _select(argument.selector, trace, bound)
                    if not matches:
                        results.append(BindingInstance("unmapped", dict(aliases), None, f"no event for {argument.name}"))
                        pending = []
                        break
                    selected = matches[0]
                    bound[argument.name] = selected
                    aliases[argument.name] = selected.path if argument.resource and selected.path else selected.event_id
                else:
                    if len(deferred) == len(pending):
                        raise BindingError("unresolved argument dependency")
                    pending = deferred
                    continue
                break
            else:
                point = bound[audit.predicate.args[1]] if len(audit.predicate.args) == 2 else driver_event
                context = _context(trace, durability, point, aliases, not_before=driver_event if spec.anchor is not None else None)
                value = evaluate(audit.predicate, context)
                results.append(BindingInstance("pass" if value else "violation", dict(aliases), value, ""))
        except BindingError as exc:
            results.append(BindingInstance("binding_error", dict(aliases), None, str(exc)))
    return tuple(results)


def summarize_instances(instances: tuple[BindingInstance, ...]) -> dict[str, object]:
    statuses = [instance.status for instance in instances]
    if "binding_error" in statuses:
        status = "binding_error"
    elif "violation" in statuses:
        status = "violation"
    elif "unmapped" in statuses:
        status = "unmapped"
    else:
        status = "pass"
    return {
        "status": status,
        "complete": all(instance.status != "unmapped" for instance in instances),
        "instances": [
            {"status": instance.status, "aliases": dict(instance.aliases), "value": instance.value, "reason": instance.reason}
            for instance in instances
        ],
    }
