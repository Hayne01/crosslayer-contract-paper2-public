from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from .events import DurabilityVector, Event, EventType, Trace
from .materialize import synced_write_ids


@dataclass(frozen=True)
class GuaranteeProfile:
    name: str
    version: str
    file_sync_closure: bool
    directory_sync_closure: bool
    description: str
    references: tuple[str, ...] = ()
    scope: str = "unspecified"
    claim: str = "unspecified"

    def digest(self) -> str:
        payload = {
            "name": self.name,
            "version": self.version,
            "file_sync_closure": self.file_sync_closure,
            "directory_sync_closure": self.directory_sync_closure,
            "description": self.description,
            "references": list(self.references),
            "scope": self.scope,
            "claim": self.claim,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "version": self.version,
            "digest": self.digest(),
            "file_sync_closure": self.file_sync_closure,
            "directory_sync_closure": self.directory_sync_closure,
            "description": self.description,
            "references": list(self.references),
            "scope": self.scope,
            "claim": self.claim,
        }


UNCONSTRAINED = GuaranteeProfile(
    name="unconstrained",
    version="1",
    file_sync_closure=False,
    directory_sync_closure=False,
    description="No necessary persistence closure is imposed; retained as a simulator over-approximation.",
    scope="simulator",
    claim="over-approximation; physical reachability unproven",
)

LINUX_SYNC_MINIMAL = GuaranteeProfile(
    name="linux-sync-minimal",
    version="2",
    file_sync_closure=True,
    directory_sync_closure=True,
    description=(
        "Necessary Linux operation-level closure only: a successful file fsync/fdatasync persists prior "
        "writes and truncations of that file; directory-entry durability is required only after a successful "
        "fsync/fdatasync of each affected parent directory. A cross-directory rename requires both parents. "
        "The profile is not a portable POSIX directory guarantee, does not assert that unsynced operations "
        "are lost, and is not sufficient to establish physical reachability."
    ),
    references=(
        "Linux fsync(2)",
        "Linux fdatasync(2)",
        "Linux open(2) directory descriptors",
    ),
    scope="linux-documented-minimum",
    claim="necessary closure; not sufficient for reachability",
)


@dataclass(frozen=True)
class GuaranteeCondition:
    rule: str
    premise: tuple[str, ...]
    event_id: str
    dimension: str
    required: int | bool

    def satisfied(self, durability: DurabilityVector) -> bool:
        if self.dimension == "write_prefix":
            return durability.write_prefixes.get(self.event_id, 0) == self.required
        if self.dimension == "namespace":
            return durability.namespace_outcomes.get(self.event_id, False) == self.required
        if self.dimension == "metadata":
            return durability.metadata_outcomes.get(self.event_id, False) == self.required
        raise ValueError(f"unknown durability dimension: {self.dimension}")

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule,
            "premise": list(self.premise),
            "event_id": self.event_id,
            "dimension": self.dimension,
            "required": self.required,
        }


def guarantee_truth_table(trace: Trace, profile: GuaranteeProfile) -> tuple[GuaranteeCondition, ...]:
    conditions: list[GuaranteeCondition] = []
    if profile.file_sync_closure:
        synced = synced_write_ids(trace)
        for event in trace.writes():
            if event.event_id in synced:
                conditions.append(
                    GuaranteeCondition(
                        "file-sync",
                        ("successful file fsync/fdatasync after the write",),
                        event.event_id,
                        "write_prefix",
                        len(event.data),
                    )
                )
        conditions.extend(
            GuaranteeCondition(
                "truncate-sync",
                ("successful file fsync/fdatasync after the truncate",),
                event_id,
                "metadata",
                True,
            )
            for event_id in sorted(required_truncate_events(trace))
        )
    if profile.directory_sync_closure:
        conditions.extend(
            GuaranteeCondition(
                "directory-sync",
                ("successful fsync/fdatasync of every affected parent directory",),
                event_id,
                "namespace",
                True,
            )
            for event_id in sorted(required_namespace_events(trace))
        )
    return tuple(conditions)


def _parent(path: str) -> str:
    normalized = str(PurePosixPath(path))
    if normalized in {"", "."}:
        return "."
    parent = str(PurePosixPath(normalized).parent)
    return parent if parent else "."


def _directory_path(path: str) -> str | None:
    if path == ".":
        return "."
    if not path.endswith("/"):
        return None
    return str(PurePosixPath(path))


def required_namespace_events(trace: Trace) -> set[str]:
    required: set[str] = set()
    fd_directories: dict[int, str] = {}
    pending: dict[str, tuple[frozenset[str], set[str]]] = {}
    for event in trace.events:
        if event.return_code != 0:
            continue
        if event.type == EventType.OPEN:
            directory = _directory_path(event.path or "")
            if event.fd is not None:
                if directory is None:
                    fd_directories.pop(event.fd, None)
                else:
                    fd_directories[event.fd] = directory
        elif event.type == EventType.CLOSE:
            if event.fd is not None:
                fd_directories.pop(event.fd, None)
        elif event.type == EventType.RENAME:
            old_parent = _parent(event.path or "")
            new_parent = _parent(str(event.metadata["new_path"]))
            pending[event.event_id] = (frozenset((old_parent, new_parent)), set())
        elif event.type == EventType.UNLINK:
            pending[event.event_id] = (frozenset((_parent(event.path or ""),)), set())
        elif event.type in {EventType.FSYC, EventType.FDATASYNC}:
            directory = fd_directories.get(event.fd or -1)
            if directory is None:
                continue
            for event_id, (targets, synced) in tuple(pending.items()):
                if directory not in targets:
                    continue
                synced.add(directory)
                if targets <= synced:
                    required.add(event_id)
                    del pending[event_id]
    return required


def required_truncate_events(trace: Trace) -> set[str]:
    required: set[str] = set()
    fd_paths: dict[int, str] = {}
    pending: list[tuple[str, str]] = []
    for event in trace.events:
        if event.return_code != 0:
            continue
        if event.type == EventType.OPEN:
            if event.fd is not None and event.path is not None:
                fd_paths[event.fd] = event.path
        elif event.type == EventType.CLOSE:
            if event.fd is not None:
                fd_paths.pop(event.fd, None)
        elif event.type == EventType.TRUNCATE and event.path is not None:
            pending.append((event.event_id, event.path))
        elif event.type in {EventType.FSYC, EventType.FDATASYNC}:
            path = fd_paths.get(event.fd or -1)
            if path is None:
                continue
            remaining: list[tuple[str, str]] = []
            for event_id, target_path in pending:
                if target_path == path:
                    required.add(event_id)
                else:
                    remaining.append((event_id, target_path))
            pending = remaining
    return required


def outcome_satisfies_profile(trace: Trace, durability: DurabilityVector, profile: GuaranteeProfile) -> bool:
    return not profile_violations(trace, durability, profile)


def profile_violations(trace: Trace, durability: DurabilityVector, profile: GuaranteeProfile) -> tuple[str, ...]:
    durability.validate(trace)
    violations: list[str] = []
    if profile.file_sync_closure:
        for event in trace.writes():
            if event.event_id in synced_write_ids(trace):
                persisted = durability.write_prefixes.get(event.event_id, len(event.data))
                if persisted != len(event.data):
                    violations.append(f"file-sync:{event.event_id}")
        violations.extend(
            f"truncate-sync:{event_id}"
            for event_id in sorted(required_truncate_events(trace))
            if not durability.metadata_outcomes.get(event_id, False)
        )
    if profile.directory_sync_closure:
        violations.extend(
            f"directory-sync:{event_id}"
            for event_id in sorted(required_namespace_events(trace))
            if not durability.namespace_outcomes.get(event_id, False)
        )
    return tuple(violations)


@dataclass(frozen=True)
class GuaranteeConfiguration:
    payload: Mapping[str, Any]

    @property
    def digest(self) -> str:
        encoded = json.dumps(self.payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @property
    def engine_profile(self) -> str:
        return str(self.payload["engine_profile"])

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": str(self.payload["schema"]),
            "version": str(self.payload["version"]),
            "digest": self.digest,
            "engine_profile": self.engine_profile,
            "filesystems": sorted(self.payload["filesystems"]),
        }

    def assess(self, namespace_outcomes: Mapping[str, bool]) -> dict[str, object]:
        assessments: dict[str, object] = {}
        for filesystem in sorted(self.payload["filesystems"]):
            declaration = self.payload["filesystems"][filesystem]
            assessment: dict[str, object] = {
                "status": declaration["status"],
                "operation_semantics": declaration["operation_semantics"],
                "physical_reachability": "not-established",
            }
            for control in self.payload["controls"].values():
                if control["filesystem"] != filesystem:
                    continue
                target = self.payload["targets"][control["target"]]["namespace_outcomes"]
                assessment.update(
                    {
                        "control_id": control["id"],
                        "control_status": control["status"],
                        "control_scope": control["scope"],
                        "prefix_count": control["prefix_count"],
                        "matches_control_target": all(
                            namespace_outcomes.get(event_id) is required
                            for event_id, required in target.items()
                        ),
                    }
                )
            assessments[filesystem] = assessment
        return {
            "configuration_digest": self.digest,
            "engine_profile": self.engine_profile,
            "filesystems": assessments,
        }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_guarantee_configuration(path: Path) -> GuaranteeConfiguration:
    payload = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(payload, dict) or payload.get("schema") != "crosslayer-filesystem-guarantees-v1":
        raise ValueError("unsupported filesystem guarantee configuration schema")
    if payload.get("version") != "1" or payload.get("engine_profile") != "linux-sync-minimal":
        raise ValueError("unsupported guarantee configuration version or engine profile")
    closure = payload.get("closure")
    if not isinstance(closure, dict) or set(closure) != {
        "file_sync",
        "directory_sync",
        "cross_directory_rename",
        "unsynchronized_operations",
    }:
        raise ValueError("incomplete closure declaration")
    filesystems = payload.get("filesystems")
    if not isinstance(filesystems, dict) or set(filesystems) != {"ext4", "xfs", "f2fs"}:
        raise ValueError("configuration must declare ext4, XFS, and F2FS")
    for name, declaration in filesystems.items():
        if not isinstance(declaration, dict):
            raise ValueError(f"invalid filesystem declaration: {name}")
        if declaration.get("status") not in {"bounded-control-only", "not-established"}:
            raise ValueError(f"invalid reachability status: {name}")
        if not isinstance(declaration.get("operation_semantics"), str):
            raise ValueError(f"missing operation semantics: {name}")
        claims = declaration.get("prohibited_claims")
        if not isinstance(claims, list) or not claims or not all(isinstance(item, str) for item in claims):
            raise ValueError(f"invalid prohibited claims: {name}")
    targets = payload.get("targets")
    if not isinstance(targets, dict) or "leveldb-stale-current" not in targets:
        raise ValueError("missing stale-CURRENT target")
    target = targets["leveldb-stale-current"]
    expected = {"e15": True, "e32": False, "e33": True}
    if not isinstance(target, dict) or target.get("namespace_outcomes") != expected:
        raise ValueError("stale-CURRENT target does not match the declared causal slice")
    controls = payload.get("controls")
    if not isinstance(controls, dict) or set(controls) != {"ext4-dm-log-writes-46291043965"}:
        raise ValueError("unexpected reachability control set")
    for control_id, control in controls.items():
        if not isinstance(control, dict):
            raise ValueError(f"invalid control: {control_id}")
        if control.get("id") != control_id or control.get("filesystem") != "ext4":
            raise ValueError(f"invalid control identity: {control_id}")
        if control.get("target") != "leveldb-stale-current":
            raise ValueError(f"invalid control target: {control_id}")
        if control.get("status") != "target_not_reached_in_bounded_prefixes":
            raise ValueError(f"invalid control status: {control_id}")
        if type(control.get("prefix_count")) is not int or control["prefix_count"] != 19:
            raise ValueError(f"invalid control prefix count: {control_id}")
    return GuaranteeConfiguration(payload)
