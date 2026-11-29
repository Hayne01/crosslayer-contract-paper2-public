from __future__ import annotations

from dataclasses import replace
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from crosslayer_contract.bindings import BindingError, SourceSite, bind_audit, load_binding_specs, summarize_instances, validate_source_site
from crosslayer_contract.catalog import ALL_AUDITS
from crosslayer_contract.events import DurabilityVector, Event, EventType, Trace


ROOT = Path(__file__).resolve().parents[1]


def _spec(audit_id: str):
    return next(spec for spec in load_binding_specs(ROOT / "config/qwen-new-bindings.json") if spec.audit_id == audit_id)


def _audit(audit_id: str):
    return next(item for item in ALL_AUDITS if item.id == audit_id)


def _trace() -> Trace:
    return Trace(
        (
            Event("e1", 1, EventType.OPEN, path="000001.log", fd=4),
            Event("e2", 2, EventType.WRITE, path="000001.log", fd=4, data_b64="YWJj"),
            Event("e3", 3, EventType.FDATASYNC, path="000001.log", fd=4),
            Event("e4", 4, EventType.ACK, metadata={"seqno": 1}),
            Event("e5", 5, EventType.OPEN, path="MANIFEST-000001", fd=5),
            Event("e6", 6, EventType.FDATASYNC, path="MANIFEST-000001", fd=5),
            Event("e7", 7, EventType.RENAME, path="000001.dbtmp", metadata={"new_path": "CURRENT"}),
            Event("e8", 8, EventType.OPEN, path=".", fd=6),
            Event("e9", 9, EventType.FSYC, path=".", fd=6),
            Event("e10", 10, EventType.RENAME, path="000002.dbtmp", metadata={"new_path": "CURRENT"}),
        )
    )


def _durability() -> DurabilityVector:
    return DurabilityVector(
        write_prefixes={"e2": 3},
        namespace_outcomes={"e7": True, "e10": True},
    )


def test_source_anchored_bindings_resolve_real_leveldb_trace() -> None:
    trace = _trace()
    durability = _durability()
    a03 = summarize_instances(bind_audit(_audit("A03"), _spec("A03"), trace, durability, ROOT))
    a05 = summarize_instances(bind_audit(_audit("A05"), _spec("A05"), trace, durability, ROOT))
    a06 = summarize_instances(bind_audit(_audit("A06"), _spec("A06"), trace, durability, ROOT))
    assert a03["status"] == "pass"
    assert a05["status"] == "pass"
    assert a06["status"] == "unmapped"
    assert a06["complete"] is False
    assert a06["instances"][0]["aliases"]["fsync(dir(CURRENT))"] == "e9"


def test_missing_directory_barrier_is_not_silently_passed() -> None:
    trace = Trace(_trace().events[:7])
    durability = DurabilityVector(write_prefixes={"e2": 3}, namespace_outcomes={"e7": True})
    result = summarize_instances(bind_audit(_audit("A06"), _spec("A06"), trace, durability, ROOT))
    assert result["status"] == "unmapped"
    assert result["complete"] is False


def test_nondurable_rename_is_a_bound_violation() -> None:
    trace = Trace(_trace().events[:9])
    durability = DurabilityVector(write_prefixes={"e2": 3}, namespace_outcomes={"e7": False})
    result = summarize_instances(bind_audit(_audit("A06"), _spec("A06"), trace, durability, ROOT))
    assert result["status"] == "violation"
    assert result["instances"][0]["value"] is False


def test_ambiguous_selector_is_a_binding_error() -> None:
    spec = _spec("A03")
    changed = replace(spec, arguments=(replace(spec.arguments[0], selector=replace(spec.arguments[0].selector, multiple=False, nearest_before=False)), spec.arguments[1]))
    trace = Trace(
        _trace().events[:3]
        + (Event("e3b", 4, EventType.FDATASYNC, path="000001.log", fd=4), Event("e4", 5, EventType.ACK, metadata={"seqno": 1}))
    )
    result = summarize_instances(bind_audit(_audit("A03"), changed, trace, DurabilityVector(write_prefixes={"e2": 3}), ROOT))
    assert result["status"] == "binding_error"
    assert "expected one event" in result["instances"][0]["reason"]


def test_source_hash_is_platform_independent(tmp_path: Path) -> None:
    content = b"first line\nsecond line\n"
    site = SourceSite(
        path="source.cc",
        start_line=1,
        end_line=2,
        sha256=hashlib.sha256(content).hexdigest(),
        tokens=("first line", "second line"),
    )
    for name, data in (("lf.cc", content), ("crlf.cc", content.replace(b"\n", b"\r\n"))):
        path = tmp_path / name
        path.write_bytes(data)
        validate_source_site(tmp_path, replace(site, path=name))


def test_stale_source_hash_is_rejected() -> None:
    spec = _spec("A06")
    changed = replace(spec, site=replace(spec.site, sha256="0" * 64))
    with pytest.raises(BindingError, match="source hash mismatch"):
        bind_audit(_audit("A06"), changed, _trace(), _durability(), ROOT)


def test_derived_rule_rejects_missing_post_rename_directory_sync() -> None:
    trace = Trace(
        (
            Event("e1", 1, EventType.OPEN, path=".", fd=6),
            Event("e2", 2, EventType.FSYC, path=".", fd=6),
            Event("e3", 3, EventType.RENAME, path="CURRENT.tmp", metadata={"new_path": "CURRENT"}),
            Event("e4", 4, EventType.OPEN, path="CURRENT", fd=7),
        )
    )
    result = summarize_instances(bind_audit(_audit("A06-defense"), _spec("A06-defense"), trace, DurabilityVector(), ROOT))
    assert result["status"] == "violation"
    assert result["instances"][0]["value"] is False


def test_derived_rule_accepts_post_rename_directory_sync_before_next_boundary() -> None:
    trace = Trace(
        (
            Event("e1", 1, EventType.OPEN, path=".", fd=6),
            Event("e2", 2, EventType.RENAME, path="CURRENT.tmp", metadata={"new_path": "CURRENT"}),
            Event("e3", 3, EventType.OPEN, path=".", fd=7),
            Event("e4", 4, EventType.FSYC, path=".", fd=7),
            Event("e5", 5, EventType.CLOSE, path=".", fd=7),
            Event("e6", 6, EventType.OPEN, path="CURRENT", fd=8),
        )
    )
    result = summarize_instances(bind_audit(_audit("A06-defense"), _spec("A06-defense"), trace, DurabilityVector(), ROOT))
    assert result["status"] == "pass"


def test_bound_audit_counts_unevaluated_rows_explicitly(tmp_path: Path) -> None:
    script = ROOT / "scripts/qwen-new-bind_audits.py"
    spec = importlib.util.spec_from_file_location("qwen_new_bind_audits", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    trace = _trace()
    trace_path = tmp_path / "trace.jsonl"
    trace.to_jsonl(trace_path)
    rows = [
        {"cut": 9, "evaluation_error": "crash outcome space too large"},
        {"cut": 8, "index": 0, "evaluation_error": "ValueError: failed"},
        {
            "cut": 10,
            "classification": "pass",
            "write_prefixes": {"e2": 3},
            "namespace_outcomes": {"e7": True, "e10": True},
            "metadata_outcomes": {},
        },
    ]
    results_path = tmp_path / "results.jsonl"
    results_path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    result = module.analyze(
        ROOT,
        ROOT / "config/qwen-new-bindings.json",
        trace_path,
        results_path,
        False,
    )
    assert result["outcomes_total"] == 3
    assert result["outcomes_evaluated"] == 1
    assert result["enumeration_errors"] == 1
    assert result["evaluation_errors"] == 1
    assert result["profile_skipped"] == 0
