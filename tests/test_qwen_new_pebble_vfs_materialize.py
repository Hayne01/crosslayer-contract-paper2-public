from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "qwen_new_pebble_vfs_materialize",
    ROOT / "scripts" / "qwen-new-pebble_vfs_materialize.py",
)
assert SPEC is not None and SPEC.loader is not None
materialize_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(materialize_module)
MaterializationError = materialize_module.MaterializationError
materialize = materialize_module.materialize


def event(seq: int, operation: str, name: str = "", **fields: object) -> dict[str, object]:
    result: dict[str, object] = {"seq": seq, "op": operation}
    if name:
        result["path"] = name
    result.update(fields)
    return result


def trace(root: Path, events: list[dict[str, object]]) -> dict[str, object]:
    return {
        "schema": "crosslayer-pebble-vfs-trace-v1",
        "root": str(root),
        "events": events,
    }


def test_partial_write_prefix_is_materialized(tmp_path: Path) -> None:
    root = tmp_path / "source"
    events = [
        event(1, "mkdir_all", str(root)),
        event(2, "create", str(root / "CURRENT"), handle=1),
        event(
            3,
            "write",
            str(root / "CURRENT"),
            handle=1,
            offered_bytes=7,
            written_bytes=3,
            prefix_hex=b"abc".hex(),
            error="input/output error",
        ),
    ]
    output = tmp_path / "image"
    report = materialize(trace(root, events), 3, output)
    assert (output / "CURRENT").read_bytes() == b"abc"
    repeated = materialize(trace(root, events), 3, tmp_path / "same")
    assert repeated == report
    assert (tmp_path / "same" / "CURRENT").read_bytes() == b"abc"
    assert report["events_applied"] == 3
    assert report["files"] == [
        {
            "path": "CURRENT",
            "bytes": 3,
            "sha256": materialize_module.hashlib.sha256(b"abc").hexdigest(),
        }
    ]


def test_second_rename_lost_keeps_old_current(tmp_path: Path) -> None:
    root = tmp_path / "source"
    events = [
        event(1, "create", str(root / "old"), handle=1),
        event(2, "write", str(root / "old"), handle=1, offered_bytes=3, written_bytes=3, prefix_hex=b"old".hex()),
        event(3, "close", str(root / "old"), handle=1),
        event(4, "create", str(root / "new"), handle=2),
        event(5, "write", str(root / "new"), handle=2, offered_bytes=3, written_bytes=3, prefix_hex=b"new".hex()),
        event(6, "close", str(root / "new"), handle=2),
        event(7, "rename", str(root / "CURRENT"), old_path=str(root / "new")),
    ]
    materialize(trace(root, events), 6, tmp_path / "image")
    assert (tmp_path / "image" / "old").read_bytes() == b"old"
    assert (tmp_path / "image" / "new").read_bytes() == b"new"
    assert not (tmp_path / "image" / "CURRENT").exists()
    materialize(trace(root, events), 7, tmp_path / "renamed")
    assert (tmp_path / "renamed" / "CURRENT").read_bytes() == b"new"
    assert not (tmp_path / "renamed" / "new").exists()


def test_failed_open_and_missing_remove_are_noops(tmp_path: Path) -> None:
    root = tmp_path / "source"
    events = [
        event(1, "open", str(root / "CURRENT"), error="not found"),
        event(2, "remove", str(root / "temporary"), error="not found", error_kind="not_exist"),
    ]
    report = materialize(trace(root, events), 2, tmp_path / "image")
    assert report["files"] == []
    assert list((tmp_path / "image").iterdir()) == []


@pytest.mark.parametrize(
    "events",
    [
        [event(1, "create", "db", handle=1), event(2, "link", "alias", old_path="db")],
        [event(1, "create", "db", handle=1), event(2, "remove_all", "db")],
        [event(1, "create", "db", handle=1), event(2, "reuse_for_write", "next", old_path="db")],
        [event(1, "create", "db", handle=1), event(2, "create", "db", handle=2)],
        [
            event(1, "create", "db", handle=1),
            event(2, "rename", "next", old_path="db"),
            event(3, "write", "db", handle=1, offered_bytes=1, written_bytes=1, prefix_hex="61"),
        ],
        [
            event(1, "create", "db", handle=1),
            event(2, "write", "db", handle=1, offered_bytes=1, written_bytes=1, prefix_hex="61", invalid_write_count=True),
        ],
        [event(1, "create", "db", handle=1), event(2, "write", "db", handle=1, offered_bytes=1, written_bytes=2, prefix_hex="6162")],
        [event(1, "remove", "db", error="permission denied")],
        [event(1, "create", "../outside", handle=1)],
    ],
)
def test_unsupported_or_ambiguous_traces_fail_closed(
    tmp_path: Path, events: list[dict[str, object]]
) -> None:
    with pytest.raises(MaterializationError):
        materialize(trace(tmp_path / "source", events), len(events), tmp_path / "image")


def test_output_inside_workload_root_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "source"
    with pytest.raises(MaterializationError, match="outside"):
        materialize(trace(root, []), 0, root / "image")


def test_existing_output_is_not_overwritten(tmp_path: Path) -> None:
    root = tmp_path / "source"
    output = tmp_path / "image"
    output.mkdir()
    (output / "keep").write_bytes(b"keep")
    with pytest.raises(MaterializationError, match="must be empty"):
        materialize(trace(root, []), 0, output)
    assert (output / "keep").read_bytes() == b"keep"
