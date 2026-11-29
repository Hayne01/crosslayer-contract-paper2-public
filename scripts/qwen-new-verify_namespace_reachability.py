from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
from typing import Any


MAGIC = 0x6A736677736872
MARK = 1 << 3
DISCARD = 1 << 2


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def authenticate_files(root: Path) -> None:
    manifest = root / "SHA256SUMS"
    recorded: dict[str, tuple[str, int]] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        expected, relative, size = line.split("  ")
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts or relative in recorded:
            raise ValueError(f"unsafe or duplicate manifest path: {relative}")
        recorded[relative] = (expected, int(size))
    present = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    if present != set(recorded):
        raise ValueError(f"manifest coverage mismatch: missing={sorted(set(recorded) - present)}, extra={sorted(present - set(recorded))}")
    for relative, (expected, size) in recorded.items():
        path = root / relative
        if path.stat().st_size != size:
            raise ValueError(f"size mismatch: {relative}")
        if digest(path.read_bytes()) != expected:
            raise ValueError(f"digest mismatch: {relative}")


def decode_log(data: bytes) -> tuple[int, list[dict[str, Any]]]:
    if len(data) < 512:
        raise ValueError("short log")
    magic, version, count, sector_size = struct.unpack_from("<QQQI", data)
    if magic != MAGIC or version != 1:
        raise ValueError("unsupported log header")
    if sector_size < 512 or sector_size > 65536 or sector_size & (sector_size - 1):
        raise ValueError("invalid sector size")
    offset = sector_size
    entries: list[dict[str, Any]] = []
    for index in range(count):
        if offset + 32 > len(data):
            raise ValueError("truncated header")
        sector, sectors, flags, data_len = struct.unpack_from("<QQQQ", data, offset)
        if flags & MARK and (sectors or data_len > sector_size - 32):
            raise ValueError("invalid mark entry")
        if flags & DISCARD:
            length = 0
        elif flags & MARK:
            length = data_len
        else:
            length = sectors * sector_size if sectors else data_len
        payload_start = offset + (32 if flags & MARK else sector_size)
        payload_end = payload_start + length
        following = offset + sector_size if flags & MARK else ((payload_end + sector_size - 1) // sector_size) * sector_size
        if following > len(data):
            raise ValueError("truncated payload")
        payload = data[payload_start:payload_end]
        entries.append(
            {
                "index": index,
                "sector": sector,
                "nr_sectors": sectors,
                "flags": flags,
                "data_len": data_len,
                "payload": payload,
                "log_offset": offset,
                "mark": payload.decode("utf-8", errors="replace").rstrip("\x00") if flags & MARK else None,
            }
        )
        offset = following
    return sector_size, entries


def replay(image: bytearray, entry: dict[str, Any], sector_size: int) -> None:
    if entry["flags"] & MARK:
        return
    if entry["flags"] & DISCARD:
        payload = bytes(entry["nr_sectors"] * sector_size)
    else:
        payload = entry["payload"]
    if not payload:
        return
    start = entry["sector"] * sector_size
    end = start + len(payload)
    if end > len(image):
        raise ValueError("write outside image")
    image[start:end] = bytes(len(payload)) if entry["flags"] & DISCARD else payload


def verify(root: Path) -> dict[str, object]:
    authenticate_files(root)
    summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
    if summary.get("schema") != "crosslayer-namespace-prefix-reachability-v1":
        raise ValueError("wrong schema")
    sector_size, entries = decode_log((root / "log.img").read_bytes())
    if summary["environment"]["sector_size"] != sector_size:
        raise ValueError("sector size mismatch")
    exported = summary["dm_log_writes"]["entries_json"]
    if len(exported) != len(entries):
        raise ValueError("entry count mismatch")
    for expected, actual in zip(exported, entries):
        for key in ("index", "sector", "nr_sectors", "flags", "data_len", "log_offset", "mark"):
            if expected[key] != actual[key]:
                raise ValueError(f"entry {actual['index']} field mismatch: {key}")
        if expected["payload_bytes"] != len(actual["payload"]) or expected["payload_sha256"] != digest(actual["payload"]):
            raise ValueError(f"entry {actual['index']} payload mismatch")

    marks = {entry["mark"]: entry["index"] for entry in entries if entry["flags"] & MARK}
    if marks != summary["dm_log_writes"]["marks"]:
        raise ValueError("marks mismatch")
    baseline_index = marks["baseline"]
    settled_index = marks["unlink-settled"]
    final_replay = bytearray(len((root / "data.img").read_bytes()))
    for entry in entries:
        replay(final_replay, entry, sector_size)
    if digest(final_replay) != digest((root / "data.img").read_bytes()):
        raise ValueError("full replay mismatch")
    baseline = bytearray(len(final_replay))
    for entry in entries[:baseline_index]:
        replay(baseline, entry, sector_size)
    if digest(baseline) != summary["baseline"]["image_sha256"]:
        raise ValueError("baseline replay mismatch")
    if digest((root / "snapshots" / "baseline.img").read_bytes()) != digest(baseline):
        raise ValueError("baseline snapshot mismatch")
    image = baseline

    records = summary["prefix_records"]
    position = 0
    for entry in entries[baseline_index + 1 : settled_index + 1]:
        replay(image, entry, sector_size)
        if entry["flags"] & MARK or not entry["payload"]:
            continue
        if position >= len(records) or records[position]["entry_index"] != entry["index"]:
            raise ValueError("prefix ordering mismatch")
        record = records[position]
        if record["image_sha256"] != digest(image):
            raise ValueError(f"prefix {entry['index']} replay mismatch")
        position += 1
    if position != len(records):
        raise ValueError("prefix coverage mismatch")
    expected_target = any(record["classification"] == "unlink_only_target" for record in records)
    if expected_target != summary["target_reached"]:
        raise ValueError("target status mismatch")
    if expected_target and not any(state["classification"] == "unlink_only_target" for state in summary["observed_states"]):
        raise ValueError("target has no preserved observed state")
    expected_status = "target_reached" if expected_target else "target_not_reached_in_bounded_prefixes"
    if summary["status"] != expected_status:
        raise ValueError("status mismatch")
    snapshot_hashes = {record["image_sha256"] for record in records}
    for state in summary["observed_states"]:
        if state["image_sha256"] not in snapshot_hashes:
            raise ValueError("observed state has no matching prefix")
        snapshot = root / "snapshots" / state["snapshot"]
        if digest(snapshot.read_bytes()) != state["image_sha256"]:
            raise ValueError("observed state snapshot mismatch")
    return {"status": summary["status"], "entries": len(entries), "prefixes": len(records)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory.resolve()), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
