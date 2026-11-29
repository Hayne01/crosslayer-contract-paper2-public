from __future__ import annotations

import errno
import json
from pathlib import Path
import socket
import struct
import sys
import threading

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import nbd_server  # noqa: E402
from nbd_server import (  # noqa: E402
    CMD_FLAG_FUA,
    CMD_FLUSH,
    CMD_READ,
    CMD_WRITE,
    FLAG_FIXED_NEWSTYLE,
    FLAG_NO_ZEROES,
    IHAVEOPT,
    OPT_GO,
    REQUEST_MAGIC,
    REPLY_MAGIC,
    NbdServer,
    OPTION_REPLY_MAGIC,
    VolatileDisk,
    recv_exact,
    serve_connection,
)
from run_nbd_powercut import (  # noqa: E402
    acknowledgement_matches_expected,
    acknowledgement_state,
    classify_recovery,
    expected_key_value,
    has_expected_record,
    has_ordered_markers,
    is_current_missing_error,
    namespace_state,
)


def request(command: int, handle: int, offset: int = 0, length: int = 0, flags: int = 0, payload: bytes = b"") -> bytes:
    return struct.pack(">IHHQQI", REQUEST_MAGIC, flags, command, handle, offset, length) + payload


def test_nbd_write_is_volatile_until_flush(tmp_path: Path) -> None:
    image = tmp_path / "disk.img"
    image.write_bytes(b"\0" * 4096)
    disk = VolatileDisk(image)
    client, server = socket.socketpair()
    thread = threading.Thread(target=serve_connection, args=(server, disk))
    thread.start()
    try:
        magic, options, server_flags = struct.unpack(">QQH", recv_exact(client, 18))
        assert magic == 0x4E42444D41474943
        assert options == IHAVEOPT
        assert server_flags & FLAG_NO_ZEROES
        client.sendall(struct.pack(">I", FLAG_FIXED_NEWSTYLE | FLAG_NO_ZEROES))
        client.sendall(struct.pack(">QII", IHAVEOPT, OPT_GO, 4) + struct.pack(">I", 0))
        reply = struct.unpack(">QIII", recv_exact(client, 20))
        assert reply == (OPTION_REPLY_MAGIC, OPT_GO, 3, 12)
        assert len(recv_exact(client, 12)) == 12
        assert struct.unpack(">QIII", recv_exact(client, 20)) == (OPTION_REPLY_MAGIC, OPT_GO, 1, 0)
        client.sendall(request(CMD_WRITE, 1, 128, 4, payload=b"data"))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, 0, 1)
        assert image.read_bytes()[128:132] == b"\0" * 4
        assert disk.read(128, 4) == b"data"
        client.sendall(request(CMD_FLUSH, 2))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, 0, 2)
        assert image.read_bytes()[128:132] == b"data"
        client.sendall(request(CMD_READ, 3, 128, 4))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, 0, 3)
        assert recv_exact(client, 4) == b"data"
        client.sendall(request(CMD_WRITE, 4, 256, 4, flags=CMD_FLAG_FUA, payload=b"fua!"))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, 0, 4)
        assert image.read_bytes()[256:260] == b"fua!"
        assert disk.flush_count == 2
        assert disk.fua_count == 1
    finally:
        client.close()
        thread.join(timeout=2)
    assert not thread.is_alive()


def test_nbd_server_binds_ephemeral_port(tmp_path: Path) -> None:
    image = tmp_path / "disk.img"
    image.write_bytes(b"\0" * 512)
    server = NbdServer(image)
    assert server.disk.size == 512
    server.start()
    server.close()
    assert not server._thread.is_alive()


def test_current_missing_error_matches_leveldb_open_semantics() -> None:
    assert is_current_missing_error(
        "Invalid argument: /db: does not exist (create_if_missing is false)\n"
    )
    assert not is_current_missing_error("IO error: /db/LOCK: Permission denied\n")
    assert not is_current_missing_error("Corruption: /db/MANIFEST-000001: bad record\n")


def test_acknowledgement_state_requires_sync_for_durability() -> None:
    lines = [
        "NBD_GUEST_READY",
        '{"acknowledged":true,"sync":false}',
        '{"acknowledged":true,"sync":true}',
        "CRASH_READY",
    ]
    assert acknowledgement_state(lines) == (True, True)
    assert acknowledgement_state(['{"acknowledged":true,"sync":false}']) == (True, False)
    assert acknowledgement_state(["CRASH_READY"]) == (False, False)


def test_namespace_state_records_recovery_inputs(tmp_path: Path) -> None:
    (tmp_path / "CURRENT").write_text("MANIFEST-000007\n", encoding="utf-8")
    (tmp_path / "MANIFEST-000007").write_bytes(b"manifest")
    (tmp_path / "000008.log").write_bytes(b"wal")
    (tmp_path / "LOCK").write_bytes(b"")
    assert namespace_state(tmp_path) == {
        "current_exists": True,
        "current_target": "MANIFEST-000007",
        "manifest_files": ["MANIFEST-000007"],
        "log_files": ["000008.log"],
        "entries": ["000008.log", "CURRENT", "LOCK", "MANIFEST-000007"],
    }


def test_unflushed_write_is_lost_when_disk_is_reopened(tmp_path: Path) -> None:
    image = tmp_path / "disk.img"
    image.write_bytes(b"\0" * 4096)
    disk = VolatileDisk(image)
    disk.write(128, b"old!")
    disk.flush()
    disk.write(132, b"new")
    assert image.read_bytes()[128:136] == b"old!\0\0\0\0"
    assert disk.stats()["uncommitted_write_bytes"] == 3
    reopened = VolatileDisk(image)
    assert reopened.read(128, 8) == b"old!\0\0\0\0"


def test_fua_fsync_failure_returns_eio_without_counting_a_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = tmp_path / "disk.img"
    image.write_bytes(b"\0" * 4096)
    disk = VolatileDisk(image)

    def fail_fsync(fd: int) -> None:
        raise OSError(errno.EIO, "injected fsync failure")

    monkeypatch.setattr(nbd_server.os, "fsync", fail_fsync)
    client, server = socket.socketpair()
    thread = threading.Thread(target=serve_connection, args=(server, disk))
    thread.start()
    try:
        struct.unpack(">QQH", recv_exact(client, 18))
        client.sendall(struct.pack(">I", FLAG_FIXED_NEWSTYLE | FLAG_NO_ZEROES))
        client.sendall(struct.pack(">QII", IHAVEOPT, OPT_GO, 4) + struct.pack(">I", 0))
        recv_exact(client, 52)
        client.sendall(request(CMD_WRITE, 1, 256, 4, flags=CMD_FLAG_FUA, payload=b"fua!"))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, errno.EIO, 1)
        assert disk.flush_count == 0
        assert disk.fua_count == 0
        assert disk.stats()["uncommitted_write_bytes"] == 4
        assert disk.stats()["committed_write_bytes"] == 0
        client.sendall(request(CMD_READ, 2, 256, 4))
        assert struct.unpack(">IIQ", recv_exact(client, 16)) == (REPLY_MAGIC, 0, 2)
        assert recv_exact(client, 4) == b"fua!"
    finally:
        client.close()
        thread.join(timeout=2)
    assert not thread.is_alive()


def test_expected_record_checks_both_key_and_value() -> None:
    key, value = expected_key_value("populate-pause")
    assert has_expected_record([{"key_hex": key, "value_hex": value}], "populate-pause")
    assert not has_expected_record([{"key_hex": key, "value_hex": "00"}], "populate-pause")
    assert not has_expected_record([{"key_hex": "00", "value_hex": value}], "populate-pause")


def test_acknowledgement_matches_expected_sync_record() -> None:
    key, value = expected_key_value("repair-pause")
    record = {
        "seqno": 1,
        "key": bytes.fromhex(key).decode("utf-8"),
        "value_hex": value,
        "acknowledged": True,
        "sync": True,
    }
    assert acknowledgement_matches_expected([json.dumps(record)], "repair-pause")
    record["sync"] = False
    assert not acknowledgement_matches_expected([json.dumps(record)], "repair-pause")
    record["sync"] = True
    record["value_hex"] = "00"
    assert not acknowledgement_matches_expected([json.dumps(record)], "repair-pause")


def _control_evidence() -> dict[str, object]:
    return {
        "mode": "populate-pause",
        "crash_ready": True,
        "durable_ack": True,
        "acknowledged_expected": True,
        "flush_count": 1,
        "current_exists": True,
        "scan_returncode": 0,
        "restart_returncode": 0,
        "current_missing_error": False,
        "restart_current_missing_error": False,
        "recovered_expected_record": True,
        "restart_recovered_expected_record": True,
        "repair_markers": False,
    }


def _repair_evidence() -> dict[str, object]:
    return {
        "mode": "repair-pause",
        "crash_ready": True,
        "durable_ack": True,
        "acknowledged_expected": True,
        "flush_count": 1,
        "current_exists": False,
        "scan_returncode": 1,
        "restart_returncode": 1,
        "current_missing_error": True,
        "restart_current_missing_error": True,
        "recovered_expected_record": False,
        "restart_recovered_expected_record": False,
        "repair_markers": True,
    }


def test_recovery_classification_accepts_valid_control() -> None:
    assert classify_recovery(**_control_evidence()) == ("control", False, True)


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "repair-pause"},
        {"crash_ready": False},
        {"durable_ack": False},
        {"acknowledged_expected": False},
        {"flush_count": 0},
        {"current_exists": None},
        {"scan_returncode": 1},
        {"restart_returncode": 1},
        {"recovered_expected_record": False},
        {"restart_recovered_expected_record": False},
    ],
)
def test_recovery_classification_rejects_invalid_control(change: dict[str, object]) -> None:
    evidence = _control_evidence()
    evidence.update(change)
    assert classify_recovery(**evidence) == ("evaluation_error", False, False)


def test_recovery_classification_accepts_complete_repair_candidate() -> None:
    assert classify_recovery(**_repair_evidence()) == ("T1_candidate", True, False)


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "populate-pause"},
        {"repair_markers": False},
        {"current_exists": True},
        {"scan_returncode": 0},
        {"restart_returncode": 0},
        {"current_missing_error": False},
        {"restart_current_missing_error": False},
        {"acknowledged_expected": False},
        {"flush_count": 0},
    ],
)
def test_recovery_classification_rejects_incomplete_repair_candidate(
    change: dict[str, object],
) -> None:
    evidence = _repair_evidence()
    evidence.update(change)
    assert classify_recovery(**evidence) == ("evaluation_error", False, False)


def test_repair_markers_must_be_ordered() -> None:
    markers = ("CURRENT_DELETED", "REPAIR_BEGIN", "REPAIR_RETURNED", "CRASH_READY")
    assert has_ordered_markers(list(markers), markers)
    assert not has_ordered_markers([markers[1], markers[0], *markers[2:]], markers)
    assert not has_ordered_markers(list(markers[:-1]), markers)
