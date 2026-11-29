from __future__ import annotations

from pathlib import Path
import socket
import struct
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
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
    acknowledgement_state,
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
