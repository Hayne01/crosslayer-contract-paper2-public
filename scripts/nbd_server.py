from __future__ import annotations

import errno
import os
from pathlib import Path
import socket
import struct
import threading

NBDMAGIC = 0x4E42444D41474943
IHAVEOPT = 0x49484156454F5054
REQUEST_MAGIC = 0x25609513
OPTION_REPLY_MAGIC = 0x3E889045565A9
REPLY_MAGIC = 0x67446698

FLAG_FIXED_NEWSTYLE = 1 << 0
FLAG_NO_ZEROES = 1 << 1
FLAG_HAS_FLAGS = 1 << 0
FLAG_SEND_FLUSH = 1 << 2
FLAG_SEND_FUA = 1 << 3

OPT_EXPORT_NAME = 1
OPT_ABORT = 2
OPT_LIST = 3
OPT_INFO = 4
OPT_GO = 7

REP_ACK = 1
REP_SERVER = 2
REP_INFO = 3
REP_ERR_UNSUP = 0x80000001
REP_ERR_INVALID = 0x80000003

INFO_EXPORT = 0

CMD_READ = 0
CMD_WRITE = 1
CMD_DISC = 2
CMD_FLUSH = 3
CMD_TRIM = 4
CMD_WRITE_ZEROES = 6

CMD_FLAG_FUA = 1 << 0


class VolatileDisk:
    def __init__(self, image: Path) -> None:
        self.image = image
        self.data = bytearray(image.read_bytes())
        self.size = len(self.data)
        self.flush_count = 0
        self.fua_count = 0
        self.write_commands = 0
        self.discard_commands = 0
        self.committed_write_bytes = 0
        self._pending_write_bytes = 0
        self._lock = threading.Lock()

    def read(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise ValueError("read outside export")
        with self._lock:
            return bytes(self.data[offset : offset + length])

    def write(self, offset: int, payload: bytes) -> None:
        if offset < 0 or offset + len(payload) > self.size:
            raise ValueError("write outside export")
        with self._lock:
            self.data[offset : offset + len(payload)] = payload
            self.write_commands += 1
            self._pending_write_bytes += len(payload)

    def discard(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise ValueError("discard outside export")
        with self._lock:
            self.data[offset : offset + length] = b"\0" * length
            self.discard_commands += 1
            self._pending_write_bytes += length

    def flush(self, *, fua: bool = False) -> None:
        with self._lock:
            with self.image.open("r+b") as handle:
                handle.write(self.data)
                handle.flush()
                os.fsync(handle.fileno())
            self.flush_count += 1
            self.fua_count += int(fua)
            self.committed_write_bytes += self._pending_write_bytes
            self._pending_write_bytes = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size_bytes": self.size,
                "flush_count": self.flush_count,
                "fua_count": self.fua_count,
                "write_commands": self.write_commands,
                "discard_commands": self.discard_commands,
                "committed_write_bytes": self.committed_write_bytes,
                "uncommitted_write_bytes": self._pending_write_bytes,
            }


def recv_exact(connection: socket.socket, length: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = connection.recv(length - len(chunks))
        if not chunk:
            return None
        chunks.extend(chunk)
    return bytes(chunks)


def send_exact(connection: socket.socket, payload: bytes) -> None:
    connection.sendall(payload)


def send_option_reply(connection: socket.socket, option: int, reply: int, payload: bytes = b"") -> None:
    send_exact(connection, struct.pack(">QIII", OPTION_REPLY_MAGIC, option, reply, len(payload)) + payload)


def negotiate(connection: socket.socket, disk: VolatileDisk) -> bool:
    send_exact(connection, struct.pack(">QQH", NBDMAGIC, IHAVEOPT, FLAG_FIXED_NEWSTYLE | FLAG_NO_ZEROES))
    client_flags_raw = recv_exact(connection, 4)
    if client_flags_raw is None:
        return False
    client_flags = struct.unpack(">I", client_flags_raw)[0]
    if not client_flags & FLAG_FIXED_NEWSTYLE:
        raise ValueError("client did not select fixed newstyle negotiation")
    while True:
        header = recv_exact(connection, 16)
        if header is None:
            return False
        magic, option, length = struct.unpack(">QII", header)
        if magic != IHAVEOPT:
            raise ValueError("invalid option magic")
        payload = recv_exact(connection, length)
        if payload is None:
            return False
        if option == OPT_EXPORT_NAME:
            transmission_flags = FLAG_HAS_FLAGS | FLAG_SEND_FLUSH | FLAG_SEND_FUA
            send_exact(connection, struct.pack(">QH", disk.size, transmission_flags))
            return True
        if option == OPT_GO:
            export = struct.pack(">QH", disk.size, FLAG_HAS_FLAGS | FLAG_SEND_FLUSH | FLAG_SEND_FUA)
            send_option_reply(connection, option, REP_INFO, struct.pack(">H", INFO_EXPORT) + export)
            send_option_reply(connection, option, REP_ACK)
            return True
        if option == OPT_LIST:
            send_option_reply(connection, option, REP_SERVER, struct.pack(">I", 0))
            send_option_reply(connection, option, REP_ACK)
            continue
        if option == OPT_ABORT:
            send_option_reply(connection, option, REP_ACK)
            return False
        send_option_reply(connection, option, REP_ERR_UNSUP)


def send_simple_reply(connection: socket.socket, handle: int, error: int = 0, payload: bytes = b"") -> None:
    send_exact(connection, struct.pack(">IIQ", REPLY_MAGIC, error, handle) + payload)


def serve_connection(connection: socket.socket, disk: VolatileDisk) -> None:
    with connection:
        if connection.family in (socket.AF_INET, socket.AF_INET6):
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if not negotiate(connection, disk):
            return
        while True:
            header = recv_exact(connection, 28)
            if header is None:
                return
            magic, flags, command, handle, offset, length = struct.unpack(">IHHQQI", header)
            if magic != REQUEST_MAGIC:
                raise ValueError("invalid request magic")
            if command == CMD_DISC:
                return
            if command == CMD_WRITE:
                payload = recv_exact(connection, length)
                if payload is None:
                    return
                try:
                    disk.write(offset, payload)
                    if flags & CMD_FLAG_FUA:
                        disk.flush(fua=True)
                except (ValueError, OSError) as error:
                    send_simple_reply(
                        connection,
                        handle,
                        errno.EINVAL if isinstance(error, ValueError) else errno.EIO,
                    )
                else:
                    send_simple_reply(connection, handle)
                continue
            if command == CMD_READ:
                try:
                    payload = disk.read(offset, length)
                except (ValueError, OSError) as error:
                    send_simple_reply(
                        connection,
                        handle,
                        errno.EINVAL if isinstance(error, ValueError) else errno.EIO,
                    )
                else:
                    send_simple_reply(connection, handle, payload=payload)
                continue
            if command == CMD_FLUSH:
                try:
                    disk.flush()
                except OSError:
                    send_simple_reply(connection, handle, errno.EIO)
                else:
                    send_simple_reply(connection, handle)
                continue
            if command in (CMD_TRIM, CMD_WRITE_ZEROES):
                try:
                    disk.discard(offset, length)
                    if flags & CMD_FLAG_FUA:
                        disk.flush(fua=True)
                except (ValueError, OSError) as error:
                    send_simple_reply(
                        connection,
                        handle,
                        errno.EINVAL if isinstance(error, ValueError) else errno.EIO,
                    )
                else:
                    send_simple_reply(connection, handle)
                continue
            send_simple_reply(connection, handle, errno.EINVAL)


class NbdServer:
    def __init__(self, image: Path) -> None:
        self.disk = VolatileDisk(image)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.error: BaseException | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="nbd-server", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    connection, _ = self.listener.accept()
                except socket.timeout:
                    continue
                serve_connection(connection, self.disk)
        except BaseException as exc:
            if not self._stop.is_set():
                self.error = exc

    def close(self) -> None:
        self._stop.set()
        self.listener.close()
        if self._thread.is_alive():
            self._thread.join(timeout=5)
