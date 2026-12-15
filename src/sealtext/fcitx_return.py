"""Optional local Fcitx target-retention protocol.

The protocol carries no plaintext. It lets the desktop mediator ask a local
Fcitx addon to retain one focused input context and later return exactly one
validated ciphertext to that same context.
"""

from __future__ import annotations

import asyncio
import os
import socket
import stat
import struct
from dataclasses import dataclass
from pathlib import Path

from .core import PlatformError
from .mediator import Anchor, MAX_CIPHERTEXT

_MAGIC = b"STXR"
_VERSION = 1
_HEADER = struct.Struct(">4sBBH")
_ANCHOR = struct.Struct(">iiiiI")

OP_BEGIN = 1
OP_COMMIT = 2
OP_CANCEL = 3
OP_BEGIN_REPLY = 0x81
OP_COMMIT_REPLY = 0x82

STATUS_OK = 0
STATUS_NO_CONTEXT = 1
STATUS_BUSY = 2
STATUS_STALE = 3
STATUS_INVALID = 4
STATUS_EXPIRED = 5

_MAX_PACKET = _HEADER.size + MAX_CIPHERTEXT
_DEFAULT_TIMEOUT = 0.35
_COMMIT_TIMEOUT = 2.0


class FcitxReturnError(PlatformError):
    """The local precision-return broker was malformed or unavailable."""


def _packet(operation: int, status: int = 0, payload: bytes = b"") -> bytes:
    if not 0 <= operation <= 0xFF or not 0 <= status <= 0xFF:
        raise ValueError("invalid Fcitx return operation or status")
    if len(payload) > MAX_CIPHERTEXT:
        raise ValueError("Fcitx return packet is oversized")
    return _HEADER.pack(_MAGIC, _VERSION, operation, status) + payload


def _parse_packet(data: bytes, operation: int, *, maximum: int) -> tuple[int, bytes]:
    if len(data) < _HEADER.size or len(data) > _HEADER.size + maximum:
        raise FcitxReturnError("invalid Fcitx return packet size")
    magic, version, received, status = _HEADER.unpack_from(data)
    if magic != _MAGIC or version != _VERSION or received != operation:
        raise FcitxReturnError("invalid Fcitx return packet header")
    return status, data[_HEADER.size :]


def _peer_uid(sock: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise FcitxReturnError("peer credentials are unavailable")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def _send_one(sock: socket.socket, data: bytes) -> None:
    written = sock.send(data)
    if written != len(data):
        raise FcitxReturnError("short Fcitx return packet write")


def _receive_one(sock: socket.socket, maximum: int) -> bytes:
    # MSG_TRUNC lets us reject a packet larger than the provided buffer.
    data, _ancillary, flags, _address = sock.recvmsg(maximum)
    if flags & getattr(socket, "MSG_TRUNC", 0):
        raise FcitxReturnError("oversized Fcitx return packet")
    if not data:
        raise FcitxReturnError("Fcitx return broker disconnected")
    return data


def _connect_begin(path: str, timeout: float) -> tuple[socket.socket, Anchor, int] | None:
    candidate = Path(path)
    try:
        metadata = candidate.stat()
    except FileNotFoundError:
        return None
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise FcitxReturnError("untrusted Fcitx return socket")
    if metadata.st_mode & 0o077:
        raise FcitxReturnError("Fcitx return socket is not private")

    sock = socket.socket(
        socket.AF_UNIX,
        socket.SOCK_SEQPACKET | getattr(socket, "SOCK_CLOEXEC", 0),
    )
    try:
        sock.settimeout(timeout)
        sock.connect(path)
        if _peer_uid(sock) != os.getuid():
            raise FcitxReturnError("Fcitx return peer has another UID")
        _send_one(sock, _packet(OP_BEGIN))
        status, payload = _parse_packet(
            _receive_one(sock, _HEADER.size + _ANCHOR.size),
            OP_BEGIN_REPLY,
            maximum=_ANCHOR.size,
        )
        if status in {STATUS_NO_CONTEXT, STATUS_BUSY}:
            sock.close()
            return None
        if status != STATUS_OK or len(payload) != _ANCHOR.size:
            raise FcitxReturnError("Fcitx return broker refused BEGIN")
        x, y, width, height, maximum = _ANCHOR.unpack(payload)
        if not 1 <= maximum <= MAX_CIPHERTEXT:
            raise FcitxReturnError("Fcitx return broker advertised an invalid limit")
        sock.settimeout(None)
        return sock, Anchor(x, y, width, height), maximum
    except BaseException:
        sock.close()
        raise


def _commit(sock: socket.socket, ciphertext: bytes, timeout: float) -> bool:
    sock.settimeout(timeout)
    try:
        _send_one(sock, _packet(OP_COMMIT, payload=ciphertext))
        status, payload = _parse_packet(
            _receive_one(sock, _HEADER.size),
            OP_COMMIT_REPLY,
            maximum=0,
        )
        return status == STATUS_OK and not payload
    finally:
        sock.settimeout(None)


@dataclass
class FcitxReturnSession:
    """One connection-bound capability to return a ciphertext to one context."""

    socket: socket.socket
    anchor: Anchor
    maximum_ciphertext: int
    path: str
    _closed: bool = False

    @classmethod
    async def try_begin(
        cls,
        path: str | None,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> "FcitxReturnSession | None":
        if path is None:
            return None
        candidate = Path(path)
        if not candidate.is_absolute() or len(os.fsencode(path)) >= 104:
            raise ValueError("Fcitx broker path must be a short absolute path")
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(_connect_begin, path, timeout),
                timeout + 0.1,
            )
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, asyncio.TimeoutError):
            return None
        if result is None:
            return None
        sock, anchor, maximum = result
        return cls(sock, anchor, maximum, path)

    async def commit(
        self,
        ciphertext: bytes,
        *,
        timeout: float = _COMMIT_TIMEOUT,
    ) -> bool:
        if self._closed:
            return False
        if not ciphertext or len(ciphertext) > self.maximum_ciphertext:
            self.close()
            return False
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(_commit, self.socket, ciphertext, timeout),
                timeout + 0.1,
            )
        except (OSError, TimeoutError, asyncio.TimeoutError, FcitxReturnError):
            return False
        finally:
            self.close(send_cancel=False)

    def close(self, *, send_cancel: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        if send_cancel:
            try:
                self.socket.settimeout(0.05)
                _send_one(self.socket, _packet(OP_CANCEL))
            except OSError:
                pass
        try:
            self.socket.close()
        except OSError:
            pass

    def __enter__(self) -> "FcitxReturnSession":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
