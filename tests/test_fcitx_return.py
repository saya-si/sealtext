from __future__ import annotations

import asyncio
import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from sealtext.fcitx_return import (
    FcitxReturnError,
    FcitxReturnSession,
    OP_BEGIN,
    OP_BEGIN_REPLY,
    OP_CANCEL,
    OP_COMMIT,
    OP_COMMIT_REPLY,
    STATUS_NO_CONTEXT,
    STATUS_OK,
    _ANCHOR,
    _HEADER,
    _MAGIC,
    _VERSION,
)


def packet(operation: int, status: int = 0, payload: bytes = b"") -> bytes:
    return _HEADER.pack(_MAGIC, _VERSION, operation, status) + payload


class BrokerThread:
    def __init__(self, path: Path, *, begin_status: int = STATUS_OK, maximum: int = 4096):
        self.path = path
        self.begin_status = begin_status
        self.maximum = maximum
        self.received: list[bytes] = []
        self.error: BaseException | None = None
        self.ready = threading.Event()
        self.done = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.listener.bind(str(path))
        os.chmod(path, 0o600)
        self.listener.listen(1)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        self.ready.wait(1)

    def run(self) -> None:
        self.ready.set()
        try:
            connection, _ = self.listener.accept()
            with connection:
                begin = connection.recv(4096)
                self.received.append(begin)
                if begin != packet(OP_BEGIN):
                    raise AssertionError(begin)
                if self.begin_status != STATUS_OK:
                    connection.send(packet(OP_BEGIN_REPLY, self.begin_status))
                    return
                connection.send(
                    packet(
                        OP_BEGIN_REPLY,
                        STATUS_OK,
                        _ANCHOR.pack(11, 22, 3, 24, self.maximum),
                    )
                )
                request = connection.recv(256 * 1024)
                self.received.append(request)
                if request.startswith(packet(OP_COMMIT)[: _HEADER.size]):
                    connection.send(packet(OP_COMMIT_REPLY, STATUS_OK))
                elif request == packet(OP_CANCEL):
                    pass
                else:
                    raise AssertionError(request[:32])
        except BaseException as exc:
            self.error = exc
        finally:
            self.listener.close()
            self.done.set()

    def join(self) -> None:
        self.done.wait(2)
        self.thread.join(1)
        if self.error is not None:
            raise self.error


class FcitxReturnTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)

    async def asyncTearDown(self) -> None:
        self.temporary.cleanup()

    async def test_begin_anchor_and_one_exact_commit(self) -> None:
        path = self.root / "return.sock"
        server = BrokerThread(path, maximum=8192)
        session = await FcitxReturnSession.try_begin(str(path))
        self.assertIsNotNone(session)
        assert session is not None
        self.assertEqual(session.anchor.cli_value(), "11,22,3,24")
        self.assertEqual(session.maximum_ciphertext, 8192)
        ciphertext = b"-----BEGIN PGP MESSAGE-----\nexample\n-----END PGP MESSAGE-----\n"
        self.assertTrue(await session.commit(ciphertext))
        self.assertTrue(session._closed)
        server.join()
        self.assertEqual(server.received[1][_HEADER.size :], ciphertext)

    async def test_no_context_is_a_safe_fallback(self) -> None:
        path = self.root / "return.sock"
        server = BrokerThread(path, begin_status=STATUS_NO_CONTEXT)
        self.assertIsNone(await FcitxReturnSession.try_begin(str(path)))
        server.join()

    async def test_disconnect_sends_cancel_and_closes_capability(self) -> None:
        path = self.root / "return.sock"
        server = BrokerThread(path)
        session = await FcitxReturnSession.try_begin(str(path))
        assert session is not None
        session.close()
        server.join()
        self.assertEqual(server.received[1], packet(OP_CANCEL))

    async def test_untrusted_or_non_socket_paths_fail_closed(self) -> None:
        ordinary = self.root / "ordinary"
        ordinary.write_text("not a socket")
        with self.assertRaises(FcitxReturnError):
            await FcitxReturnSession.try_begin(str(ordinary))

        path = self.root / "return.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            listener.bind(str(path))
            os.chmod(path, 0o660)
            with self.assertRaises(FcitxReturnError):
                await FcitxReturnSession.try_begin(str(path))
        finally:
            listener.close()

    async def test_invalid_path_and_oversized_commit_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            await FcitxReturnSession.try_begin("relative.sock")
        path = self.root / "return.sock"
        server = BrokerThread(path, maximum=8)
        session = await FcitxReturnSession.try_begin(str(path))
        assert session is not None
        self.assertFalse(await session.commit(b"123456789"))
        self.assertTrue(session._closed)
        server.join()


if __name__ == "__main__":
    unittest.main()
