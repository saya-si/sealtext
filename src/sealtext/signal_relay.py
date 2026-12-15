"""Convert POSIX shutdown signals into ordinary Qt event-loop callbacks."""

from __future__ import annotations

import os
import signal
import socket
from collections.abc import Callable

from PySide6.QtCore import QObject, QSocketNotifier


class ShutdownSignalRelay(QObject):
    """Wake Qt safely on SIGINT/SIGTERM and restore all process-global state."""

    def __init__(self, callback: Callable[[], None], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.callback = callback
        self.fired = False
        self.closed = False
        self.reader, self.writer = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK
        )
        self.previous_handlers = {
            number: signal.getsignal(number)
            for number in (signal.SIGINT, signal.SIGTERM)
        }
        self.previous_wakeup_fd = signal.set_wakeup_fd(
            self.writer.fileno(), warn_on_full_buffer=False
        )
        try:
            for number in self.previous_handlers:
                signal.signal(number, self._python_handler)
            self.notifier = QSocketNotifier(
                self.reader.fileno(), QSocketNotifier.Type.Read, self
            )
            self.notifier.activated.connect(self._activated)
        except Exception:
            self._restore()
            raise

    @staticmethod
    def _python_handler(_number: int, _frame: object) -> None:
        # set_wakeup_fd already wrote the signal number. Do nothing in Python's
        # asynchronous signal context; Qt handles it through the socket.
        return

    def _activated(self, _descriptor: int | QSocketNotifier.Type) -> None:
        try:
            while self.reader.recv(1024):
                pass
        except BlockingIOError:
            pass
        if not self.fired:
            self.fired = True
            self.callback()

    def _restore(self) -> None:
        if self.closed:
            return
        self.closed = True
        notifier = getattr(self, "notifier", None)
        if notifier is not None:
            notifier.setEnabled(False)
        signal.set_wakeup_fd(self.previous_wakeup_fd)
        for number, handler in self.previous_handlers.items():
            signal.signal(number, handler)
        self.reader.close()
        self.writer.close()

    def close(self) -> None:
        self._restore()

    def __enter__(self) -> "ShutdownSignalRelay":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
