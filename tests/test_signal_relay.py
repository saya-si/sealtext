from __future__ import annotations

import os
import signal
import unittest
from importlib.util import find_spec
from unittest.mock import patch

HAS_QT = find_spec("PySide6") is not None
if HAS_QT:
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication
    from sealtext.signal_relay import ShutdownSignalRelay


@unittest.skipUnless(HAS_QT, "install a Qt extra to run signal-relay tests")
class SignalRelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = QApplication.instance() or QApplication(["signal-relay-test"])

    def test_sigterm_reaches_qt_once_and_global_handlers_are_restored(self) -> None:
        previous_int = signal.getsignal(signal.SIGINT)
        previous_term = signal.getsignal(signal.SIGTERM)
        callbacks: list[str] = []
        relay = ShutdownSignalRelay(lambda: callbacks.append("shutdown"))
        try:
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(100):
                self.app.processEvents()
                if callbacks:
                    break
                QTest.qWait(5)
            self.assertEqual(callbacks, ["shutdown"])
            os.kill(os.getpid(), signal.SIGTERM)
            QTest.qWait(10)
            self.app.processEvents()
            self.assertEqual(callbacks, ["shutdown"])
        finally:
            relay.close()
        self.assertIs(signal.getsignal(signal.SIGINT), previous_int)
        self.assertIs(signal.getsignal(signal.SIGTERM), previous_term)
        relay.close()  # Idempotent.


if __name__ == "__main__":
    unittest.main()
