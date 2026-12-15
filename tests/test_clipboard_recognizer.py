from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "adapters" / "desktop"))

try:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QEventLoop, QMimeData, QTimer
    from PySide6.QtWidgets import QApplication, QPushButton
    import clipboard_recognizer as recognizer
except ImportError:  # pragma: no cover - optional desktop dependency
    recognizer = None


@unittest.skipIf(recognizer is None, "PySide6 is not installed")
class ClipboardRecognizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication(["sealtext-test", "-platform", "offscreen"])
        cls.app.setQuitOnLastWindowClosed(False)
        cls.settings = recognizer.Settings("/bin/true", "gpg", None, 3.0)
        cls.armor = (
            b"-----BEGIN PGP MESSAGE-----\n\n"
            b"hF4D0000000000000000AQdA\n"
            b"=AAAA\n"
            b"-----END PGP MESSAGE-----\n"
        )

    def test_exact_prefilter_does_not_strip_or_accept_carrier_text(self) -> None:
        self.assertEqual(recognizer.exact_ciphertext_candidate(self.armor), self.armor)
        without_final_newline = self.armor.removesuffix(b"\n")
        self.assertEqual(
            recognizer.exact_ciphertext_candidate(without_final_newline),
            without_final_newline,
        )
        crlf = self.armor.replace(b"\n", b"\r\n")
        self.assertEqual(recognizer.exact_ciphertext_candidate(crlf), crlf)
        for invalid in (
            b"prefix" + self.armor,
            self.armor + b"suffix",
            self.armor + self.armor,
            self.armor.replace(b"\n", b"\x00", 1),
        ):
            with self.subTest(invalid=invalid[:20]):
                self.assertIsNone(recognizer.exact_ciphertext_candidate(invalid))

    def test_mime_prefers_exact_utf8_bytes(self) -> None:
        mime = QMimeData()
        mime.setData("text/plain;charset=utf-8", self.armor)
        mime.setText("normalized")
        self.assertEqual(recognizer.clipboard_bytes(mime), self.armor)

    def _palette(self, *, match: bool, hidden: int = 0):
        metadata = {
            "ciphertext_sha256": "sha256:" + "0" * 64,
            "hidden_recipient_count": hidden,
            "local_matches": [
                {
                    "label": "Saya Test <saya@example.invalid>",
                    "primary_fingerprint": "A" * 40,
                }
            ]
            if match
            else [],
        }
        return recognizer.RecipientPalette(self.settings, self.armor, metadata)

    def test_recipient_match_enables_explicit_actions(self) -> None:
        palette = self._palette(match=True)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertTrue(buttons["Inspect"].isEnabled())
        self.assertTrue(buttons["Reveal 10 s"].isEnabled())
        self.assertTrue(buttons["Copy plaintext…"].isEnabled())
        palette.close()

    def test_non_recipient_disables_plaintext_actions(self) -> None:
        palette = self._palette(match=False)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertFalse(buttons["Inspect"].isEnabled())
        self.assertFalse(buttons["Reveal 10 s"].isEnabled())
        self.assertFalse(buttons["Copy plaintext…"].isEnabled())
        palette.close()

    def test_hidden_recipient_allows_explicit_try_without_claiming_match(self) -> None:
        palette = self._palette(match=False, hidden=1)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertTrue(buttons["Inspect"].isEnabled())
        palette.close()

    def test_clipboard_check_only_recognizes_and_never_opens_automatically(self) -> None:
        service = recognizer.ClipboardRecognizer(self.settings)
        mime = QMimeData()
        mime.setData("text/plain;charset=utf-8", self.armor)
        metadata = json.dumps(
            {
                "ciphertext_sha256": "sha256:" + "1" * 64,
                "hidden_recipient_count": 0,
                "local_matches": [],
            }
        ).encode()

        class FakeSignal:
            def __init__(self) -> None:
                self.callback = None

            def connect(self, callback) -> None:
                self.callback = callback

            def emit(self, value) -> None:
                self.callback(value)

        class FakeJob:
            instances = []

            def __init__(self, _settings, operation, ciphertext, *arguments, **_kwargs) -> None:
                self.operation = operation
                self.ciphertext = ciphertext
                self.arguments = arguments
                self.completed = FakeSignal()
                self.cancelled = False
                self.instances.append(self)

            def start(self) -> None:
                self.completed.emit(metadata)

            def cancel(self) -> None:
                self.cancelled = True

        with patch.object(service.clipboard, "mimeData", return_value=mime), patch.object(
            recognizer, "ProcessJob", FakeJob
        ):
            service.check_clipboard()
            self.assertEqual(len(FakeJob.instances), 1)
            self.assertEqual(FakeJob.instances[0].operation, "recognize")
            self.assertEqual(FakeJob.instances[0].ciphertext, self.armor)
            self.assertEqual(FakeJob.instances[0].arguments, ("--compact",))
            self.assertIsNotNone(service.palette)
            service.palette.close()
        service.close()

    def test_destroyed_old_palette_cannot_clear_replacement(self) -> None:
        service = recognizer.ClipboardRecognizer(self.settings)
        old = self._palette(match=False)
        replacement = self._palette(match=True)
        service.palette = replacement
        service._palette_destroyed(old)
        self.assertIs(service.palette, replacement)
        old.close()
        replacement.close()
        service.close()

    def test_qprocess_job_keeps_event_loop_responsive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory, "slow-sealtext")
            executable.write_text(
                "#!/usr/bin/python3\n"
                "import sys,time\n"
                "sys.stdin.buffer.read()\n"
                "time.sleep(0.15)\n"
                "sys.stdout.buffer.write(b'ok')\n"
            )
            executable.chmod(0o700)
            settings = recognizer.Settings(str(executable), "gpg", None, 3.0)
            loop = QEventLoop()
            timer_fired = []
            result = []
            job = recognizer.ProcessJob(
                settings,
                "recognize",
                b"ciphertext",
                "--compact",
                timeout_ms=1_000,
                max_output=16,
            )
            QTimer.singleShot(20, lambda: timer_fired.append(True))
            job.completed.connect(lambda value: (result.append(value), loop.quit()))
            job.start()
            loop.exec()
            self.assertEqual(result, [b"ok"])
            self.assertEqual(timer_fired, [True])

    def test_qprocess_job_timeout_fails_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory, "stalled-sealtext")
            executable.write_text(
                "#!/usr/bin/python3\n"
                "import sys,time\n"
                "sys.stdin.buffer.read()\n"
                "time.sleep(2)\n"
                "sys.stdout.buffer.write(b'late')\n"
            )
            executable.chmod(0o700)
            settings = recognizer.Settings(str(executable), "gpg", None, 3.0)
            loop = QEventLoop()
            result = []
            job = recognizer.ProcessJob(
                settings,
                "recognize",
                b"ciphertext",
                timeout_ms=40,
                max_output=16,
            )
            job.completed.connect(lambda value: (result.append(value), loop.quit()))
            job.start()
            QTimer.singleShot(1_000, loop.quit)
            loop.exec()
            self.assertEqual(result, [None])


if __name__ == "__main__":
    unittest.main()
