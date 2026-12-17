from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]

try:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QEventLoop, QMimeData, QTimer
    from PySide6.QtTest import QSignalSpy, QTest
    from PySide6.QtWidgets import QApplication, QPushButton
    from sealtext import ciphertext_actions as recognizer
except ImportError:  # pragma: no cover - optional desktop dependency
    recognizer = None


@unittest.skipIf(recognizer is None, "PySide6 is not installed")
class CiphertextActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication(["sealtext-test", "-platform", "offscreen"])
        cls.app.setQuitOnLastWindowClosed(False)
        cls.settings = recognizer.Settings("/bin/true", "gpg", None)
        cls.armor = (
            b"-----BEGIN PGP MESSAGE-----\n\n"
            b"hF4D0000000000000000AQdA\n"
            b"=AAAA\n"
            b"-----END PGP MESSAGE-----\n"
        )

    def setUp(self) -> None:
        self.app.clipboard().clear()
        self.addCleanup(self.app.clipboard().clear)

    @staticmethod
    def process_running(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split()[2]
        except FileNotFoundError:
            return False
        return state not in {"Z", "X"}

    def run_job(self, job, *, deadline_ms: int = 4_000):
        loop = QEventLoop()
        result = []
        job.completed.connect(lambda value: (result.append(value), loop.quit()))
        job.start()
        QTimer.singleShot(deadline_ms, loop.quit)
        loop.exec()
        self.assertEqual(len(result), 1, "ProcessJob did not reach a drained completion")
        return result[0]

    def descendant_script(self, directory: str, *, success: bool) -> tuple[Path, Path]:
        pidfile = Path(directory, "descendant.pid")
        executable = Path(directory, "sealtext-fixture")
        tail = "sys.stdout.buffer.write(b'ok')" if success else "time.sleep(30)"
        source = "\n".join(
            [
                "#!/usr/bin/python3",
                "import pathlib,signal,subprocess,sys,time",
                (
                    "child=subprocess.Popen([sys.executable,'-c',"
                    "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                    "time.sleep(30)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,"
                    "stderr=subprocess.DEVNULL)"
                ),
                f"pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))",
                "sys.stdin.buffer.read()",
                tail,
                "",
            ]
        )
        executable.write_text(source)
        executable.chmod(0o700)
        return executable, pidfile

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

    def test_missing_signer_does_not_resume_release(self):
        palette = self._palette(match=True)
        missing = recognizer.MissingSigner("A" * 40, "B" * 16)
        with patch.object(recognizer, "QMessageBox") as box, \
             patch.object(recognizer.QFileDialog, "getOpenFileName", return_value=("/local/key", "")), \
             patch.object(recognizer.QInputDialog, "getText", return_value=("A" * 40, True)), \
             patch.object(palette, "_start") as start:
            dialog = box.return_value
            locate, envelope, cancel = object(), object(), object()
            dialog.addButton.side_effect = [locate, envelope, cancel] * 2
            dialog.clickedButton.return_value = cancel
            palette._missing_signer(missing)
            start.assert_not_called()
            self.assertIn("(unverified)", palette._note.text())
            self.assertIn("(advisory)", palette._note.text())
            dialog.clickedButton.return_value = locate
            palette._missing_signer(missing)
            self.assertEqual(start.call_args.args, (
                "inspect", "--compact", "--signer-certificate", "/local/key",
                "--expect-issuer", "A" * 40,
            ))
        self.assertEqual(palette._certificate_args, ())
        palette.close()

    def test_review_pins_bytes_and_requires_separate_import_confirmation(self):
        args = ("--signer-certificate", "/local/key", "--expect-issuer", "A" * 40)
        raw = json.dumps({
            "verified_signer_fingerprint": "A" * 40,
            "verified_signing_key_fingerprint": "B" * 40,
            "signer_certificate": {"file": "/local/key", "sha256": "c" * 64},
        }).encode()
        pinned = (*args, "--certificate-sha256", "c" * 64)
        for choice in ("once", "cancel", "import"):
            palette = self._palette(match=True)
            with self.subTest(choice=choice), patch.object(recognizer, "QMessageBox") as box, \
                 patch.object(palette, "_start") as start:
                dialog = box.return_value
                once, save, cancel = object(), object(), object()
                dialog.addButton.side_effect = [once, save, cancel]
                dialog.clickedButton.return_value = once if choice == "once" else save
                box.question.return_value = (
                    box.StandardButton.Yes if choice == "import" else box.StandardButton.Cancel
                )
                palette._review_certificate(raw, args)
                if choice == "import":
                    self.assertEqual(start.call_args.args, (
                        "inspect", "--compact", *pinned, "--import-public-certificate",
                    ))
                else:
                    start.assert_not_called()
                if choice == "once":
                    box.question.assert_not_called()
                    self.assertIn("B" * 40, palette._note.text())
                    self.assertEqual(palette._certificate_args, pinned)
                else:
                    self.assertEqual(palette._certificate_args, ())
            palette.close()

    def test_recognition_metadata_is_schema_checked(self) -> None:
        valid = {
            "ciphertext_sha256": "sha256:" + "a" * 64,
            "hidden_recipient_count": 0,
            "local_matches": [],
        }
        self.assertEqual(
            recognizer.parse_recognition_metadata(json.dumps(valid).encode()),
            valid,
        )
        invalid = (
            b"[]",
            json.dumps({**valid, "ciphertext_sha256": "bad"}).encode(),
            json.dumps({**valid, "hidden_recipient_count": True}).encode(),
            json.dumps({**valid, "local_matches": {}}).encode(),
            json.dumps(
                {
                    **valid,
                    "local_matches": [{"label": "x", "primary_fingerprint": 7}],
                }
            ).encode(),
            json.dumps(
                {
                    **valid,
                    "local_matches": [
                        {"label": "bad\nlabel", "primary_fingerprint": "A" * 40}
                    ],
                }
            ).encode(),
            json.dumps(
                {
                    **valid,
                    "local_matches": [
                        {"label": "x", "primary_fingerprint": "a" * 40}
                    ],
                }
            ).encode(),
        )
        for value in invalid:
            with self.subTest(value=value[:60]):
                self.assertIsNone(recognizer.parse_recognition_metadata(value))

    def test_recipient_match_enables_explicit_actions(self) -> None:
        palette = self._palette(match=True)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertTrue(buttons["Inspect"].isEnabled())
        self.assertTrue(buttons["Reveal 10 s"].isEnabled())
        self.assertFalse(buttons["Edit & reseal…"].isEnabled())
        self.assertTrue(buttons["Copy plaintext…"].isEnabled())
        palette.close()

    def test_configured_composer_enables_edit_and_reseal(self) -> None:
        settings = recognizer.Settings("/bin/true", "gpg", None, "/bin/true")
        metadata = {
            "ciphertext_sha256": "sha256:" + "0" * 64,
            "hidden_recipient_count": 0,
            "local_matches": [
                {"label": "Saya", "primary_fingerprint": "A" * 40}
            ],
        }
        palette = recognizer.RecipientPalette(settings, self.armor, metadata)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertTrue(buttons["Edit & reseal…"].isEnabled())
        with patch.object(palette, "_start_program") as start:
            palette._edit_opened("edited 🌐".encode())
        start.assert_called_once_with(
            "/bin/true",
            "edited 🌐".encode(),
            "--copy",
            "--draft-stdin",
            "--focus-loss",
            "mask",
            callback=palette._edit_finished,
        )
        palette.close()

    def test_non_recipient_disables_plaintext_actions(self) -> None:
        palette = self._palette(match=False)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertFalse(buttons["Inspect"].isEnabled())
        self.assertFalse(buttons["Reveal 10 s"].isEnabled())
        self.assertFalse(buttons["Copy plaintext…"].isEnabled())
        palette.close()

    def test_authenticated_empty_plaintext_is_valid(self) -> None:
        self.assertEqual(recognizer.RecipientPalette._decode_plaintext(b""), "")
        self.assertIsNone(recognizer.RecipientPalette._decode_plaintext(None))

    def test_hidden_recipient_allows_explicit_try_without_claiming_match(self) -> None:
        palette = self._palette(match=False, hidden=1)
        buttons = {button.text(): button for button in palette.findChildren(QPushButton)}
        self.assertTrue(buttons["Inspect"].isEnabled())
        palette.close()

    def test_explicit_one_shot_recognizes_without_reading_clipboard(self) -> None:
        metadata = json.dumps(
            {
                "ciphertext_sha256": "sha256:" + hashlib.sha256(self.armor).hexdigest(),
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
            instance = None

            def __init__(self, _settings, operation, ciphertext, *arguments, **_kwargs) -> None:
                self.operation = operation
                self.ciphertext = ciphertext
                self.arguments = arguments
                self.completed = FakeSignal()
                FakeJob.instance = self

            def start(self) -> None:
                self.completed.emit(metadata)

        one = recognizer.OneShotRecognizer(self.settings, self.armor)
        with patch.object(recognizer, "ProcessJob", FakeJob):
            one.start()
        self.assertEqual(FakeJob.instance.operation, "recognize")
        self.assertEqual(FakeJob.instance.ciphertext, self.armor)
        self.assertEqual(FakeJob.instance.arguments, ("--compact",))
        self.assertIsNotNone(one.palette)
        one.palette.close()
        self.app.processEvents()

    def test_shutdown_cancels_recognition_before_quitting(self) -> None:
        pending = Mock()
        one = recognizer.OneShotRecognizer(self.settings, self.armor)
        one.job = pending
        with patch.object(QApplication, "quit") as quit_:
            one.shutdown()
            pending.cancel.assert_called_once_with()
            quit_.assert_not_called()
            one._recognized(None)
            quit_.assert_called_once_with()

    def test_shutdown_closes_palette_through_its_drain_path(self) -> None:
        one = recognizer.OneShotRecognizer(self.settings, self.armor)
        palette = Mock()
        one.palette = palette
        with patch.object(QApplication, "quit") as quit_:
            one.shutdown()
        palette.close.assert_called_once_with()
        quit_.assert_not_called()

    def test_one_shot_refuses_metadata_for_another_ciphertext(self) -> None:
        metadata = json.dumps(
            {
                "ciphertext_sha256": "sha256:" + "f" * 64,
                "hidden_recipient_count": 0,
                "local_matches": [],
            }
        ).encode()

        one = recognizer.OneShotRecognizer(self.settings, self.armor)
        with patch.object(QApplication, "quit") as quit_:
            one._recognized(metadata)
        quit_.assert_called_once_with()
        self.assertIsNone(one.palette)

    def test_palette_dismissal_waits_for_action_job_group_drain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable, pidfile = self.descendant_script(directory, success=False)
            settings = recognizer.Settings(str(executable), "gpg", None)
            metadata = {
                "ciphertext_sha256": "sha256:" + "2" * 64,
                "hidden_recipient_count": 0,
                "local_matches": [
                    {
                        "label": "Saya Test <saya@example.invalid>",
                        "primary_fingerprint": "A" * 40,
                    }
                ],
            }
            palette = recognizer.RecipientPalette(settings, self.armor, metadata)
            destroyed = QSignalSpy(palette.destroyed)
            callbacks = []
            palette.show()
            palette._start(
                "inspect",
                "--compact",
                max_output=16,
                callback=callbacks.append,
            )
            for _ in range(300):
                if pidfile.exists():
                    break
                QTest.qWait(10)
            self.assertTrue(pidfile.exists())
            descendant = int(pidfile.read_text())

            palette.close()
            self.app.processEvents()
            self.assertFalse(palette.isVisible())
            self.assertTrue(palette._closing)
            self.assertEqual(destroyed.count(), 0)

            for _ in range(400):
                if destroyed.count():
                    break
                QTest.qWait(10)
            self.assertEqual(destroyed.count(), 1)
            self.assertEqual(callbacks, [])
            self.assertFalse(
                self.process_running(descendant),
                "palette was destroyed before its action group drained",
            )

    def test_dismiss_clears_our_plaintext_clipboard_immediately(self) -> None:
        palette = self._palette(match=True)
        palette._copied(b"temporary secret")
        self.assertEqual(self.app.clipboard().text(), "temporary secret")
        palette.close()
        self.app.processEvents()
        self.assertEqual(self.app.clipboard().text(), "")

    def test_dismiss_never_clears_a_later_unrelated_copy(self) -> None:
        palette = self._palette(match=True)
        palette._copied(b"temporary secret")
        self.app.clipboard().setText("later unrelated copy")
        palette.close()
        self.app.processEvents()
        self.assertEqual(self.app.clipboard().text(), "later unrelated copy")

    def test_private_composer_runs_through_owned_worker_without_plaintext_argv(self) -> None:
        job = recognizer.ProcessJob(
            self.settings,
            "program",
            b"private draft",
            "--copy",
            "--draft-stdin",
            timeout_ms=1000,
            max_output=0,
            program="/bin/true",
        )
        self.assertEqual(job._program, sys.executable)
        self.assertEqual(
            job._arguments,
            [
                "-P",
                "-m",
                "sealtext.worker",
                "--program",
                "/bin/true",
                "--",
                "--copy",
                "--draft-stdin",
            ],
        )
        self.assertNotIn("private draft", " ".join(job._arguments))
        job.deleteLater()

    def test_process_job_exports_configured_gpg_for_edit_and_reseal(self) -> None:
        settings = recognizer.Settings(
            "/bin/true",
            "/opt/sealtext-test/gpg",
            "/tmp/sealtext-test-gnupg",
            "/bin/true",
        )
        job = recognizer.ProcessJob(
            settings,
            "program",
            b"private draft",
            "--copy",
            "--draft-stdin",
            timeout_ms=1000,
            max_output=0,
            program="/bin/true",
        )
        environment = job._process.processEnvironment()
        self.assertEqual(
            environment.value("SEALTEXT_GPG"),
            "/opt/sealtext-test/gpg",
        )
        self.assertEqual(
            environment.value("GNUPGHOME"),
            "/tmp/sealtext-test-gnupg",
        )
        job.deleteLater()

    def test_worker_command_pins_the_reviewed_executable(self) -> None:
        program, arguments = recognizer._worker_command(
            self.settings, "recognize", "--compact"
        )
        self.assertEqual(program, sys.executable)
        self.assertEqual(
            arguments,
            [
                "-P", "-m", "sealtext.worker", "--program", "/bin/true", "--",
                "--gpg", "gpg", "recognize", "--compact",
            ],
        )

    def test_recognizer_fails_closed_when_memory_hardening_fails(self) -> None:
        error = io.StringIO()
        with (
            patch.object(
                recognizer,
                "disable_core_dumps",
                side_effect=recognizer.PlatformError("private path"),
            ),
            redirect_stderr(error),
        ):
            self.assertEqual(
                recognizer.main(["--sealtext-cli", "/bin/true"]),
                3,
            )
        self.assertNotIn("private path", error.getvalue())

    def test_timeout_terminates_term_resistant_descendant(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable, pidfile = self.descendant_script(directory, success=False)
            settings = recognizer.Settings(str(executable), "gpg", None)
            job = recognizer.ProcessJob(
                settings,
                "recognize",
                b"ciphertext",
                timeout_ms=500,
                max_output=16,
            )
            self.assertIsNone(self.run_job(job))
            self.assertTrue(pidfile.exists())
            descendant = int(pidfile.read_text())
            self.assertFalse(
                self.process_running(descendant),
                "owned descendant survived timeout",
            )

    def test_success_drains_lingering_descendant_before_emitting_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            executable, pidfile = self.descendant_script(directory, success=True)
            settings = recognizer.Settings(str(executable), "gpg", None)
            job = recognizer.ProcessJob(
                settings,
                "recognize",
                b"ciphertext",
                timeout_ms=1_000,
                max_output=16,
            )
            self.assertEqual(self.run_job(job), b"ok")
            self.assertTrue(pidfile.exists())
            descendant = int(pidfile.read_text())
            self.assertFalse(
                self.process_running(descendant),
                "owned descendant survived successful job",
            )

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
            settings = recognizer.Settings(str(executable), "gpg", None)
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
            settings = recognizer.Settings(str(executable), "gpg", None)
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
