"""Offer explicit local actions for one exact selected Sealtext object.

The process receives one ciphertext on standard input after an explicit Ctrl+E
selection dispatch. It never observes clipboard changes or decrypts without a
second explicit user action.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PySide6.QtCore import (
    QByteArray,
    QMimeData,
    QObject,
    QPoint,
    QProcess,
    QProcessEnvironment,
    QTimer,
    Qt,
    Signal,
)
from PySide6.QtGui import QCloseEvent, QCursor
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QInputDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .cli import EXIT_MISSING_SIGNER
from .core import PlatformError, SealtextError
from .signer import PinnedSigner
from .runtime import disable_core_dumps
from .signal_relay import ShutdownSignalRelay

MAX_CIPHERTEXT = 128 * 1024
MAX_PLAINTEXT = 64 * 1024
REVEAL_MS = 10_000
COPY_MS = 15_000
_CLIPBOARD_LEASE_MIME = "application/x-sealtext-clipboard-lease"
BEGIN = b"-----BEGIN PGP MESSAGE-----"
END = b"-----END PGP MESSAGE-----"


@dataclass(frozen=True)
class Settings:
    sealtext_cli: str
    gpg_bin: str
    gpg_home: str | None
    composer: str | None = None


def exact_ciphertext_candidate(data: bytes) -> bytes | None:
    """Return one bounded exact armor block, or no candidate.

    This is only a cheap prefilter. The reviewed Sealtext parser remains the
    authority and rejects malformed/trailing data.
    """
    if (
        not data
        or len(data) > MAX_CIPHERTEXT
        or not (data.startswith(BEGIN + b"\n") or data.startswith(BEGIN + b"\r\n"))
        or not data.removesuffix(b"\n").removesuffix(b"\r").endswith(END)
        or data.count(b"-----BEGIN PGP MESSAGE-----") != 1
        or data.count(b"-----END PGP MESSAGE-----") != 1
        or b"\x00" in data
    ):
        return None
    return data



_CIPHERTEXT_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_PRIMARY_FINGERPRINT = re.compile(r"[0-9A-F]{40}\Z")


def parse_recognition_metadata(output: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(output.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict):
        return None
    digest = value.get("ciphertext_sha256")
    hidden = value.get("hidden_recipient_count")
    matches = value.get("local_matches")
    if not isinstance(digest, str) or not _CIPHERTEXT_DIGEST.fullmatch(digest):
        return None
    if type(hidden) is not int or not 0 <= hidden <= 1024:
        return None
    if not isinstance(matches, list) or len(matches) > 64:
        return None
    for match in matches:
        if not isinstance(match, dict):
            return None
        fingerprint = match.get("primary_fingerprint")
        label = match.get("label")
        if (
            not isinstance(fingerprint, str)
            or not _PRIMARY_FINGERPRINT.fullmatch(fingerprint)
        ):
            return None
        if label is not None and (
            not isinstance(label, str)
            or len(label) > 512
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in label)
        ):
            return None
    return value


def _worker_command(
    settings: Settings, operation: str, *arguments: str
) -> tuple[str, list[str]]:
    """Run the pinned CLI through Sealtext's private-session trampoline."""
    cli_arguments = ["--gpg", settings.gpg_bin, operation, *arguments]
    if operation == "recognize" and settings.gpg_home:
        cli_arguments.extend(("--homedir", settings.gpg_home))
    return (
        sys.executable,
        [
            "-P",
            "-m",
            "sealtext.worker",
            "--program",
            settings.sealtext_cli,
            "--",
            *cli_arguments,
        ],
    )



class ProcessJob(QObject):
    """One bounded Sealtext transaction with an owned process group.

    Qt remains responsive while the private-session worker runs the pinned CLI.
    Cancellation, timeout, failure, and success all drain the whole owned group
    before a result is emitted, so GnuPG or pinentry descendants cannot outlive
    the job that authorized them.
    """

    completed = Signal(object)  # bytes on success, otherwise None

    def __init__(
        self,
        settings: Settings,
        operation: str,
        input_data: bytes,
        *arguments: str,
        timeout_ms: int,
        max_output: int,
        program: str | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        if program is None:
            self._program, self._arguments = _worker_command(
                settings, operation, *arguments
            )
        else:
            self._program = sys.executable
            self._arguments = [
                "-P",
                "-m",
                "sealtext.worker",
                "--program",
                program,
                "--",
                *arguments,
            ]
        self._input = input_data
        self._max_output = max_output
        self._output = bytearray()
        self.missing_signer = None
        self._finished = False
        self._failed = False
        self._terminating = False
        self._process_group: int | None = None
        self._pending_result: bytes | None = None

        self._process = QProcess(self)
        environment = QProcessEnvironment.systemEnvironment()
        environment.insert("SEALTEXT_GPG", settings.gpg_bin)
        if settings.gpg_home:
            environment.insert("GNUPGHOME", settings.gpg_home)
        self._process.setProcessEnvironment(environment)
        self._process.setProgram(self._program)
        self._process.setArguments(self._arguments)
        self._process.setStandardErrorFile(os.devnull)
        self._process.started.connect(self._started)
        self._process.readyReadStandardOutput.connect(self._drain)
        self._process.finished.connect(self._process_finished)
        self._process.errorOccurred.connect(self._process_error)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(timeout_ms)
        self._timer.timeout.connect(self._timeout)

        self._kill_timer = QTimer(self)
        self._kill_timer.setSingleShot(True)
        self._kill_timer.setInterval(350)
        self._kill_timer.timeout.connect(self._force_kill)

        self._drain_timer = QTimer(self)
        self._drain_timer.setSingleShot(True)
        self._drain_timer.setInterval(20)
        self._drain_timer.timeout.connect(self._check_drained)

    def start(self) -> None:
        self._timer.start()
        self._process.start()

    def cancel(self) -> None:
        if self._finished:
            return
        self._failed = True
        self._begin_termination(None)

    @staticmethod
    def _group_exists(group: int) -> bool:
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def _started(self) -> None:
        pid = int(self._process.processId())
        self._process_group = pid if pid > 0 else None
        written = self._process.write(self._input)
        if written != len(self._input):
            self._failed = True
            self._begin_termination(None)
            return
        self._process.closeWriteChannel()

    def _drain(self) -> None:
        self._output.extend(bytes(self._process.readAllStandardOutput()))
        if len(self._output) > self._max_output:
            self._failed = True
            self._begin_termination(None)

    def _timeout(self) -> None:
        self._failed = True
        self._begin_termination(None)

    def _signal_owned(self, sig: signal.Signals) -> None:
        group = self._process_group
        if group is not None:
            try:
                os.killpg(group, sig)
                return
            except ProcessLookupError:
                pass
        if self._process.state() != QProcess.ProcessState.NotRunning:
            if sig == signal.SIGKILL:
                self._process.kill()
            else:
                self._process.terminate()

    def _begin_termination(self, result: bytes | None) -> None:
        if self._finished:
            return
        if self._failed:
            result = None
        self._pending_result = result
        if not self._terminating:
            self._terminating = True
            self._timer.stop()
            self._signal_owned(signal.SIGTERM)
            self._kill_timer.start()
        self._check_drained()

    def _force_kill(self) -> None:
        if self._finished:
            return
        self._signal_owned(signal.SIGKILL)
        self._check_drained()

    def _check_drained(self) -> None:
        if self._finished:
            return
        group_alive = (
            self._process_group is not None
            and self._group_exists(self._process_group)
        )
        process_alive = self._process.state() != QProcess.ProcessState.NotRunning
        if not group_alive and not process_alive:
            self._complete(self._pending_result)
            return
        self._drain_timer.start()

    def _process_error(self, _error: QProcess.ProcessError) -> None:
        self._failed = True
        self._begin_termination(None)

    def _process_finished(self, exit_code: int, exit_status: QProcess.ExitStatus) -> None:
        self._drain()
        success = (
            not self._failed
            and exit_status == QProcess.ExitStatus.NormalExit
            and exit_code == 0
            and len(self._output) <= self._max_output
        )
        if (not self._failed and exit_status == QProcess.ExitStatus.NormalExit
                and exit_code == EXIT_MISSING_SIGNER and len(self._output) <= 256):
            self.missing_signer = bytes(self._output)
        result = bytes(self._output) if success else None
        # A successful CLI result still closes the complete transaction. Any
        # lingering descendant is a leak, not part of the accepted result.
        self._begin_termination(result)

    def _complete(self, result: bytes | None) -> None:
        if self._finished:
            return
        self._finished = True
        self._timer.stop()
        self._kill_timer.stop()
        self._drain_timer.stop()
        self._input = b""
        self._output.clear()
        self.completed.emit(result)
        self.deleteLater()



class TransientText(QDialog):
    def __init__(self, title: str, text: str, *, expires: bool, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        layout = QVBoxLayout(self)
        view = QPlainTextEdit(self)
        view.setReadOnly(True)
        view.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        view.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        view.setPlainText(text)
        layout.addWidget(view)
        dismiss = QPushButton("Dismiss", self)
        dismiss.clicked.connect(self.close)
        layout.addWidget(dismiss)
        self.resize(680, 320)
        if expires:
            QTimer.singleShot(REVEAL_MS, self.close)


class RecipientPalette(QDialog):
    def __init__(
        self,
        settings: Settings,
        ciphertext: bytes,
        metadata: dict[str, Any],
        parent: QWidget | None = None,
        *,
        activate: bool = False,
    ) -> None:
        super().__init__(parent)
        self.settings = settings
        self.ciphertext = ciphertext
        self.metadata = metadata
        self.children_: list[QWidget] = []
        self.jobs_: set[ProcessJob] = set()
        self._closing = False
        self._clipboard_data: QMimeData | None = None
        self._clipboard_token: bytes | None = None
        self._clipboard_clear_timer = QTimer(self)
        self._clipboard_clear_timer.setSingleShot(True)
        self._clipboard_clear_timer.setInterval(COPY_MS)
        self._clipboard_clear_timer.timeout.connect(self._clear_owned_clipboard)
        self.setWindowTitle("Sealtext recognized")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        if not activate:
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setWindowFlag(Qt.WindowType.Tool, True)
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)

        layout = QVBoxLayout(self)
        matches = metadata.get("local_matches") or []
        hidden = int(metadata.get("hidden_recipient_count") or 0)
        if matches:
            label = str(matches[0].get("label") or "Local principal")
            fingerprint = str(matches[0].get("primary_fingerprint") or "")
            headline = "You are a visible recipient"
            detail = f"{label}\n{fingerprint}"
            can_try_open = True
        elif hidden:
            headline = "Sealtext recognized — recipient is hidden"
            detail = "Local readability is indeterminate until you explicitly try opening it."
            can_try_open = True
        else:
            headline = "Sealtext recognized — no local recipient matched"
            detail = "The ciphertext remains safe to preserve or forward."
            can_try_open = False

        title = QLabel(f"<b>{headline}</b>", self)
        title.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(title)
        details = QLabel(detail, self)
        details.setTextFormat(Qt.TextFormat.PlainText)
        details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details.setWordWrap(True)
        layout.addWidget(details)
        note = QLabel(
            "No plaintext has been released. Signer and signed metadata are unknown until verification.",
            self,
        )
        note.setWordWrap(True)
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(note)
        self._note = note
        self._pin = None
        self._locate = QPushButton("Locate pinned certificate…", self)
        self._locate.clicked.connect(self._locate_signer)
        self._envelope = QPushButton("Inspect envelope", self)
        self._envelope.clicked.connect(self._inspect_envelope)
        self._import = QPushButton("Import public certificate…", self)
        self._import.clicked.connect(self._import_signer)
        for button in (self._locate, self._envelope, self._import):
            button.hide()
            layout.addWidget(button)

        row = QHBoxLayout()
        inspect = QPushButton("Inspect", self)
        inspect.setEnabled(can_try_open)
        inspect.clicked.connect(self.inspect)
        row.addWidget(inspect)
        reveal = QPushButton("Reveal 10 s", self)
        reveal.setEnabled(can_try_open)
        reveal.clicked.connect(self.reveal)
        row.addWidget(reveal)
        edit = QPushButton("Edit & reseal…", self)
        edit.setEnabled(can_try_open and bool(settings.composer))
        edit.clicked.connect(self.edit_and_reseal)
        row.addWidget(edit)
        copy = QPushButton("Copy plaintext…", self)
        copy.setEnabled(can_try_open)
        copy.clicked.connect(self.copy_plaintext)
        row.addWidget(copy)
        dismiss = QPushButton("Dismiss", self)
        self._dismiss = dismiss
        dismiss.clicked.connect(self.close)
        row.addWidget(dismiss)
        layout.addLayout(row)
        self.resize(760, 190)

    def _remember(self, window: QWidget) -> None:
        self.children_.append(window)
        window.destroyed.connect(lambda: self.children_.remove(window) if window in self.children_ else None)
        window.show()
        window.raise_()

    def _missing(self, raw: bytes) -> None:
        try:
            state = json.loads(raw)
            primary = state["unverified_issuer"]
            key_id = state["advisory_key_id"]
            if not (re.fullmatch(r"[A-F0-9]{40}(?:[A-F0-9]{24})?", primary)
                    and re.fullmatch(r"[A-F0-9]{16}", key_id)):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            self._failure("Could not verify this object.")
            return
        self._pin = None
        self._import.hide()
        self._note.setText(
            "Ciphertext is locally decryptable. Signer certificate is missing.\n"
            f"Claimed issuer (unverified)  {primary}\nSigning key ID (advisory)  {key_id}\n"
            "No plaintext has been released."
        )
        self._locate.show()
        self._envelope.show()
        self._dismiss.setText("Cancel")

    def _inspect_envelope(self) -> None:
        self._remember(TransientText("Sealtext • unverified envelope",
                                     json.dumps(self.metadata, indent=2), expires=False, parent=self))

    def _locate_signer(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Locate pinned public certificate")
        if not path:
            return
        pin, accepted = QInputDialog.getText(
            self, "Independent issuer pin",
            "Enter the full primary fingerprint from a trusted source.\n"
            "The unverified claim alone is insufficient.")
        if not accepted:
            return
        try:
            candidate = PinnedSigner.load(Path(path), pin, None)
        except SealtextError:
            self._failure("Invalid fingerprint or public certificate file.")
            return
        provenance = self._source(candidate)
        question = QMessageBox(self)
        question.setTextFormat(Qt.TextFormat.PlainText)
        question.setText(provenance + "\nNo permanent import or trust assignment.")
        once = question.addButton("Verify this object only", QMessageBox.ButtonRole.AcceptRole)
        question.setDefaultButton(question.addButton(QMessageBox.StandardButton.Cancel))
        question.exec()
        if question.clickedButton() != once:
            return
        self._start("inspect", "--compact", max_output=MAX_PLAINTEXT, pin=candidate,
                    callback=lambda raw: self._verified(raw, candidate))

    @staticmethod
    def _source(pin: PinnedSigner) -> str:
        return (f"Local file  {str(pin.path)!a}\nSHA-256  {pin.sha256}\n"
                f"Pinned primary  {pin.primary}")

    def _verified(self, raw: bytes | None, pin: PinnedSigner, *, imported=False) -> None:
        try:
            info = json.loads(raw)
            primary = info["verified_signer_fingerprint"]
            signing = info["verified_signing_key_fingerprint"]
            if primary != pin.primary or not re.fullmatch("[0-9A-F]{40}", signing):
                raise ValueError
        except (TypeError, KeyError, ValueError):
            self._failure("Could not verify the certificate, signature and signed context.")
            return
        self._pin = pin
        scope = "Public certificate imported" if imported else "Verified for this object only"
        self._note.setText(f"{scope}\nVerified primary  {primary}\nVerified signing key  {signing}\n"
                           f"{self._source(pin)}\nChoose an action to release plaintext.")
        self._import.setVisible(not imported)
        self._locate.hide()
        self._dismiss.setText("Dismiss")

    def _import_signer(self) -> None:
        pin = self._pin
        if pin is None:
            return
        question = QMessageBox(self)
        question.setTextFormat(Qt.TextFormat.PlainText)
        question.setText("Import this public certificate into your local keyring?\n"
                         + self._source(pin) + "\nNo ownertrust will be assigned.")
        question.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        question.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if question.exec() != QMessageBox.StandardButton.Yes:
            return
        self._start("inspect", "--compact", "--import-signer", max_output=MAX_PLAINTEXT,
                    pin=pin, callback=lambda raw: self._verified(raw, pin, imported=True))

    def _start(
        self,
        operation: str,
        *arguments: str,
        max_output: int,
        callback,
        pin: PinnedSigner | None = None,
        timeout_ms: int = 20_000,
    ) -> None:
        if self._closing:
            return
        pin = pin or self._pin
        if pin is not None:
            arguments += ("--signer-certificate", str(pin.path), "--expect-issuer", pin.primary,
                          "--certificate-sha256", pin.sha256)
        # QApplication outlives a closing palette. The palette stays hidden but
        # valid until every job reports that its whole process group is gone.
        job = ProcessJob(
            self.settings,
            operation,
            self.ciphertext,
            *arguments, "--missing-signer-json",
            timeout_ms=timeout_ms,
            max_output=max_output,
            parent=QApplication.instance(),
        )
        self.jobs_.add(job)

        def completed(result: bytes | None, *, current: ProcessJob = job) -> None:
            self.jobs_.discard(current)
            if not self._closing:
                if current.missing_signer is not None:
                    self._missing(current.missing_signer)
                else:
                    callback(result)
            if self._closing and not self.jobs_:
                QTimer.singleShot(0, self.close)

        job.completed.connect(completed)
        job.start()

    def _start_program(
        self,
        program: str,
        input_data: bytes,
        *arguments: str,
        callback,
        timeout_ms: int = 900_000,
    ) -> None:
        if self._closing:
            return
        job = ProcessJob(
            self.settings,
            "program",
            input_data,
            *arguments,
            timeout_ms=timeout_ms,
            max_output=0,
            program=program,
            parent=QApplication.instance(),
        )
        self.jobs_.add(job)

        def completed(result: bytes | None, *, current: ProcessJob = job) -> None:
            self.jobs_.discard(current)
            if not self._closing:
                callback(result)
            if self._closing and not self.jobs_:
                QTimer.singleShot(0, self.close)

        job.completed.connect(completed)
        job.start()

    def _clear_owned_clipboard(self) -> None:
        self._clipboard_data = None
        token, self._clipboard_token = self._clipboard_token, None
        self._clipboard_clear_timer.stop()
        if token is None:
            return
        clipboard = QApplication.clipboard()
        current = clipboard.mimeData()
        if (
            current is not None
            and bytes(current.data(_CLIPBOARD_LEASE_MIME)) == token
        ):
            clipboard.clear()

    def closeEvent(self, event: QCloseEvent) -> None:
        # Dismissal is an explicit end to this plaintext lease. Clear only the
        # payload still owned by this process; never erase a later user copy.
        self._clear_owned_clipboard()
        if self.jobs_:
            event.ignore()
            if not self._closing:
                self._closing = True
                self.hide()
                for window in tuple(self.children_):
                    window.close()
                for job in tuple(self.jobs_):
                    job.cancel()
            return
        super().closeEvent(event)

    def inspect(self) -> None:
        self._start(
            "inspect",
            "--compact",
            max_output=MAX_PLAINTEXT,
            callback=self._inspected,
        )

    def _inspected(self, raw: bytes | None) -> None:
        if raw is None:
            self._failure("Could not decrypt and verify this object.")
            return
        try:
            metadata = json.loads(raw.decode("utf-8"))
            text = json.dumps(metadata, ensure_ascii=False, sort_keys=True, indent=2)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._failure("Verified metadata was not valid JSON.")
            return
        self._remember(TransientText("Sealtext • verified metadata", text, expires=False, parent=self))

    @staticmethod
    def _decode_plaintext(raw: bytes | None) -> str | None:
        if raw is None or len(raw) > MAX_PLAINTEXT or b"\x00" in raw:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def reveal(self) -> None:
        self._start(
            "open",
            "--stdout",
            max_output=MAX_PLAINTEXT,
            callback=self._revealed,
        )

    def _revealed(self, raw: bytes | None) -> None:
        plaintext = self._decode_plaintext(raw)
        if plaintext is None:
            self._failure("Could not decrypt and verify this object.")
            return
        self._remember(
            TransientText(
                "Sealtext • verified plaintext • closes in 10 seconds",
                plaintext,
                expires=True,
                parent=self,
            )
        )

    def edit_and_reseal(self) -> None:
        if not self.settings.composer:
            return
        self._start(
            "open",
            "--stdout",
            max_output=MAX_PLAINTEXT,
            callback=self._edit_opened,
        )

    def _edit_opened(self, raw: bytes | None) -> None:
        plaintext = self._decode_plaintext(raw)
        if plaintext is None or not self.settings.composer:
            self._failure("Could not decrypt and verify this object.")
            return
        encoded = plaintext.encode("utf-8")
        del plaintext
        self.hide()
        self._start_program(
            self.settings.composer,
            encoded,
            "--copy",
            "--draft-stdin",
            "--focus-loss",
            "mask",
            callback=self._edit_finished,
        )
        del encoded

    def _edit_finished(self, result: bytes | None) -> None:
        if result is not None:
            self.close()
            return
        if not self._closing:
            self.show()
            self.raise_()
            self.activateWindow()

    def copy_plaintext(self) -> None:
        answer = QMessageBox.warning(
            self,
            "Copy verified plaintext?",
            "Clipboard history and other applications may retain it. Sealtext will try to clear its own copy after 15 seconds.",
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Ok:
            return
        self._start(
            "open",
            "--stdout",
            max_output=MAX_PLAINTEXT,
            callback=self._copied,
        )

    def _copied(self, raw: bytes | None) -> None:
        plaintext = self._decode_plaintext(raw)
        if plaintext is None:
            self._failure("Could not decrypt and verify this object.")
            return
        self._clear_owned_clipboard()
        clipboard = QApplication.clipboard()
        data = QMimeData()
        token = secrets.token_bytes(16)
        data.setData("x-kde-passwordManagerHint", QByteArray(b"secret"))
        data.setData(_CLIPBOARD_LEASE_MIME, QByteArray(token))
        data.setText(plaintext)
        del plaintext
        clipboard.setMimeData(data)
        self._clipboard_data = data
        self._clipboard_token = token
        self._clipboard_clear_timer.start()

    def _failure(self, text: str) -> None:
        QMessageBox.information(self, "Sealtext", text)


class OneShotRecognizer(QObject):
    """Recognize one stdin-supplied object and own its action palette."""

    def __init__(self, settings: Settings, candidate: bytes) -> None:
        super().__init__(QApplication.instance())
        self.settings = settings
        self.candidate = candidate
        self.job: ProcessJob | None = None
        self.palette: RecipientPalette | None = None
        self._shutdown_requested = False

    def start(self) -> None:
        job = ProcessJob(
            self.settings,
            "recognize",
            self.candidate,
            "--compact",
            timeout_ms=10_000,
            max_output=MAX_PLAINTEXT,
            parent=self,
        )
        self.job = job
        job.completed.connect(self._recognized)
        job.start()

    def shutdown(self) -> None:
        if self._shutdown_requested:
            return
        self._shutdown_requested = True
        if self.job is not None:
            self.job.cancel()
            return
        if self.palette is not None:
            self.palette.close()
            return
        QApplication.quit()

    def _recognized(self, output: bytes | None) -> None:
        self.job = None
        if self._shutdown_requested or output is None:
            QApplication.quit()
            return
        metadata = parse_recognition_metadata(output)
        expected_digest = "sha256:" + hashlib.sha256(self.candidate).hexdigest()
        if metadata is None or metadata["ciphertext_sha256"] != expected_digest:
            QApplication.quit()
            return
        palette = RecipientPalette(
            self.settings,
            self.candidate,
            metadata,
            activate=True,
        )
        self.palette = palette
        palette.destroyed.connect(self._palette_destroyed)
        palette.move(QCursor.pos() + QPoint(18, 18))
        palette.show()
        palette.raise_()
        palette.activateWindow()

    def _palette_destroyed(self, _object: object | None = None) -> None:
        self.palette = None
        QApplication.quit()


def _stdin_ciphertext() -> bytes | None:
    data = sys.stdin.buffer.read(MAX_CIPHERTEXT + 1)
    if len(data) > MAX_CIPHERTEXT:
        return None
    return exact_ciphertext_candidate(data)


def parse_args(argv: list[str] | None = None) -> Settings:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sealtext-cli",
        required=True,
        help="absolute reviewed Sealtext executable",
    )
    parser.add_argument("--gpg", default="gpg", help="GnuPG executable")
    parser.add_argument(
        "--composer",
        help="absolute private composer executable for Edit & reseal",
    )
    parser.add_argument(
        "--gpg-home",
        help="absolute GnuPG home for recipient matching and opening",
    )
    args = parser.parse_args(argv)
    cli = Path(args.sealtext_cli)
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error("--sealtext-cli must be an absolute executable file")
    if args.gpg_home and not Path(args.gpg_home).is_absolute():
        parser.error("--gpg-home must be absolute")
    composer = None
    if args.composer:
        candidate = Path(args.composer)
        if (
            not candidate.is_absolute()
            or not candidate.is_file()
            or not os.access(candidate, os.X_OK)
        ):
            parser.error("--composer must be an absolute executable file")
        composer = str(candidate)
    return Settings(str(cli), args.gpg, args.gpg_home, composer)


def main(argv: list[str] | None = None) -> int:
    settings = parse_args(argv)
    try:
        disable_core_dumps()
    except PlatformError:
        print("sealtext-actions: could not harden the local process", file=sys.stderr)
        return 3

    candidate = _stdin_ciphertext()
    if candidate is None:
        print("sealtext-actions: expected one exact ciphertext", file=sys.stderr)
        return 2

    app = QApplication(["sealtext-ciphertext-actions"])
    app.setApplicationName("Sealtext ciphertext actions")
    app.setQuitOnLastWindowClosed(False)
    one_shot = OneShotRecognizer(settings, candidate)
    QTimer.singleShot(0, one_shot.start)
    with ShutdownSignalRelay(one_shot.shutdown, parent=one_shot):
        return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
