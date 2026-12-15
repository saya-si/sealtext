#!/usr/bin/python3
"""Recognize copied Sealtext and offer explicit local consumption actions.

The service never intercepts Ctrl+C. It observes the resulting clipboard,
ignores non-Sealtext payloads immediately, and does not decrypt automatically.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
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
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from sealtext.core import PlatformError
from sealtext.runtime import disable_core_dumps

MAX_CIPHERTEXT = 128 * 1024
MAX_PLAINTEXT = 64 * 1024
REVEAL_MS = 10_000
COPY_MS = 15_000
BEGIN = b"-----BEGIN PGP MESSAGE-----"
END = b"-----END PGP MESSAGE-----"


@dataclass(frozen=True)
class Settings:
    sealtext_cli: str
    gpg_bin: str
    gpg_home: str | None
    cooldown_seconds: float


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


def clipboard_bytes(mime: QMimeData) -> bytes | None:
    # Prefer the exact UTF-8 MIME bytes. QText conversion is a compatibility
    # fallback and can normalize line endings, so it is used only when needed.
    for media_type in ("text/plain;charset=utf-8", "text/plain"):
        if mime.hasFormat(media_type):
            raw = bytes(mime.data(media_type))
            if raw:
                return raw
    if mime.hasText():
        return mime.text().encode("utf-8")
    return None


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
        ciphertext: bytes,
        *arguments: str,
        timeout_ms: int,
        max_output: int,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._settings = settings
        self._program, self._arguments = _worker_command(
            settings, operation, *arguments
        )
        self._ciphertext = ciphertext
        self._max_output = max_output
        self._output = bytearray()
        self._finished = False
        self._failed = False
        self._terminating = False
        self._process_group: int | None = None
        self._pending_result: bytes | None = None

        self._process = QProcess(self)
        environment = QProcessEnvironment.systemEnvironment()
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
        written = self._process.write(self._ciphertext)
        if written != len(self._ciphertext):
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
        self._ciphertext = b""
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
    ) -> None:
        super().__init__(parent)
        self.settings = settings
        self.ciphertext = ciphertext
        self.metadata = metadata
        self.children_: list[QWidget] = []
        self.jobs_: set[ProcessJob] = set()
        self._closing = False
        self.setWindowTitle("Sealtext recognized")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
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
        details.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details.setWordWrap(True)
        layout.addWidget(details)
        note = QLabel(
            "No plaintext has been released. Signer and signed metadata are unknown until verification.",
            self,
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        row = QHBoxLayout()
        inspect = QPushButton("Inspect", self)
        inspect.setEnabled(can_try_open)
        inspect.clicked.connect(self.inspect)
        row.addWidget(inspect)
        reveal = QPushButton("Reveal 10 s", self)
        reveal.setEnabled(can_try_open)
        reveal.clicked.connect(self.reveal)
        row.addWidget(reveal)
        copy = QPushButton("Copy plaintext…", self)
        copy.setEnabled(can_try_open)
        copy.clicked.connect(self.copy_plaintext)
        row.addWidget(copy)
        dismiss = QPushButton("Dismiss", self)
        dismiss.clicked.connect(self.close)
        row.addWidget(dismiss)
        layout.addLayout(row)
        self.resize(760, 190)

    def _remember(self, window: QWidget) -> None:
        self.children_.append(window)
        window.destroyed.connect(lambda: self.children_.remove(window) if window in self.children_ else None)
        window.show()
        window.raise_()

    def _start(
        self,
        operation: str,
        *arguments: str,
        max_output: int,
        callback,
        timeout_ms: int = 20_000,
    ) -> None:
        if self._closing:
            return
        # QApplication outlives a closing palette. The palette stays hidden but
        # valid until every job reports that its whole process group is gone.
        job = ProcessJob(
            self.settings,
            operation,
            self.ciphertext,
            *arguments,
            timeout_ms=timeout_ms,
            max_output=max_output,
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

    def closeEvent(self, event: QCloseEvent) -> None:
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
        if raw is None or not raw or len(raw) > MAX_PLAINTEXT or b"\x00" in raw:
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
        clipboard = QApplication.clipboard()
        data = QMimeData()
        data.setData("x-kde-passwordManagerHint", QByteArray(b"secret"))
        data.setText(plaintext)
        del plaintext
        clipboard.setMimeData(data)

        def clear_ours() -> None:
            if clipboard.ownsClipboard() and clipboard.mimeData() is data:
                clipboard.clear()

        QTimer.singleShot(COPY_MS, clear_ours)

    def _failure(self, text: str) -> None:
        QMessageBox.information(self, "Sealtext", text)


class ClipboardRecognizer(QWidget):
    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        # QtWayland does not associate a fully hidden process with a clipboard
        # seat in a multi-seat compositor. Keep one transparent 1x1 surface so
        # normal clipboard events are available without taking focus or input.
        self.setWindowFlags(
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowTransparentForInput
            | Qt.WindowType.WindowDoesNotAcceptFocus
        )
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setFixedSize(1, 1)
        self.setWindowOpacity(0.0)
        self.move(0, 0)
        self.clipboard = QApplication.clipboard()
        self.last_digest = ""
        self.last_seen = 0.0
        self.palette: RecipientPalette | None = None
        self.recognition_job: ProcessJob | None = None
        self.clipboard_generation = 0
        self.clipboard.dataChanged.connect(self.schedule_check)
        QTimer.singleShot(120, self.check_clipboard)

    def schedule_check(self) -> None:
        QTimer.singleShot(40, self.check_clipboard)

    def check_clipboard(self) -> None:
        self.clipboard_generation += 1
        generation = self.clipboard_generation
        if self.recognition_job is not None:
            self.recognition_job.cancel()
            self.recognition_job = None

        mime = self.clipboard.mimeData()
        if mime is None:
            return
        raw = clipboard_bytes(mime)
        candidate = exact_ciphertext_candidate(raw or b"")
        if candidate is None:
            return

        job = ProcessJob(
            self.settings,
            "recognize",
            candidate,
            "--compact",
            timeout_ms=10_000,
            max_output=MAX_PLAINTEXT,
            parent=self,
        )
        self.recognition_job = job
        job.completed.connect(
            lambda output, current=job, token=generation, data=candidate: self._recognized(
                current, token, data, output
            )
        )
        job.start()

    def _recognized(
        self,
        job: ProcessJob,
        generation: int,
        candidate: bytes,
        output: bytes | None,
    ) -> None:
        if self.recognition_job is job:
            self.recognition_job = None
        if generation != self.clipboard_generation or output is None:
            return
        try:
            metadata = json.loads(output.decode("utf-8"))
            digest = str(metadata["ciphertext_sha256"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError):
            return
        now = time.monotonic()
        if digest == self.last_digest and now - self.last_seen < self.settings.cooldown_seconds:
            return
        self.last_digest, self.last_seen = digest, now
        if self.palette is not None:
            self.palette.close()
        palette = RecipientPalette(self.settings, candidate, metadata)
        self.palette = palette
        palette.destroyed.connect(
            lambda _object=None, current=palette: self._palette_destroyed(current)
        )
        position: QPoint = QCursor.pos() + QPoint(18, 18)
        palette.move(position)
        palette.show()
        palette.raise_()

    def _palette_destroyed(self, palette: RecipientPalette) -> None:
        if self.palette is palette:
            self.palette = None


def parse_args(argv: list[str] | None = None) -> Settings:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sealtext-cli", required=True, help="absolute reviewed Sealtext executable")
    parser.add_argument("--gpg", default="gpg", help="GnuPG executable")
    parser.add_argument("--gpg-home", help="absolute GnuPG home for recipient matching and opening")
    parser.add_argument("--cooldown-seconds", type=float, default=3.0)
    args = parser.parse_args(argv)
    cli = Path(args.sealtext_cli)
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error("--sealtext-cli must be an absolute executable file")
    if args.gpg_home and not Path(args.gpg_home).is_absolute():
        parser.error("--gpg-home must be absolute")
    return Settings(str(cli), args.gpg, args.gpg_home, max(0.0, args.cooldown_seconds))


def main(argv: list[str] | None = None) -> int:
    settings = parse_args(argv)
    try:
        disable_core_dumps()
    except PlatformError:
        print("sealtext-recognizer: could not harden the local process", file=sys.stderr)
        return 3
    app = QApplication(["sealtext-clipboard-recognizer"])
    app.setApplicationName("Sealtext clipboard recognizer")
    app.setQuitOnLastWindowClosed(False)
    recognizer = ClipboardRecognizer(settings)
    recognizer.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
