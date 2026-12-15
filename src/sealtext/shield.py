"""Thin two-stage private composition surface.

Stage 1 owns only the private draft. Stage 2 addresses and seals it. The target
application never sees the draft, recipient choice, or preedit.
"""

from __future__ import annotations

import os
import signal
import sys
from io import BytesIO

from PySide6.QtCore import QEvent, QProcess, QRect, Qt, QTimer
from PySide6.QtGui import QCursor, QFontDatabase, QGuiApplication, QKeyEvent, QShowEvent
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .core import FormatError, build_headers
from .envelope import encrypted_envelope, read_armor
from .keyring import Identity
from .shield_input import ShieldInput

_FOCUS_POLICIES = frozenset({"mask", "cancel", "ignore"})
_STAGES = frozenset({"compose", "address"})
def _worker_command(arguments: list[str]) -> tuple[str, list[str]]:
    """Return the Qt-version-independent private-session trampoline."""
    return sys.executable, ["-P", "-m", "sealtext.worker", *arguments]



class Composer(QDialog):
    """Single-use inline shield. Publish only one verified ciphertext result."""

    def __init__(
        self,
        recipients: tuple[Identity, ...],
        signers: tuple[Identity, ...],
        *,
        copy: bool = False,
        focus_loss_policy: str = "mask",
        anchor: QRect | None = None,
        preselected_recipients: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        if focus_loss_policy not in _FOCUS_POLICIES:
            raise ValueError(f"unknown focus-loss policy: {focus_loss_policy}")
        self.copy = copy
        self.focus_loss_policy = focus_loss_policy
        self.anchor = anchor
        available_recipients = {identity.fingerprint for identity in recipients}
        self._preselected_recipients = frozenset(preselected_recipients)
        if not self._preselected_recipients <= available_recipients:
            raise ValueError("preselected recipient is unavailable")
        self._preset_applied = False
        self.stage = "compose"
        self.ciphertext = b""
        self.exit_code = 1
        self.process: QProcess | None = None
        self._process_group: int | None = None
        self._paused = False
        self._status_before_pause = ""
        self._placed = False
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._fail)

        self.setWindowTitle("Sealtext shield")
        self.setObjectName("sealtextShield")
        self.setWindowFlags(
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setModal(True)
        self.setMinimumWidth(520)
        self.resize(690, 96)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(0)
        self.shell = QFrame(self)
        self.shell.setObjectName("shieldShell")
        outer.addWidget(self.shell)
        layout = QVBoxLayout(self.shell)
        layout.setContentsMargins(11, 9, 11, 9)
        layout.setSpacing(7)

        # Stage 1: the smallest useful private surface. No recipients, signer,
        # kind, or target are presented until the draft is submitted.
        self.compose_panel = QFrame(self.shell)
        self.compose_panel.setObjectName("composePanel")
        compose_layout = QHBoxLayout(self.compose_panel)
        compose_layout.setContentsMargins(0, 0, 0, 0)
        compose_layout.setSpacing(7)
        shield_mark = QLabel("🔒", self.compose_panel)
        shield_mark.setObjectName("shieldMark")
        shield_mark.setToolTip("Private input: the target application does not receive this draft")
        compose_layout.addWidget(shield_mark, 0, Qt.AlignmentFlag.AlignTop)
        self.body = ShieldInput(self.compose_panel)
        self.body.setAccessibleName("Private message")
        self.body.setPlaceholderText("Type privately…   Ctrl+Enter → recipients   Esc cancels")
        self.body.setFixedHeight(self.body.content_height(minimum_lines=1, maximum_lines=8))
        compose_layout.addWidget(self.body, 1)
        layout.addWidget(self.compose_panel)

        # Stage 2: the draft is no longer rendered. Only a metric summary and
        # the authority/context choices appear. Edit returns to stage 1.
        self.address_panel = QFrame(self.shell)
        self.address_panel.setObjectName("addressPanel")
        address_layout = QVBoxLayout(self.address_panel)
        address_layout.setContentsMargins(0, 0, 0, 0)
        address_layout.setSpacing(7)

        draft_row = QHBoxLayout()
        self.draft_summary = QLabel(self.address_panel)
        self.draft_summary.setObjectName("draftSummary")
        draft_row.addWidget(self.draft_summary, 1)
        self.edit_button = QToolButton(self.address_panel)
        self.edit_button.setObjectName("summaryButton")
        self.edit_button.setText("Edit draft")
        self.edit_button.setToolTip("Return to private composition")
        draft_row.addWidget(self.edit_button)
        address_layout.addLayout(draft_row)

        context = QHBoxLayout()
        self.kind = ShieldInput(self.address_panel, single_line=True)
        self.target = ShieldInput(self.address_panel, single_line=True)
        for field, name, default, width in (
            (self.kind, "Kind", "text", 1),
            (self.target, "Target or purpose", "unspecified", 2),
        ):
            column = QVBoxLayout()
            label = QLabel(name, self.address_panel)
            label.setObjectName("detailLabel")
            column.addWidget(label)
            field.setAccessibleName(name)
            field.setText(default)
            column.addWidget(field)
            context.addLayout(column, width)
        self.mask = QCheckBox("Mask when editing", self.address_panel)
        self.mask.setToolTip("Obscure the draft if you return to stage 1")
        context.addWidget(self.mask, 0, Qt.AlignmentFlag.AlignBottom)
        address_layout.addLayout(context)

        self.count = QLabel(self.address_panel)
        self.count.setObjectName("detailLabel")
        address_layout.addWidget(self.count)
        fixed = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        self.recipients = QListWidget(self.address_panel)
        self.recipients.setAccessibleName("Recipients")
        self.recipients.setSelectionMode(QListWidget.SelectionMode.MultiSelection)
        self.recipients.setFont(fixed)
        self.recipients.setMinimumHeight(104)
        self.recipients.setMaximumHeight(150)
        for recipient in recipients:
            item = QListWidgetItem(f"{recipient.label}\n{recipient.fingerprint}", self.recipients)
            item.setData(Qt.ItemDataRole.UserRole, recipient.fingerprint)
            item.setData(Qt.ItemDataRole.UserRole + 1, recipient.label)
        address_layout.addWidget(self.recipients)

        signer_label = QLabel("Sign as", self.address_panel)
        signer_label.setObjectName("detailLabel")
        address_layout.addWidget(signer_label)
        self.signer = QComboBox(self.address_panel)
        self.signer.setAccessibleName("Signing identity")
        self.signer.setFont(fixed)
        self.signer.setMinimumHeight(30)
        self.signer.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.signer.setPlaceholderText("Choose a signing identity")
        for signer in signers:
            self.signer.addItem(f"{signer.fingerprint}  {signer.label}", signer.fingerprint)
            self.signer.setItemData(
                self.signer.count() - 1,
                signer.label,
                Qt.ItemDataRole.UserRole + 1,
            )
        self.signer.setCurrentIndex(0 if len(signers) == 1 else -1)
        address_layout.addWidget(self.signer)
        self.address_panel.hide()
        layout.addWidget(self.address_panel)

        footer = QHBoxLayout()
        footer.setSpacing(6)
        self.status = QLabel(self.shell)
        self.status.setObjectName("shieldStatus")
        self.status.setWordWrap(False)
        footer.addWidget(self.status, 1)
        self.cancel = QPushButton("Cancel", self.shell)
        self.cancel.setObjectName("quietButton")
        footer.addWidget(self.cancel)
        self.primary = QPushButton(self.shell)
        self.primary.setObjectName("sealButton")
        footer.addWidget(self.primary)
        layout.addLayout(footer)

        self.setStyleSheet(
            """
            QDialog#sealtextShield { background: transparent; }
            QFrame#shieldShell {
                background: palette(base);
                border: 1px solid palette(mid);
                border-radius: 9px;
            }
            QFrame#addressPanel { border-top: 1px solid palette(midlight); padding-top: 4px; }
            QLabel#shieldStatus { color: palette(mid); padding-left: 3px; }
            QLabel#draftSummary { font-weight: 600; }
            QLabel#detailLabel { font-weight: 600; }
            QLabel#shieldMark { font-size: 15px; padding-top: 4px; }
            QToolButton#summaryButton, QPushButton#quietButton {
                border: 0; border-radius: 5px; padding: 4px 7px;
                background: palette(alternate-base);
            }
            QToolButton#summaryButton:hover, QPushButton#quietButton:hover {
                background: palette(midlight);
            }
            QPushButton#sealButton {
                font-weight: 700; border: 0; border-radius: 5px;
                padding: 5px 13px;
                background: palette(highlight); color: palette(highlighted-text);
            }
            QPushButton#sealButton:disabled { background: palette(midlight); color: palette(mid); }
            QAbstractScrollArea { background: transparent; border: 0; }
            QListWidget { border: 1px solid palette(midlight); border-radius: 5px; }
            QListWidget::item { padding: 5px 7px; }
            """
        )

        self.cancel.clicked.connect(self.reject)
        self.primary.clicked.connect(self._primary_action)
        self.edit_button.clicked.connect(self._back_to_compose)
        self.signer.currentIndexChanged.connect(self._update_choices)
        self.recipients.itemSelectionChanged.connect(self._update_choices)
        self.kind.textChanged.connect(self._update_choices)
        self.target.textChanged.connect(self._update_choices)
        self.kind.submitRequested.connect(self._seal)
        self.target.submitRequested.connect(self._seal)
        self.mask.toggled.connect(self._mask_changed)
        self.body.textChanged.connect(self._resize_inline)
        self.body.submitRequested.connect(self._continue_to_address)
        self.body.detailsRequested.connect(self._continue_to_address)
        self._set_stage("compose")

    def _mask_changed(self, checked: bool) -> None:
        if not self._paused:
            self.body.set_masked(checked)

    def _draft_metrics(self) -> str:
        text = self.body.text()
        chars = len(text)
        lines = 0 if not text else text.count("\n") + 1
        encoded = len(text.encode("utf-8"))
        return f"Private draft · {chars} characters · {lines} lines · {encoded} bytes"

    def _set_stage(self, stage: str) -> None:
        if stage not in _STAGES:
            raise ValueError(f"unknown shield stage: {stage}")
        self.stage = stage
        composing = stage == "compose"
        self.compose_panel.setVisible(composing)
        self.address_panel.setVisible(not composing)
        if composing:
            # Capture is intentionally almost bare. Keyboard semantics are
            # inside the private field; no recipient or action controls exist
            # in the visible first stage.
            self.status.hide()
            self.cancel.hide()
            self.primary.hide()
            QTimer.singleShot(0, self.body.setFocus)
        else:
            if not self._preset_applied:
                self._preset_applied = True
                for index in range(self.recipients.count()):
                    item = self.recipients.item(index)
                    item.setSelected(
                        item.data(Qt.ItemDataRole.UserRole)
                        in self._preselected_recipients
                    )
            self.status.show()
            self.cancel.show()
            self.primary.show()
            self.draft_summary.setText(self._draft_metrics())
            self.primary.setText("Seal & copy" if self.copy else "Seal")
            self.primary.setToolTip("Ctrl+Enter")
            self.status.setText("Choose recipients and signing identity")
            self._update_choices()
            QTimer.singleShot(0, self.recipients.setFocus)
        self._resize_inline()

    def _continue_to_address(self) -> None:
        if self.stage != "compose" or self.process is not None:
            return
        self._set_stage("address")

    def _back_to_compose(self) -> None:
        if self.stage != "address" or self.process is not None:
            return
        self._set_stage("compose")

    def _primary_action(self) -> None:
        if self.stage == "compose":
            self._continue_to_address()
        else:
            self._seal()

    def _update_choices(self) -> None:
        count = len(self.recipients.selectedItems())
        self.count.setText(
            f"Recipients · {count} selected" if count else "Recipients · select one or more"
        )
        ready = bool(count and self.signer.currentData()) and self.process is None
        if self.stage == "address":
            self.primary.setEnabled(ready)
        self._resize_inline()

    def _resize_inline(self) -> None:
        if self.stage == "compose" and self.compose_panel.isVisible():
            self.body.setFixedHeight(self.body.content_height(minimum_lines=1, maximum_lines=8))
        self.shell.adjustSize()
        self.adjustSize()
        width = max(520, min(760, self.sizeHint().width()))
        self.resize(width, self.sizeHint().height())
        if self._placed:
            self._place()

    def _place(self) -> None:
        point = self.anchor.bottomLeft() if self.anchor is not None else QCursor.pos()
        screen = QGuiApplication.screenAt(point) or QGuiApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        x = point.x()
        y = point.y() + (8 if self.anchor is not None else 18)
        x = min(max(available.left(), x), max(available.left(), available.right() - self.width()))
        if y + self.height() > available.bottom():
            y = point.y() - self.height() - 8
        y = min(max(available.top(), y), max(available.top(), available.bottom() - self.height()))
        # XDG-shell top-levels may ignore this. Precise anchoring is an adapter
        # capability, not a requirement for the shield's custody semantics.
        self.move(x, y)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._placed = True
        self._place()
        if self.stage == "compose":
            QTimer.singleShot(0, self.body.setFocus)

    def _seal(self) -> None:
        if self.stage != "address" or self.process is not None or not self.primary.isEnabled():
            return
        recipients = [
            item.data(Qt.ItemDataRole.UserRole) for item in self.recipients.selectedItems()
        ]
        signer = self.signer.currentData()
        kind, target = self.kind.text(), self.target.text()
        try:
            build_headers(
                issuer_fingerprint=signer,
                recipient_fingerprints=recipients,
                kind=kind,
                target=target,
            )
            data = (kind + "\n" + target + "\n" + self.body.text()).encode("utf-8")
        except (FormatError, UnicodeError):
            self.status.setText("Check kind and target")
            return

        self.address_panel.setEnabled(False)
        self.primary.setEnabled(False)
        self.edit_button.setEnabled(False)
        self.status.setText("Signing and encrypting…")
        args = ["seal", "--context-stdin", "--signer", signer]
        for recipient in recipients:
            args.extend(["--recipient", recipient])
        process = self.process = QProcess(self)
        self._process_group = None
        process.setStandardErrorFile(QProcess.nullDevice())
        process.started.connect(lambda: self._remember_process_group(process))
        process.finished.connect(self._finished)
        process.errorOccurred.connect(self._fail)
        program, worker_arguments = _worker_command(args)
        self.timer.start(120_000)
        process.start(program, worker_arguments)
        if process.write(data) != len(data):
            self._fail()
            return
        process.closeWriteChannel()
        self._clear()

    def _remember_process_group(self, process: QProcess) -> None:
        if self.process is not process:
            return
        pid = int(process.processId())
        self._process_group = pid if pid > 0 else None

    @staticmethod
    def _group_exists(group: int) -> bool:
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def _terminate_owned_process(self, process: QProcess, group: int | None) -> None:
        """Terminate the CLI and every descendant in its private session.

        The shared GnuPG agent is outside this new session and is not touched.
        """
        if group is None:
            pid = int(process.processId())
            group = pid if pid > 0 else None
        signaled_group = False
        if group is not None:
            try:
                os.killpg(group, signal.SIGTERM)
                signaled_group = True
            except ProcessLookupError:
                # The worker may not yet have reached setsid(). Terminate the
                # QProcess leader directly; it cannot then create the session.
                process.terminate()
        else:
            process.terminate()
        if not process.waitForFinished(350) or (group is not None and self._group_exists(group)):
            if group is not None and (signaled_group or self._group_exists(group)):
                try:
                    os.killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                process.kill()
        process.waitForFinished(1000)

    def _finished(self, code: int, status: QProcess.ExitStatus) -> None:
        process = self.process
        if process is None:
            return
        self.timer.stop()
        if code or status != QProcess.ExitStatus.NormalExit or process.bytesToWrite():
            self._fail()
            return
        armor = bytes(process.readAllStandardOutput())
        try:
            packets = BytesIO()
            read_armor(BytesIO(armor), packets)
            encrypted_envelope(packets)
        except FormatError:
            self._fail()
            return
        # A successful CLI result still closes the complete transaction. Any
        # lingering descendant in the private session is a leak, not part of
        # the accepted ciphertext result.
        group, self._process_group = self._process_group, None
        self._terminate_owned_process(process, group)
        self.process = None
        self.exit_code = 0
        if self.copy:
            QApplication.clipboard().setText(armor.decode("ascii"))
            self.compose_panel.hide()
            self.address_panel.hide()
            self.primary.hide()
            self.cancel.setText("Close")
            self.status.setText("Ciphertext copied · keep this surface open until paste")
            self._resize_inline()
        else:
            self.ciphertext = armor
            self.accept()

    def _clear(self) -> None:
        for field in (self.body, self.kind, self.target):
            field.clear()

    def _fail(self) -> None:
        if self.process is not None:
            self.exit_code = 3
            self.reject()

    def reject(self) -> None:
        self.timer.stop()
        process, self.process = self.process, None
        group, self._process_group = self._process_group, None
        if process is not None:
            self._terminate_owned_process(process, group)
        self._clear()
        super().reject()

    def _handle_deactivation(self) -> None:
        if not self.isVisible() or self.exit_code == 0:
            return
        active = QApplication.activeWindow()
        if active is not None and (active is self or self.isAncestorOf(active)):
            return
        if self.focus_loss_policy == "cancel":
            self.reject()
        elif self.focus_loss_policy == "mask" and not self._paused:
            self._paused = True
            self._status_before_pause = self.status.text()
            if self.stage == "compose":
                self.body.set_masked(True)
            self.status.setText("Paused · reactivate to continue")

    def _resume(self) -> None:
        if not self._paused:
            return
        self._paused = False
        if self.stage == "compose":
            self.body.set_masked(self.mask.isChecked())
            self.body.setFocus()
        else:
            self.recipients.setFocus()
        self.status.setText(self._status_before_pause or "Private input")
        self._update_choices()

    def event(self, event: QEvent) -> bool:
        if event.type() == QEvent.Type.WindowDeactivate:
            QTimer.singleShot(0, self._handle_deactivation)
        elif event.type() == QEvent.Type.WindowActivate:
            QTimer.singleShot(0, self._resume)
        return super().event(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key_Escape:
            self.reject()
            return
        if event.key() in (Qt.Key_Return, Qt.Key_Enter) and event.modifiers() & Qt.ControlModifier:
            self._primary_action()
            return
        if (
            self.stage == "address"
            and event.key() == Qt.Key_Left
            and event.modifiers() & Qt.AltModifier
        ):
            self._back_to_compose()
            return
        super().keyPressEvent(event)
