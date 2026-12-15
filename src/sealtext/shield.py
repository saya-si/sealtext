"""The shield never has a handle to the originating application."""

from __future__ import annotations

import sys
from io import BytesIO

from PySide6.QtCore import QEvent, QProcess, Qt, QTimer
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .core import FormatError, build_headers
from .envelope import encrypted_envelope, read_armor
from .keyring import Identity
from .shield_input import ShieldInput


class Composer(QDialog):
    """Single-use surface. Publish a result only after a clean CLI exit."""

    def __init__(
        self, recipients: tuple[Identity, ...], signers: tuple[Identity, ...], *, copy: bool = False
    ) -> None:
        super().__init__()
        self.setWindowTitle("Sealtext · Private composer")
        self.resize(620, 640)
        self.copy = copy
        self.ciphertext = b""
        self.exit_code = 1  # Cancellation, including closing the window.
        self.process: QProcess | None = None
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._fail)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        self.form = QWidget()
        layout.addWidget(self.form)
        form = QVBoxLayout(self.form)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(8)

        heading = QHBoxLayout()
        title = QLabel("Private message")
        font = title.font()
        font.setBold(True)
        font.setPointSizeF(font.pointSizeF() + 3)
        title.setFont(font)
        heading.addWidget(title)
        heading.addStretch()
        self.mask = QCheckBox("Mask text")
        heading.addWidget(self.mask)
        form.addLayout(heading)
        self.body = ShieldInput()
        self.body.setAccessibleName("Private message")
        self.mask.toggled.connect(self.body.set_masked)
        form.addWidget(self.body, 2)

        context = QHBoxLayout()
        self.kind = ShieldInput(single_line=True)
        self.target = ShieldInput(single_line=True)
        for field, name, default, width in (
            (self.kind, "Kind", "text", 1), (self.target, "Target or purpose", "unspecified", 2)
        ):
            column = QVBoxLayout()
            column.addWidget(QLabel(name))
            field.setAccessibleName(name)
            field.setText(default)
            column.addWidget(field)
            context.addLayout(column, width)
        form.addLayout(context)

        form.addSpacing(6)
        self.count = QLabel()
        form.addWidget(self.count)
        fixed = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        self.recipients = QListWidget()
        self.recipients.setAccessibleName("Recipients")
        self.recipients.setSelectionMode(QListWidget.SelectionMode.MultiSelection)
        self.recipients.setFont(fixed)
        self.recipients.setStyleSheet("QListWidget::item { padding: 6px 8px; }")
        self.recipients.setMinimumHeight(116)
        self.setMinimumWidth(self.recipients.fontMetrics().horizontalAdvance("F" * 40) + 128)
        for recipient in recipients:
            item = QListWidgetItem(f"{recipient.label}\n{recipient.fingerprint}", self.recipients)
            item.setData(Qt.ItemDataRole.UserRole, recipient.fingerprint)
        form.addWidget(self.recipients, 2)
        form.addWidget(QLabel("<b>Sign as</b>"))
        self.signer = QComboBox()
        self.signer.setAccessibleName("Signing identity")
        self.signer.setFont(fixed)
        self.signer.setMinimumHeight(32)
        self.signer.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.signer.setPlaceholderText("Choose a signing identity")
        for signer in signers:
            self.signer.addItem(f"{signer.fingerprint}  {signer.label}", signer.fingerprint)
        self.signer.setCurrentIndex(0 if len(signers) == 1 else -1)
        form.addWidget(self.signer)

        self.status = QLabel(
            "Only ciphertext will be copied." if copy else "Only ciphertext will go to standard output."
        )
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        actions = QHBoxLayout()
        actions.addStretch()
        self.cancel = QPushButton("Cancel")
        self.submit = QPushButton("Seal and copy ciphertext" if copy else "Seal and insert")
        self.submit.setStyleSheet("""
            QPushButton {
                font-weight: bold; border-radius: 4px; padding: 6px 16px;
                border: 2px solid transparent;
            }
            QPushButton:enabled {
                background: palette(highlight); color: palette(highlighted-text);
            }
            QPushButton:focus { border-color: palette(text); }
            QPushButton:pressed { background: palette(link); }
        """)
        for button in (self.cancel, self.submit):
            button.setAutoDefault(False)
            button.setMinimumHeight(34)
            actions.addWidget(button)
        layout.addLayout(actions)
        self.cancel.clicked.connect(self.reject)
        self.submit.clicked.connect(self._seal)
        self.signer.currentIndexChanged.connect(self._update_choices)
        self.recipients.itemSelectionChanged.connect(self._update_choices)
        self._update_choices()
        self.body.setFocus()

    def _update_choices(self) -> None:
        count = len(self.recipients.selectedItems())
        selection = f"{count} selected" if count else "Select one or more"
        self.count.setText(f"<b>Recipients</b> · {selection}")
        self.submit.setEnabled(bool(count and self.signer.currentData()))

    def _seal(self) -> None:
        if self.process is not None or not self.submit.isEnabled():
            return
        recipients = [item.data(Qt.ItemDataRole.UserRole) for item in self.recipients.selectedItems()]
        signer = self.signer.currentData()
        kind, target = self.kind.text(), self.target.text()
        try:
            # Validate before framing. Neither field may contain LF.
            build_headers(issuer_fingerprint=signer, recipient_fingerprints=recipients,
                          kind=kind, target=target)
            data = (kind + "\n" + target + "\n" + self.body.text()).encode("utf-8")
        except (FormatError, UnicodeError):
            self.status.setText("Check the kind token and enter a nonempty, single-line target.")
            return

        self.form.setEnabled(False)
        self.submit.setEnabled(False)
        self.status.setText("Signing and encrypting…")
        args = ["-P", "-m", "sealtext", "seal", "--context-stdin", "--signer", signer]
        for recipient in recipients:
            args.extend(["--recipient", recipient])
        process = self.process = QProcess(self)
        process.setStandardErrorFile(QProcess.nullDevice())
        process.finished.connect(self._finished)
        process.errorOccurred.connect(self._fail)
        self.timer.start(120_000)
        process.start(sys.executable, args)
        if process.write(data) != len(data):
            self._fail()
            return
        process.closeWriteChannel()
        self._clear()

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
        self.process = None
        self.exit_code = 0
        if self.copy:
            # On Wayland the clipboard owner may need to stay alive until paste.
            QApplication.clipboard().setText(armor.decode("ascii"))
            self.form.hide()
            self.submit.hide()
            self.cancel.setText("Close")
            self.status.setText("Ciphertext copied. Keep this window open until you paste.")
            self.adjustSize()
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
        if process is not None:
            process.kill()
            process.waitForFinished(1000)
        self._clear()
        super().reject()

    def event(self, event: QEvent) -> bool:
        # Never resume a private composition after switching applications.
        if event.type() == QEvent.Type.WindowDeactivate and self.isVisible() and self.exit_code != 0:
            self.reject()
        return super().event(event)
