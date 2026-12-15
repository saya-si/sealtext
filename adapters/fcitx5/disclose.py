#!/usr/bin/python3
"""Optional desktop sinks. The Fcitx addon supplies verified body bytes on stdin."""

import sys

from PyQt6.QtCore import QMimeData, Qt, QTimer
from PyQt6.QtWidgets import QApplication, QDialog, QMessageBox, QPlainTextEdit, QVBoxLayout

MAX_BODY = 64 * 1024
DIALOG_MS = 10_000
COPY_MS = 15_000


def reveal(text: str) -> None:
    dialog = QDialog()
    dialog.setWindowTitle("Sealtext • Closes in 10 seconds • Esc to dismiss")
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
    view.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    view.setPlainText(text)
    QVBoxLayout(dialog).addWidget(view)
    dialog.resize(520, 200)
    QTimer.singleShot(DIALOG_MS, dialog.reject)
    dialog.exec()


def copy(text: str) -> int:
    # A click supplies an input serial on Wayland. Never copy on a timeout.
    prompt = QMessageBox(
        QMessageBox.Icon.Warning,
        "Sealtext • Copy plaintext?",
        "Other apps and clipboard history may keep a copy. Sealtext will try "
        "to clear the clipboard after 15 seconds.",
        QMessageBox.StandardButton.Cancel,
    )
    button = prompt.addButton("Copy plaintext", QMessageBox.ButtonRole.DestructiveRole)
    prompt.setDefaultButton(QMessageBox.StandardButton.Cancel)
    QTimer.singleShot(DIALOG_MS, prompt.reject)
    prompt.exec()
    if prompt.clickedButton() is not button:
        return 0

    clipboard = QApplication.clipboard()
    data = QMimeData()
    data.setData("x-kde-passwordManagerHint", b"secret")
    data.setText(text)
    clipboard.setMimeData(data)
    if not clipboard.ownsClipboard():
        return 1

    notice = QMessageBox(
        QMessageBox.Icon.Information,
        "Sealtext",
        "Plaintext on the clipboard for up to 15 seconds.",
    )
    notice.addButton("Clear now", QMessageBox.ButtonRole.AcceptRole)

    def still_ours() -> bool:
        return clipboard.ownsClipboard() and clipboard.mimeData() is data

    def on_change() -> None:
        # Wayland can deliver a delayed notification for our own setMimeData.
        if not still_ours():
            notice.reject()

    clipboard.dataChanged.connect(on_change)
    QTimer.singleShot(COPY_MS, notice.reject)
    notice.exec()
    clipboard.dataChanged.disconnect(on_change)
    # Neither read another app's data nor clear a subsequent copy.
    if still_ours():
        clipboard.clear()
    return 0


def main() -> int:
    if sys.argv[1:] not in (["reveal"], ["copy"]) or sys.stdin.isatty():
        return 2
    try:
        with sys.stdin.buffer as stream:
            body = stream.read(MAX_BODY + 1)
        if len(body) > MAX_BODY or b"\0" in body:
            return 2
        text = body.decode("utf-8")
        del body
    except (OSError, UnicodeDecodeError):
        return 2

    app = QApplication(["sealtext"])
    app.setQuitOnLastWindowClosed(False)
    if sys.argv[1] == "copy":
        return copy(text)
    reveal(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
