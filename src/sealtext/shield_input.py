"""Private Qt input for the composer process only."""

from __future__ import annotations

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import (
    QAbstractTextDocumentLayout,
    QKeyEvent,
    QKeySequence,
    QMouseEvent,
    QPainter,
    QPaintEvent,
    QResizeEvent,
    QTextCursor,
    QTextDocument,
)
from PySide6.QtWidgets import QAbstractScrollArea, QFrame, QWidget

_MOVES = {
    Qt.Key_Left: QTextCursor.Left,
    Qt.Key_Right: QTextCursor.Right,
    Qt.Key_Up: QTextCursor.Up,
    Qt.Key_Down: QTextCursor.Down,
    Qt.Key_Home: QTextCursor.StartOfLine,
    Qt.Key_End: QTextCursor.EndOfLine,
}
_DELETE = {Qt.Key_Backspace: QTextCursor.PreviousCharacter, Qt.Key_Delete: QTextCursor.NextCharacter}
_CLIPBOARD = (QKeySequence.Copy, QKeySequence.Cut, QKeySequence.Paste)
_LINE_BREAKS = frozenset("\r\n\u2028\u2029")


class ShieldInput(QAbstractScrollArea):
    """Use Qt's layout and cursor without a selectable text control.

    A standard editor can publish a selection to PRIMARY without a Copy
    command. Only a private QTextCursor knows about selections here.
    """

    textChanged = Signal()
    submitRequested = Signal()
    detailsRequested = Signal()

    def __init__(self, parent: QWidget | None = None, *, single_line: bool = False) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WA_InputMethodEnabled, False)
        self.setInputMethodHints(Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText)
        self.setContextMenuPolicy(Qt.PreventContextMenu)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.viewport().setCursor(Qt.CursorShape.IBeamCursor)
        self._single_line = single_line
        self._masked = False
        self._text = ""
        self._placeholder = ""
        self._doc = QTextDocument(self)
        self._doc.setDocumentMargin(3)
        self._doc.setDefaultFont(self.font())
        self._doc.setUndoRedoEnabled(False)
        self._cursor = QTextCursor(self._doc)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        if single_line:
            self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            self.setFixedHeight(self.fontMetrics().lineSpacing() + 12)
        else:
            self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

    def text(self) -> str:
        return self._text

    def setPlaceholderText(self, text: str) -> None:
        self._placeholder = text
        self.viewport().update()

    def setText(self, text: str) -> None:
        if self._single_line and not _LINE_BREAKS.isdisjoint(text):
            raise ValueError("Multiline input in a single-line field")
        changed = text != self._text
        self._text = text
        self._display(len(text))
        if changed:
            self.textChanged.emit()

    def clear(self) -> None:
        self.setText("")

    def set_masked(self, masked: bool) -> None:
        if self._masked == masked:
            return
        self._masked = masked
        self._display(self._index(self._cursor.position()))

    def is_masked(self) -> bool:
        return self._masked

    def content_height(self, *, minimum_lines: int = 1, maximum_lines: int = 8) -> int:
        """Return a bounded viewport height for an inline expanding surface."""
        line = max(1, self.fontMetrics().lineSpacing())
        minimum = line * max(1, minimum_lines) + 12
        maximum = line * max(minimum_lines, maximum_lines) + 12
        document = int(self._doc.documentLayout().documentSize().height()) + 8
        return max(minimum, min(maximum, document))

    def _index(self, position: int) -> int:
        # Qt cursor positions count UTF-16 units. Python slices count code points.
        prefix = QTextCursor(self._doc)
        prefix.setPosition(position, QTextCursor.MoveMode.KeepAnchor)
        return len(prefix.selectedText())

    def _display(self, index: int) -> None:
        # Qt normalizes paragraph separators and CRLF. Keep exact input
        # separately and give the layout one character per input character.
        if self._masked:
            display = "".join("\n" if c == "\n" else "•" for c in self._text)
        else:
            display = self._text.replace("\r", "␍").replace("\ufeff", "\u2060")
        self._doc.setPlainText(display)
        if not self._single_line and self.viewport().width() > 0:
            self._doc.setTextWidth(max(1, self.viewport().width() - 2))
        self._cursor.setPosition(len(display[:index].encode("utf-16-le")) // 2)
        self._reveal_cursor()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        modifiers = event.modifiers()
        if key in (Qt.Key_Return, Qt.Key_Enter) and modifiers & Qt.ControlModifier:
            self.submitRequested.emit()
            event.accept()
            return
        if key == Qt.Key_Down and modifiers & Qt.AltModifier:
            self.detailsRequested.emit()
            event.accept()
            return
        if key == Qt.Key_Escape:
            event.ignore()  # Allow the dialog to cancel.
            return
        if event.matches(QKeySequence.StandardKey.SelectAll):
            self._cursor.select(QTextCursor.SelectionType.Document)
            self._reveal_cursor()
            return
        if any(event.matches(seq) for seq in _CLIPBOARD):
            return
        if modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier):
            return
        if key in _MOVES:
            select = modifiers & Qt.ShiftModifier
            mode = QTextCursor.MoveMode.KeepAnchor if select else QTextCursor.MoveMode.MoveAnchor
            self._cursor.movePosition(_MOVES[key], mode)
            self._reveal_cursor()
            return

        value = event.text()
        if key in (Qt.Key_Return, Qt.Key_Enter):
            value = "\n"
        elif key in _DELETE:
            if not self._cursor.hasSelection():
                self._cursor.movePosition(_DELETE[key], QTextCursor.MoveMode.KeepAnchor)
            value = ""
        elif not value:
            return
        if self._single_line and not _LINE_BREAKS.isdisjoint(value):
            return
        start = self._index(self._cursor.selectionStart())
        end = self._index(self._cursor.selectionEnd())
        self._text = self._text[:start] + value + self._text[end:]
        self._display(start + len(value))
        self.textChanged.emit()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            point = event.position() + self._offset()
            self._cursor.setPosition(
                self._doc.documentLayout().hitTest(point, Qt.HitTestAccuracy.FuzzyHit)
            )
            self._reveal_cursor()

    def _offset(self) -> QPoint:
        return QPoint(self.horizontalScrollBar().value(), self.verticalScrollBar().value())

    def resizeEvent(self, event: QResizeEvent) -> None:
        if not self._single_line:
            self._doc.setTextWidth(max(1, event.size().width() - 2))
        self._reveal_cursor()

    def _reveal_cursor(self) -> None:
        size = self._doc.size().toSize()
        block = self._cursor.block()
        rect = self._doc.documentLayout().blockBoundingRect(block)
        pos = self._cursor.positionInBlock()
        line = block.layout().lineForTextPosition(pos)
        x, _ = line.cursorToX(pos)
        y = rect.y() + line.y()
        view = self.viewport().size()
        for bar, extent, page, caret, margin in (
            (self.horizontalScrollBar(), size.width(), view.width(), rect.x() + x, 2),
            (self.verticalScrollBar(), size.height(), view.height(), y, line.height()),
        ):
            bar.setPageStep(page)
            bar.setRange(0, max(0, extent - page))
            bar.setValue(int(min(caret, max(bar.value(), caret + margin - page))))
        self.viewport().update()

    def paintEvent(self, event: QPaintEvent) -> None:
        context = QAbstractTextDocumentLayout.PaintContext()
        context.palette = self.palette()
        if self.hasFocus():
            context.cursorPosition = self._cursor.position()
        if self._cursor.hasSelection():
            selection = QAbstractTextDocumentLayout.Selection()
            selection.cursor = self._cursor
            selection.format.setBackground(self.palette().highlight())
            selection.format.setForeground(self.palette().highlightedText())
            context.selections = [selection]
        painter = QPainter(self.viewport())
        painter.translate(-self._offset())
        self._doc.documentLayout().draw(painter, context)
        painter.resetTransform()
        if not self._text and self._placeholder:
            painter.setPen(self.palette().placeholderText().color())
            painter.drawText(
                self.viewport().rect().adjusted(6, 4, -6, -4),
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop,
                self._placeholder,
            )
