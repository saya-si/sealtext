from __future__ import annotations

import os
import unittest
from importlib.util import find_spec
from unittest.mock import patch

HAS_QT = find_spec("PySide6") is not None
if HAS_QT:
    from PySide6.QtCore import QEvent, QPointF, Qt
    from PySide6.QtGui import QInputMethodEvent, QInputMethodQueryEvent, QKeyEvent, QMouseEvent
    from PySide6.QtTest import QSignalSpy, QTest
    from PySide6.QtWidgets import QApplication
    from sealtext.shield_input import ShieldInput


@unittest.skipUnless(HAS_QT, "install the composer extra to run Qt tests")
class ShieldInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = QApplication.instance() or QApplication([])
        if cls.app.platformName() != "offscreen":
            raise unittest.SkipTest("never exercise the desktop clipboard")

    def setUp(self) -> None:
        self.field = ShieldInput()
        self.addCleanup(self.field.close)
        self.field.show()
        self.field.setFocus()
        self.app.processEvents()

    def type_text(self, text: str) -> None:
        event = QKeyEvent(QEvent.KeyPress, Qt.Key_unknown, Qt.NoModifier, text)
        self.app.sendEvent(self.field, event)

    def test_exact_unicode_and_trailing_newlines(self) -> None:
        self.assertIs(self.app.focusWidget(), self.field)
        line = "  cafe\u0301\xa0東京 🔐\u2029\r\n "
        self.type_text(line)
        QTest.keyClick(self.field, Qt.Key_Return)
        QTest.keyClick(self.field, Qt.Key_Enter)
        self.assertEqual(self.field.text(), line + "\n\n")
        QTest.keyClick(self.field, Qt.Key_Up)
        self.type_text("中")
        self.assertEqual(self.field.text(), line + "\n中\n")

    def test_mask_and_edit_keep_cursor_after_non_bmp_character(self) -> None:
        self.type_text("🔐x\ny")
        QTest.keyClick(self.field, Qt.Key_Home)
        QTest.keyClick(self.field, Qt.Key_Left)
        self.field.set_masked(True)
        self.assertEqual(self.field._doc.toRawText(), "••\u2029•")
        QTest.keyClick(self.field, Qt.Key_Backspace)
        self.type_text("🥝")
        self.assertEqual(self.field._doc.toRawText(), "••\u2029•")
        self.field.set_masked(False)
        QTest.keyClick(self.field, Qt.Key_Delete)
        self.assertEqual(self.field.text(), "🔐🥝y")
        self.assertEqual(self.field._doc.toPlainText(), "🔐🥝y")
        self.field.clear()
        QTest.keyClick(self.field, Qt.Key_Z, Qt.ControlModifier)
        self.assertEqual(self.field.text(), "")
        self.assertTrue(self.field._doc.isEmpty())
        self.assertFalse(self.field._doc.isUndoAvailable())

    def test_input_method_cannot_read_or_commit(self) -> None:
        self.type_text("fixture")
        QTest.keyClick(self.field, Qt.Key_A, Qt.ControlModifier)
        for widget in (self.field, self.field.viewport()):
            self.assertFalse(widget.testAttribute(Qt.WA_InputMethodEnabled))
            flags = Qt.ImEnabled | Qt.ImSurroundingText | Qt.ImCurrentSelection
            query = QInputMethodQueryEvent(flags)
            self.app.sendEvent(widget, query)
            self.assertFalse(query.value(Qt.ImEnabled))
            self.assertIsNone(query.value(Qt.ImSurroundingText))
            self.assertIsNone(query.value(Qt.ImCurrentSelection))
            event = QInputMethodEvent("preedit", [])
            event.setCommitString("commit")
            self.app.sendEvent(widget, event)
        self.assertEqual(self.field.text(), "fixture")
        self.assertEqual(self.field._doc.toPlainText(), "fixture")

    def test_no_clipboard_or_drag_paths(self) -> None:
        clipboard = self.app.clipboard()
        clipboard.setText("unrelated")
        self.addCleanup(clipboard.clear)
        changes = QSignalSpy(clipboard.changed)
        self.type_text("fixture")
        QTest.keyClick(self.field, Qt.Key_Left, Qt.ShiftModifier)
        QTest.keyClick(self.field, Qt.Key_A, Qt.ControlModifier)
        for key in (Qt.Key_C, Qt.Key_X, Qt.Key_V, Qt.Key_Insert):
            QTest.keyClick(self.field, key, Qt.ControlModifier)
        for key in (Qt.Key_Delete, Qt.Key_Insert):
            QTest.keyClick(self.field, key, Qt.ShiftModifier)
        self.assertEqual(self.field.contextMenuPolicy(), Qt.PreventContextMenu)
        viewport = self.field.viewport()
        self.assertFalse(viewport.acceptDrops())
        self.assertFalse(self.field.acceptDrops())
        for button in (Qt.LeftButton, Qt.MiddleButton):
            for kind, x, pressed in (
                (QEvent.MouseButtonPress, 8, button),
                (QEvent.MouseMove, 80, button),
                (QEvent.MouseButtonRelease, 80, Qt.NoButton),
            ):
                point = QPointF(x, 8)
                action = Qt.NoButton if kind == QEvent.MouseMove else button
                event = QMouseEvent(kind, point, point, action, pressed, Qt.NoModifier)
                self.app.sendEvent(viewport, event)
        self.assertEqual(self.field.text(), "fixture")
        self.assertEqual(clipboard.text(), "unrelated")
        self.assertEqual(changes.count(), 0)

    def test_replace_default_and_reject_multiline_metadata(self) -> None:
        field = ShieldInput(single_line=True)
        self.addCleanup(field.close)
        field.setText("unspecified")
        QTest.keyClick(field, Qt.Key_A, Qt.ControlModifier)
        QTest.keyClicks(field, "note")
        QTest.keyClick(field, Qt.Key_Return)
        for separator in "\n\r\u2028\u2029":
            event = QKeyEvent(QEvent.KeyPress, Qt.Key_unknown, Qt.NoModifier, separator + "extra")
            self.app.sendEvent(field, event)
            with self.assertRaises(ValueError):
                field.setText(separator)
        self.assertEqual(field.text(), "note")
