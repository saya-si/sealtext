"""Synthetic AT-SPI selection fixtures. No desktop session required."""

import unittest

from selection import _selection_bytes


class SelectionTests(unittest.TestCase):
    def test_firefox_refuses_ambiguous_marker_instead_of_dropping_text(self) -> None:
        # A literal U+FEFF after an astral character may look like Gecko's
        # offset padding. Both literal and padded representations must fail.
        for program in ("firefox", "firefox-esr"):
            for text in ("a😀\ufeffb", "a😀\ufeff\ufeffb"):
                with self.subTest(program=program, text=text):
                    with self.assertRaises(ValueError):
                        _selection_bytes(program, text, len(text))

    def test_unambiguous_selections_are_byte_exact(self) -> None:
        for program, text in (
            ("firefox", "\ufeff😀e\u0301\ufeff\r\n"),
            ("firefox-esr", "x😀\n"),
            ("kwrite", "a😀\ufeffb"),
        ):
            for length in (len(text), len(text.encode("utf-16-le")) // 2):
                with self.subTest(program=program, length=length):
                    self.assertEqual(
                        _selection_bytes(program, text, length), text.encode("utf-8")
                    )
