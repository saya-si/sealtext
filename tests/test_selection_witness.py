from __future__ import annotations

import unittest

from sealtext.selection_witness import choose_witness_bytes, one_selection


class SelectionWitnessTests(unittest.TestCase):
    def test_exact_primary_bytes_are_preserved(self) -> None:
        primary = "alpha\nβeta\n".encode()
        self.assertEqual(choose_witness_bytes("alpha\nβeta\n", primary), primary)

    def test_newline_equivalent_but_nonidentical_primary_is_not_used(self) -> None:
        primary = b"alpha\r\nbeta\r\n"
        self.assertEqual(
            choose_witness_bytes("alpha\nbeta\n", primary),
            b"alpha\nbeta\n",
        )

    def test_stale_mismatching_primary_is_not_used(self) -> None:
        self.assertEqual(
            choose_witness_bytes("current selection", b"stale selection"),
            b"current selection",
        )

    def test_two_equal_ranges_remain_ambiguous(self) -> None:
        self.assertEqual(one_selection(["one"]), "one")
        self.assertIsNone(one_selection([]))
        self.assertIsNone(one_selection(["same", "same"]))
        self.assertIsNone(
            one_selection(["apparently unique"], traversal_complete=False)
        )

    def test_empty_oversized_and_nul_selection_are_refused(self) -> None:
        self.assertIsNone(choose_witness_bytes("", b"stale"))
        self.assertIsNone(choose_witness_bytes("x" * (128 * 1024 + 1), b""))
        self.assertIsNone(choose_witness_bytes("a\x00b", b""))


if __name__ == "__main__":
    unittest.main()
