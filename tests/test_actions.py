from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch

from sealtext import actions


class ActionLauncherTests(unittest.TestCase):
    def test_missing_qt_dependency_fails_cleanly(self) -> None:
        error = io.StringIO()
        with patch.object(actions, "find_spec", return_value=None), redirect_stderr(error):
            self.assertEqual(actions.main([]), 3)
        self.assertIn("optional desktop dependencies", error.getvalue())

    def test_available_surface_receives_arguments(self) -> None:
        run = Mock(return_value=7)
        with (
            patch.object(actions, "find_spec", return_value=object()),
            patch.object(actions, "_load_action_main", return_value=run),
        ):
            self.assertEqual(actions.main(["--example"]), 7)
        run.assert_called_once_with(["--example"])


if __name__ == "__main__":
    unittest.main()
