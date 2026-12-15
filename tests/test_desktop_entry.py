from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sealtext.core import PolicyError
from sealtext.desktop_entry import (
    APPLICATION_ID,
    desktop_entry_path,
    desktop_entry_text,
    install_desktop_entry,
    remove_desktop_entry,
)
from sealtext import desktop_mediator


class DesktopEntryTests(unittest.TestCase):
    def test_explicit_install_idempotence_replace_and_remove(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = install_desktop_entry(xdg_data_home=root)
            self.assertEqual(path, root / "applications" / f"{APPLICATION_ID}.desktop")
            self.assertEqual(path.read_text(), desktop_entry_text())
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(install_desktop_entry(xdg_data_home=root), path)

            path.write_text("[Desktop Entry]\nName=Other\n")
            with self.assertRaises(PolicyError):
                install_desktop_entry(xdg_data_home=root)
            with self.assertRaises(PolicyError):
                install_desktop_entry(xdg_data_home=root, replace=True)
            with self.assertRaises(PolicyError):
                remove_desktop_entry(xdg_data_home=root)

            path.write_text(desktop_entry_text().replace("Name=Sealtext", "Name=Old Sealtext"))
            install_desktop_entry(xdg_data_home=root, replace=True)
            self.assertEqual(path.read_text(), desktop_entry_text())
            self.assertEqual(remove_desktop_entry(xdg_data_home=root), path)
            self.assertFalse(path.exists())
            self.assertEqual(remove_desktop_entry(xdg_data_home=root), path)

    def test_environment_path_must_be_absolute(self) -> None:
        with patch.dict(os.environ, XDG_DATA_HOME="relative", clear=False):
            with self.assertRaises(PolicyError):
                desktop_entry_path()

    def test_cli_management_is_explicit_and_needs_no_composer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch("builtins.print") as output:
                self.assertEqual(
                    desktop_mediator.main(
                        ["--install-desktop-entry", "--xdg-data-home", str(root)]
                    ),
                    0,
                )
            path = root / "applications" / f"{APPLICATION_ID}.desktop"
            self.assertTrue(path.exists())
            output.assert_called_once_with(path)
            self.assertEqual(
                desktop_mediator.main(
                    ["--remove-desktop-entry", "--xdg-data-home", str(root)]
                ),
                0,
            )
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
