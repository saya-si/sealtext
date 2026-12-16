"""Exercise the bundle manager under every CI interpreter, including Python 3.11."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class XfceCustodyTests(unittest.TestCase):
    def test_custody_detects_nested_config_drift_without_following_symlinks(self):
        manager = Path(__file__).resolve().parents[1] / "packaging" / "xfce.py"
        custody = runpy.run_path(str(manager))["custody"]
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp) / "gnupg"
            home.mkdir(mode=0o700)
            config = home / "conf.d" / "nested" / "local.conf"
            config.parent.mkdir(parents=True)
            config.write_text("# original\n")
            outside = Path(temp) / "outside"
            outside.mkdir()
            (home / "linked").symlink_to(outside, target_is_directory=True)
            with patch.dict(os.environ, GNUPGHOME=str(home)):
                before = custody()
                (outside / "ignored.conf").write_text("# external\n")
                self.assertEqual(custody(), before)
                config.write_text("# changed\n")
                after = custody()
                self.assertNotEqual(before["config_tree"], after["config_tree"])
                self.assertEqual(before["secret_inventory"], after["secret_inventory"])
