from __future__ import annotations

import base64
import fcntl
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sealtext import selection_dispatcher


ROOT = Path(__file__).resolve().parents[1]


def armored_envelope() -> bytes:
    packets = (
        b"\x84\x0b\x03"
        + bytes.fromhex("0123456789ABCDEF")
        + b"\x12\x00"
        + b"\xd2\x01\x01"
    )
    return (
        b"-----BEGIN PGP MESSAGE-----\n\n"
        + base64.b64encode(packets)
        + b"\n-----END PGP MESSAGE-----\n"
    )


class SelectionDispatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.record = self.root / "record.json"
        self.reader = self.root / "selection-reader"
        self.composer = self.root / "composer"
        self.actions = self.root / "actions"
        self._write_reader()
        self._write_target(self.composer, "composer")
        self._write_target(self.actions, "actions")

    def _write_reader(self, *, sleep: float = 0.0) -> None:
        self.reader.write_text(
            f"#!{sys.executable}\n"
            "import os,sys,time\n"
            f"time.sleep({sleep!r})\n"
            "path=os.environ.get('SELECTION_FILE')\n"
            "sys.stdout.buffer.write(open(path,'rb').read() if path else b'')\n"
        )
        self.reader.chmod(0o700)

    def _write_target(self, path: Path, label: str) -> None:
        path.write_text(
            f"#!{sys.executable}\n"
            "import fcntl,json,os,pathlib,sys\n"
            "data=sys.stdin.buffer.read()\n"
            "try:\n"
            " seals=fcntl.fcntl(0,fcntl.F_GET_SEALS)\n"
            "except OSError:\n"
            " seals=0\n"
            f"value={{'target':{label!r},'args':sys.argv[1:],'stdin_hex':data.hex(),'stdin_seals':seals,'gnupg':os.environ.get('GNUPGHOME'),'gpg':os.environ.get('SEALTEXT_GPG')}}\n"
            "pathlib.Path(os.environ['DISPATCH_RECORD']).write_text(json.dumps(value))\n"
        )
        path.chmod(0o700)

    def run_dispatch(self, selection: bytes, *extra: str) -> dict:
        selection_file = self.root / 'selection.bin'
        selection_file.write_bytes(selection)
        environment = os.environ.copy()
        environment.update(
            PYTHONPATH=str(ROOT / "src"),
            SELECTION_FILE=str(selection_file),
            DISPATCH_RECORD=str(self.record),
            GNUPGHOME=str(self.root / "ambient-gnupg"),
        )
        command = [
            sys.executable,
            "-m",
            "sealtext.selection_dispatcher",
            "--composer",
            str(self.composer),
            "--actions",
            str(self.actions),
            "--sealtext-cli",
            "/bin/true",
            "--selection-reader",
            str(self.reader),
            "--copy",
            "--focus-loss",
            "mask",
            *extra,
        ]
        result = subprocess.run(
            command,
            cwd=ROOT,
            env=environment,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return json.loads(self.record.read_text())

    def test_no_selection_opens_blank_composer(self) -> None:
        result = self.run_dispatch(b"")
        self.assertEqual(result["target"], "composer")
        self.assertEqual(result["args"], ["--copy", "--focus-loss", "mask"])
        self.assertEqual(result["stdin_hex"], "")

    def test_negative_anchor_is_forwarded_as_one_option_token(self) -> None:
        result = self.run_dispatch(b"", "--anchor=-1920,22,3,24")
        self.assertEqual(
            result["args"],
            ["--copy", "--focus-loss", "mask", "--anchor=-1920,22,3,24"],
        )

    def test_configured_gpg_home_overrides_ambient_for_composer(self) -> None:
        configured = self.root / "configured-gnupg"
        result = self.run_dispatch(
            b"",
            "--gpg-home",
            str(configured),
        )
        self.assertEqual(result["target"], "composer")
        self.assertEqual(result["gnupg"], str(configured))

    def test_configured_gpg_executable_reaches_composer_and_actions(self) -> None:
        configured = "/bin/false"
        composer = self.run_dispatch(b"", "--gpg", configured)
        self.assertEqual(composer["target"], "composer")
        self.assertEqual(composer["gpg"], configured)

        actions = self.run_dispatch(armored_envelope(), "--gpg", configured)
        self.assertEqual(actions["target"], "actions")
        self.assertEqual(actions["gpg"], configured)
        position = actions["args"].index("--gpg")
        self.assertEqual(actions["args"][position + 1], configured)

    def test_normal_text_prefills_private_composer_exactly(self) -> None:
        selection = "selected\ntext 🌐\n".encode()
        result = self.run_dispatch(selection)
        self.assertEqual(result["target"], "composer")
        self.assertEqual(
            result["args"],
            ["--copy", "--focus-loss", "mask", "--draft-stdin"],
        )
        self.assertEqual(bytes.fromhex(result["stdin_hex"]), selection)
        required = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        self.assertEqual(result["stdin_seals"] & required, required)

    def test_valid_ciphertext_opens_one_shot_actions(self) -> None:
        selection = armored_envelope()
        result = self.run_dispatch(selection)
        self.assertEqual(result["target"], "actions")
        self.assertEqual(
            result["args"],
            [
                "--sealtext-cli",
                "/bin/true",
                "--gpg",
                "gpg",
                "--composer",
                str(self.composer),
            ],
        )
        self.assertEqual(bytes.fromhex(result["stdin_hex"]), selection)
        required = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        self.assertEqual(result["stdin_seals"] & required, required)

    def test_configured_gpg_home_reaches_ciphertext_actions(self) -> None:
        configured = self.root / "configured-gnupg"
        result = self.run_dispatch(
            armored_envelope(),
            "--gpg-home",
            str(configured),
        )
        self.assertEqual(result["target"], "actions")
        self.assertEqual(result["gnupg"], str(configured))
        self.assertEqual(result["args"][-2:], ["--gpg-home", str(configured)])

    def test_malformed_armor_is_ordinary_draft_text(self) -> None:
        selection = b"-----BEGIN PGP MESSAGE-----\nnot an envelope\n"
        result = self.run_dispatch(selection)
        self.assertEqual(result["target"], "composer")
        self.assertIn("--draft-stdin", result["args"])
        self.assertEqual(bytes.fromhex(result["stdin_hex"]), selection)

    def test_reader_descendants_are_drained_before_acceptance(self) -> None:
        pidfile = self.root / "reader-child.pid"
        self.reader.write_text(
            f"#!{sys.executable}\n"
            "import pathlib,signal,subprocess,sys\n"
            "child=subprocess.Popen([sys.executable,'-c',"
            "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)'],"
            "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            f"pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))\n"
            "sys.stdout.buffer.write(b'selected')\n"
        )
        self.reader.chmod(0o700)
        self.assertEqual(
            selection_dispatcher.read_selection(str(self.reader), timeout=1.0),
            b"",
        )
        self.assertTrue(pidfile.exists())
        child = int(pidfile.read_text())

        def running(pid: int) -> bool:
            try:
                state = Path(f"/proc/{pid}/stat").read_text().split()[2]
            except FileNotFoundError:
                return False
            return state not in {"Z", "X"}

        self.assertFalse(running(child), "reader descendant survived group drain")

    def test_dispatcher_termination_drains_separate_provider_session(self) -> None:
        pidfile = self.root / "provider-processes.txt"
        self.reader.write_text(
            f"#!{sys.executable}\n"
            "import os,pathlib,signal,subprocess,sys,time\n"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
            "child=subprocess.Popen([sys.executable,'-c',"
            "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)'],"
            "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
            f"pathlib.Path({str(pidfile)!r}).write_text(f'{{os.getpid()}} {{child.pid}}')\n"
            "sys.stdout.flush()\n"
            "time.sleep(30)\n"
        )
        self.reader.chmod(0o700)
        environment = os.environ.copy()
        environment.update(
            PYTHONPATH=str(ROOT / "src"),
            DISPATCH_RECORD=str(self.record),
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sealtext.selection_dispatcher",
                "--composer",
                str(self.composer),
                "--actions",
                str(self.actions),
                "--sealtext-cli",
                "/bin/true",
                "--selection-reader",
                str(self.reader),
                "--selection-timeout",
                "5",
                "--copy",
            ],
            cwd=ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            for _ in range(300):
                if pidfile.exists():
                    break
                if process.poll() is not None:
                    break
                time.sleep(0.01)
            if not pidfile.exists():
                diagnostics = (
                    process.stderr.read().decode(errors="replace")
                    if process.stderr is not None
                    else ""
                )
                self.fail(f"selection provider did not start: {diagnostics}")
            provider, child = map(int, pidfile.read_text().split())
            self.assertTrue(self._running(provider))
            os.killpg(process.pid, signal.SIGTERM)
            self.assertEqual(process.wait(timeout=3), 130)
            for _ in range(100):
                if not self._running(provider) and not self._running(child):
                    break
                time.sleep(0.01)
            self.assertFalse(
                self._running(provider),
                "separate selection-provider session survived dispatcher termination",
            )
            self.assertFalse(
                self._running(child),
                "selection-provider descendant survived dispatcher termination",
            )
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            if pidfile.exists():
                for pid in map(int, pidfile.read_text().split()):
                    if self._running(pid):
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass

    @staticmethod
    def _running(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split()[2]
        except FileNotFoundError:
            return False
        return state not in {"Z", "X"}

    def test_slow_reader_falls_back_to_blank_composer(self) -> None:
        self._write_reader(sleep=1.0)
        result = self.run_dispatch(b"late", "--selection-timeout", "0.05")
        self.assertEqual(result["target"], "composer")
        self.assertNotIn("--draft-stdin", result["args"])
        self.assertEqual(result["stdin_hex"], "")

    def test_oversized_plaintext_is_not_forwarded(self) -> None:
        selection = b"x" * (64 * 1024 + 1)
        result = self.run_dispatch(selection)
        self.assertEqual(result["target"], "composer")
        self.assertNotIn("--draft-stdin", result["args"])
        self.assertEqual(result["stdin_hex"], "")


if __name__ == "__main__":
    unittest.main()
