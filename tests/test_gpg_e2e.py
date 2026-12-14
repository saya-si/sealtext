from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_checked(command: list[str], *, env: dict[str, str], input_data: bytes | None = None) -> bytes:
    result = subprocess.run(
        command,
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout.decode(errors='replace')}\n"
            f"stderr:\n{result.stderr.decode(errors='replace')}"
        )
    return result.stdout


@unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
@unittest.skipUnless(hasattr(os, "memfd_create"), "requires Linux memfd_create")
class GpgEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory(prefix="sealtext-e2e-")
        root = Path(cls.temp.name)
        cls.alice_home = root / "alice"
        cls.bob_home = root / "bob"
        for home in (cls.alice_home, cls.bob_home):
            home.mkdir(mode=0o700)
            home.chmod(0o700)

        cls.base_env = os.environ.copy()
        cls.base_env["PYTHONPATH"] = str(ROOT / "src")

        cls._generate_identity(cls.alice_home, "Alice Test <alice@sealtext.invalid>")
        cls._generate_identity(cls.bob_home, "Bob Test <bob@sealtext.invalid>")
        cls.alice_fpr = cls._fingerprint(cls.alice_home)
        cls.bob_fpr = cls._fingerprint(cls.bob_home)

        alice_public = cls._gpg(cls.alice_home, "--armor", "--export", cls.alice_fpr)
        bob_public = cls._gpg(cls.bob_home, "--armor", "--export", cls.bob_fpr)
        cls._gpg(cls.alice_home, "--import", input_data=bob_public)
        cls._gpg(cls.bob_home, "--import", input_data=alice_public)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    @classmethod
    def _env(cls, home: Path) -> dict[str, str]:
        env = cls.base_env.copy()
        env["GNUPGHOME"] = str(home)
        return env

    @classmethod
    def _gpg(cls, home: Path, *args: str, input_data: bytes | None = None) -> bytes:
        return run_checked(
            [
                "gpg",
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                *args,
            ],
            env=cls._env(home),
            input_data=input_data,
        )

    @classmethod
    def _generate_identity(cls, home: Path, user_id: str) -> None:
        cls._gpg(home, "--quick-generate-key", user_id, "future-default", "default", "0")

    @classmethod
    def _fingerprint(cls, home: Path) -> str:
        output = cls._gpg(home, "--with-colons", "--list-keys").decode()
        for line in output.splitlines():
            fields = line.split(":")
            if fields[0] == "fpr":
                return fields[9]
        raise AssertionError("no fingerprint in test keyring")

    def _seal(self, body: bytes) -> bytes:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "sealtext",
                "seal",
                "--signer",
                self.alice_fpr,
                "--recipient",
                self.alice_fpr,
                "--recipient",
                self.bob_fpr,
                "--kind",
                "note",
                "--target",
                "origin:https://example.invalid",
                "--object-id",
                "urn:uuid:00000000-0000-4000-8000-000000000010",
            ],
            input=body,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._env(self.alice_home),
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return result.stdout

    def _cli(self, home: Path, args: list[str], ciphertext: bytes) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-m", "sealtext", *args],
            input=ciphertext,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self._env(home),
            check=False,
        )

    def test_two_recipients_can_open_and_signature_is_bound(self) -> None:
        body = "shared encrypted text — not specifically a password".encode()
        ciphertext = self._seal(body)
        self.assertTrue(ciphertext.startswith(b"-----BEGIN PGP MESSAGE-----"))

        opened = self._cli(self.bob_home, ["open", "--stdout"], ciphertext)
        self.assertEqual(opened.returncode, 0, opened.stderr.decode(errors="replace"))
        self.assertEqual(opened.stdout, body)

        inspected = self._cli(self.bob_home, ["inspect"], ciphertext)
        self.assertEqual(inspected.returncode, 0, inspected.stderr.decode(errors="replace"))
        metadata = json.loads(inspected.stdout)
        self.assertEqual(metadata["format"], "sealtext/1")
        self.assertEqual(metadata["verified_signer_fingerprint"], self.alice_fpr)
        self.assertEqual(metadata["headers"]["issuer-fingerprint"], self.alice_fpr)
        self.assertEqual(
            metadata["headers"]["recipient-fingerprints"],
            ",".join(sorted([self.alice_fpr, self.bob_fpr])),
        )
        self.assertEqual(metadata["body_bytes"], len(body))

    def test_target_guard_prevents_release(self) -> None:
        ciphertext = self._seal(b"guard me")
        result = self._cli(
            self.bob_home,
            [
                "open",
                "--stdout",
                "--expect-target",
                "origin:https://wrong.invalid",
            ],
            ciphertext,
        )
        self.assertEqual(result.returncode, 5)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"policy refused operation", result.stderr)

    def test_use_passes_plaintext_only_to_child_stdin(self) -> None:
        body = b"capability-like delivery"
        ciphertext = self._seal(body)
        child = (
            "import sys; data=sys.stdin.buffer.read(); "
            "raise SystemExit(0 if data == b'capability-like delivery' else 17)"
        )
        result = self._cli(
            self.bob_home,
            [
                "use",
                "--expect-kind",
                "note",
                "--",
                sys.executable,
                "-c",
                child,
            ],
            ciphertext,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout, b"")

    def test_tampered_ciphertext_is_rejected(self) -> None:
        ciphertext = self._seal(b"tamper evidence")
        lines = ciphertext.splitlines(keepends=True)
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped and not stripped.startswith(b"-") and not stripped.startswith(b"="):
                replacement = b"A" if stripped[:1] != b"A" else b"B"
                lines[index] = replacement + line[1:]
                break
        tampered = b"".join(lines)
        result = self._cli(self.bob_home, ["inspect"], tampered)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
