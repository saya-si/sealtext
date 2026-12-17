from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sealtext.core import build_headers, canonical_prefix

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
class GpgFixture(unittest.TestCase):
    recipient_only = False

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
        cls.gpg_version = subprocess.check_output(["gpg", "--version"], text=True).splitlines()[0]

        cls._generate_identity(cls.alice_home, "Alice Test <alice@sealtext.invalid>")
        cls._generate_identity(cls.bob_home, "Bob Test <bob@sealtext.invalid>")
        cls.alice_fpr = cls._fingerprints(cls.alice_home)[0]
        cls.bob_fpr, cls.bob_encryption_fpr = cls._fingerprints(cls.bob_home)
        cls.without_signing_key = cls._gpg(cls.alice_home, "--export", cls.alice_fpr)
        cls._gpg(cls.alice_home, "--quick-add-key", cls.alice_fpr, "ed25519", "sign", "0")
        cls.alice_signing_fpr = cls._fingerprints(cls.alice_home)[-1]

        alice_public = cls._gpg(cls.alice_home, "--armor", "--export", cls.alice_fpr)
        bob_public = cls._gpg(cls.bob_home, "--armor", "--export", cls.bob_fpr)
        cls._gpg(cls.alice_home, "--import", input_data=bob_public)
        if not cls.recipient_only:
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
    def _fingerprints(cls, home: Path) -> list[str]:
        output = cls._gpg(home, "--with-colons", "--with-subkey-fingerprint", "--list-keys")
        return [
            line.split(":")[9] for line in output.decode().splitlines() if line.startswith("fpr:")
        ]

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

    def _inspect(self, ciphertext: bytes) -> dict:
        result = self._cli(self.bob_home, ["inspect"], ciphertext)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return json.loads(result.stdout)

    def _payload(self, recipient: str, body: bytes, *, issuer: str | None = None) -> bytes:
        headers = build_headers(
            issuer_fingerprint=issuer or self.alice_fpr, recipient_fingerprints=[recipient]
        )
        return canonical_prefix(headers) + body

    def _encrypt(self, payload: bytes, *options: str) -> bytes:
        # Use GnuPG directly to vary the envelope independently of the signed declaration.
        return self._gpg(
            self.alice_home,
            "--trust-model", "always",
            "--compress-algo", "none",
            "--armor",
            "--local-user", self.alice_signing_fpr + "!",
            "--recipient", self.bob_fpr,
            *options,
            "--encrypt",
            input_data=payload,
        )


class GpgEndToEndTests(GpgFixture):
    def test_two_recipients_can_open_and_signature_is_bound(self) -> None:
        body = "shared encrypted text — not specifically a password".encode()
        ciphertext = self._seal(body)
        self.assertTrue(ciphertext.startswith(b"-----BEGIN PGP MESSAGE-----"))

        opened = self._cli(self.bob_home, ["open", "--stdout"], ciphertext)
        self.assertEqual(opened.returncode, 0, opened.stderr.decode(errors="replace"))
        self.assertEqual(opened.stdout, body)

        metadata = self._inspect(ciphertext)
        self.assertEqual(metadata["format"], "sealtext/1")
        self.assertEqual(metadata["verified_signer_fingerprint"], self.alice_fpr)
        self.assertEqual(metadata["verified_signing_key_fingerprint"], self.alice_signing_fpr)
        self.assertIn(self.bob_encryption_fpr[-16:], metadata["outer_recipient_key_ids"])
        self.assertIn(
            metadata["outer_encryption_profile"],
            {"seipd-v1-mdc", "aead-v1-ocb"},
        )
        if " 2.4.4" in self.gpg_version:
            self.assertEqual(metadata["outer_encryption_profile"], "aead-v1-ocb")
        self.assertEqual(metadata["recipient_comparison"]["status"], "consistent")
        self.assertEqual(metadata["headers"]["issuer-fingerprint"], self.alice_fpr)
        self.assertEqual(
            metadata["headers"]["recipient-fingerprints"],
            ",".join(sorted([self.alice_fpr, self.bob_fpr])),
        )
        self.assertEqual(metadata["body_bytes"], len(body))

    def test_private_context_stream_rejects_bad_framing_and_conflicting_options(self) -> None:
        args = ["seal", "--signer", self.alice_fpr, "--recipient", self.bob_fpr, "--context-stdin"]
        for data in (
            b"note\nmissing LF", b"note\n\xff\nbody", b"note\r\ntarget\nbody",
            b"note\n\nbody", b"note\n" + b"x" * 16385 + b"\nbody",
        ):
            result = self._cli(self.alice_home, args, data)
            self.assertEqual(result.returncode, 4)
            self.assertEqual(result.stdout, b"")
        for other in (["--prompt"], ["--kind", "note"], ["--target", "project"]):
            result = self._cli(self.alice_home, args + other, b"note\ntarget\nbody")
            self.assertEqual(result.returncode, 5)
            self.assertEqual(result.stdout, b"")

    def test_partial_packets_and_crlf_armor_without_crc(self) -> None:
        # Force streaming packet lengths and split a UTF-8 character at the 64 KiB boundary.
        body = b"x" * 65535 + "🌐\r\nend".encode()
        lines = self._seal(body).splitlines()
        ciphertext = b"\r\n".join(line for line in lines if not line.startswith(b"="))
        opened = self._cli(self.bob_home, ["open", "--stdout"], ciphertext)
        self.assertEqual(opened.returncode, 0, opened.stderr.decode(errors="replace"))
        self.assertEqual(opened.stdout, body)

    def test_seal_requires_primary_fingerprints(self) -> None:
        for signer, recipient in (
            (self.alice_signing_fpr, self.bob_fpr),
            (self.alice_fpr, self.bob_encryption_fpr),
        ):
            with self.subTest(signer=signer, recipient=recipient):
                args = ["seal", "--signer", signer, "--recipient", recipient]
                result = self._cli(self.alice_home, args, b"private body")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

    def test_visible_recipient_mismatch_is_advisory(self) -> None:
        body = b"private body"
        ciphertext = self._encrypt(self._payload(self.alice_fpr, body), "--sign")
        comparison = self._inspect(ciphertext)["recipient_comparison"]
        self.assertEqual(comparison["status"], "mismatch")
        self.assertEqual(comparison["unmatched_visible_key_ids"], [self.bob_encryption_fpr[-16:]])
        self.assertEqual(comparison["missing_recipient_fingerprints"], [self.alice_fpr])
        opened = self._cli(self.bob_home, ["open", "--stdout"], ciphertext)
        self.assertEqual(opened.returncode, 0, opened.stderr.decode(errors="replace"))
        self.assertEqual(opened.stdout, body)
        self.assertIn(b"recipient", opened.stderr.lower())
        self.assertNotIn(body, opened.stderr)

    def test_hidden_recipient_is_indeterminate(self) -> None:
        payload = self._payload(self.bob_fpr, b"private body")
        metadata = self._inspect(self._encrypt(payload, "--sign", "--throw-keyids"))
        self.assertEqual(metadata["recipient_comparison"]["status"], "indeterminate")

    def test_unsupported_envelopes_release_nothing(self) -> None:
        payload = self._payload(self.bob_fpr, b"private body")
        signed = self._encrypt(payload, "--sign")
        envelopes = {
            "subkey as issuer": self._encrypt(
                self._payload(self.bob_fpr, b"private body", issuer=self.alice_signing_fpr), "--sign"
            ),
            "text signature": self._encrypt(payload, "--sign", "--textmode"),
            "compressed": self._encrypt(payload, "--sign", "--compress-algo", "zip"),
            "unsigned": self._encrypt(payload),
            "two signatures": self._encrypt(payload, "--sign", "--local-user", self.alice_fpr + "!"),
            "mixed session keys": self._encrypt(
                b"test passphrase\n" + payload, "--sign", "--symmetric", "--passphrase-fd", "0"
            ),
            "binary": self._gpg(self.alice_home, "--dearmor", input_data=signed),
            "trailing bytes": signed + b"extra",
            "two messages": signed + signed,
        }
        for case, ciphertext in envelopes.items():
            with self.subTest(case=case):
                result = self._cli(self.bob_home, ["open", "--stdout"], ciphertext)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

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
            "import pathlib,resource,sys; data=sys.stdin.buffer.read(); "
            "limit=resource.getrlimit(resource.RLIMIT_CORE); "
            "memory_filter=pathlib.Path('/proc/self/coredump_filter').read_text().strip(); "
            "raise SystemExit(0 if data == b'capability-like delivery' "
            "and limit == (0, 0) and memory_filter == '00000000' else 17)"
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
        # Omit the optional armor CRC so the cryptographic integrity check runs.
        packets = self._gpg(self.bob_home, "--dearmor", input_data=self._seal(b"tamper evidence"))
        damaged = packets[:-1] + bytes([packets[-1] ^ 1])
        tampered = (
            b"-----BEGIN PGP MESSAGE-----\n\n"
            + base64.encodebytes(damaged)
            + b"-----END PGP MESSAGE-----\n"
        )
        result = self._cli(self.bob_home, ["open", "--stdout"], tampered)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")


class MissingSignerTests(GpgFixture):
    recipient_only = True
    body = b"private sentinel, never in diagnostics"

    def setUp(self):
        self.home = self.bob_home
        self.path = self.home.parent / "selected.asc"
        self.public = self._gpg(self.alice_home, "--armor", "--export", self.alice_fpr)
        self.path.write_bytes(self.public)
        self.cipher = self._seal(self.body)
        self.options = ["--signer-certificate", str(self.path), "--expect-issuer", self.alice_fpr]
        self.confirm = [
            "--certificate-sha256", hashlib.sha256(self.public).hexdigest(),
            "--import-public-certificate",
        ]

    def refused(self, args, cipher=None):
        result = self._cli(self.home, args, cipher or self.cipher)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(self.body, result.stderr)
        self.assertNotIn(self.alice_fpr, self._fingerprints(self.home))
        return result.stderr

    def test_missing_is_advisory_only(self):
        error = self.refused(["open", "--stdout"])
        self.assertIn(b"Signer certificate is missing", error)
        self.assertIn(f"{self.alice_fpr} (unverified)".encode(), error)
        self.assertIn(f"{self.alice_signing_fpr[-16:]} (advisory)".encode(), error)
        self.assertIn(b"No plaintext has been released", error)
        self.assertNotIn(b"example.invalid", error)
        marker = self.home / "started"
        child = [sys.executable, "-c", f"open({str(marker)!r},'w').close()"]
        self.refused(["use", "--", *child])
        self.refused(["use", *self.options, "--expect-target", "wrong", "--", *child])
        self.assertFalse(marker.exists())

    def test_local_cache_uses_only_the_caller_pin(self):
        cache = self.home.parent / "cache"
        cache.mkdir()
        (cache / f"{self.alice_fpr}.asc").write_bytes(self.public)
        args = ["inspect", "--signer-cache", str(cache)]
        self.refused(args)
        self.refused([*args, "--expect-issuer", self.bob_fpr])
        result = self._cli(self.home, [*args, "--expect-issuer", self.alice_fpr], self.cipher)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(self.body, result.stdout)
        self.assertEqual(json.loads(result.stdout)["signer_certificate"]["sha256"], self.confirm[1])
        self.refused(["inspect"])

    def test_ephemeral_offline_verification(self):
        log = self.home / "calls"
        wrapper = self.home / "offline-gpg"
        wrapper.write_text(
            '#!/bin/sh\necho "$*" >> "' + str(log) + '"\nexec gpg "$@"\n'
        )
        wrapper.chmod(0o700)
        keybox = self.home / "pubring.kbx"
        before = keybox.read_bytes()
        args = ["--gpg", str(wrapper)]
        inspected = self._cli(self.home, [*args, "inspect", *self.options], self.cipher)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        self.assertNotIn(self.body, inspected.stdout)
        meta = json.loads(inspected.stdout)
        self.assertEqual(meta["verified_signer_fingerprint"], self.alice_fpr)
        self.assertEqual(meta["verified_signing_key_fingerprint"], self.alice_signing_fpr)
        self.assertEqual(meta["signer_certificate"], {
            "file": str(self.path), "sha256": self.confirm[1], "scope": "object only",
        })
        opened = self._cli(self.home, [*args, "open", "--stdout", *self.options], self.cipher)
        self.assertEqual(opened.stdout, self.body, opened.stderr)
        self.assertEqual(before, keybox.read_bytes())
        calls = log.read_text().splitlines()
        self.assertTrue(any("--homedir" in call and "--decrypt" in call for call in calls))
        for call in calls:
            self.assertIn("--no-options", call)
            self.assertIn("--auto-key-locate clear", call)
            self.assertIn("--no-auto-key-retrieve", call)
            self.assertIn("--no-auto-key-import", call)
            self.assertIn("--disable-dirmngr", call)
            self.assertNotIn("--auto-key-retrieve", call.split())
            if "--homedir" in call:
                self.assertFalse(Path(call.split("--homedir ")[1].split()[0]).exists())
        self.refused(["inspect"])

    def test_unpinned_mismatched_and_mixed_candidates(self):
        self.refused(["inspect", *self.options[:2]])
        self.refused(["inspect", *self.options[:-1], self.bob_fpr])
        self.refused(["inspect", *self.options[:-1], self.alice_fpr[-16:]])
        self.refused(["inspect", *self.options, "--certificate-sha256", "0" * 64])
        self.refused(["inspect", *self.options, "--import-public-certificate"])
        impostor = self.home.parent / "impostor"
        impostor.mkdir(mode=0o700)
        self._generate_identity(impostor, "Alice Test <alice@sealtext.invalid>")
        binary = self._gpg(self.alice_home, "--export", self.alice_fpr)
        secret = self._gpg(self.alice_home, "--export-secret-keys", self.alice_fpr)
        for label, data in {
            "same UID different primary": self._gpg(impostor, "--export"),
            "missing signing subkey": self.without_signing_key,
            "wrong primary": self._gpg(self.home, "--export", self.bob_fpr),
            "secret": secret,
            "mixed": binary + secret,
            "two primaries": binary + binary,
            "two armors": self.public * 2,
            "compressed stream": binary + b"\xc8\x02\x00\x00",
            "trust": binary + b"\xcc\x01\x06",
            "ownertrust": (self.alice_fpr + ":6:\n").encode(),
        }.items():
            with self.subTest(label=label):
                self.path.write_bytes(data)
                self.refused(["open", "--stdout", *self.options])

    def test_no_import_on_bad_signature_or_context(self):
        args = ["inspect", *self.options, *self.confirm]
        self.refused([*args, "--expect-target", "wrong"])
        forged = self._encrypt(self._payload(self.bob_fpr, self.body, issuer=self.bob_fpr), "--sign")
        self.refused(args, forged)
        signed = self._gpg(self.home, "--unwrap", "--decrypt", input_data=self.cipher)
        self.assertIn(self.body, signed)
        damaged = self._encrypt(signed.replace(self.body, b"x" * len(self.body)), "--no-literal")
        self.refused(args, damaged)

    def test_revoked_and_expired_candidate(self):
        other = self.home.parent / "changed"
        other.mkdir(mode=0o700)
        secret = self._gpg(self.alice_home, "--export-secret-keys", self.alice_fpr)
        self._gpg(other, "--import", input_data=secret)
        self._gpg(other, "--quick-set-expire", self.alice_fpr, "1d")
        self.path.write_bytes(self._gpg(other, "--export", self.alice_fpr))
        future = self.home / "future-gpg"
        future.write_text(f'#!/bin/sh\nexec gpg --faked-system-time {int(time.time()) + 172800} "$@"\n')
        future.chmod(0o700)
        error = self.refused(["--gpg", str(future), "open", "--stdout", *self.options])
        self.assertIn(b"usable signing key", error)
        rev = (self.alice_home / "openpgp-revocs.d" / (self.alice_fpr + ".rev")).read_bytes()
        self._gpg(other, "--import", input_data=rev[rev.index(b"-----BEGIN PGP"):])
        self.path.write_bytes(self._gpg(other, "--export", self.alice_fpr))
        self.assertIn(b"usable signing key", self.refused(["open", "--stdout", *self.options]))

    def test_explicit_import_preserves_private_state_and_ownertrust(self):
        # Use a separate recipient so the shared fixture remains recipient-only.
        home = self.home.parent / "permanent"
        home.mkdir(mode=0o700)
        secret = self._gpg(self.home, "--export-secret-keys", self.bob_fpr)
        self._gpg(home, "--import", input_data=secret)
        self._gpg(home, "--import-ownertrust", input_data=(self.bob_fpr + ":6:\n").encode())
        (home / "gpg.conf").write_text("# preserve\n")
        (home / "gpg-agent.conf").write_text("# preserve agent\n")

        def snapshot():
            trust = self._gpg(home, "--export-ownertrust").splitlines()
            return (
                [line for line in trust if not line.startswith(b"#")],
                {p: hashlib.sha256(p.read_bytes()).digest() for p in [*home.glob("*.conf"), *home.glob("private-keys-v1.d/*")]},
                {p: p.stat().st_ino for p in home.glob("S.gpg-agent*")},
            )

        # GnuPG may migrate a freshly restored test secret on first decryption.
        missing = self._cli(home, ["inspect"], self.cipher)
        self.assertIn(b"Signer certificate is missing", missing.stderr)
        before = snapshot()
        result = self._cli(home, ["inspect", *self.options, *self.confirm], self.cipher)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(self.body, result.stdout)
        self.assertEqual(json.loads(result.stdout)["signer_certificate"]["scope"], "imported")
        self.assertEqual(before, snapshot())
        self.assertIn(self.alice_fpr, self._fingerprints(home))
        self.assertEqual(self._cli(home, ["open", "--stdout"], self.cipher).stdout, self.body)


if __name__ == "__main__":
    unittest.main()
