"""Real offline OpenPGP recovery with no shared secret material."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sealtext.core import SealtextError, build_headers, canonical_prefix
from sealtext.gpg import MissingSigner, decrypt_and_verify
from sealtext.signer import PinnedSigner, public_packets

ROOT = Path(__file__).resolve().parents[1]
BODY = b"must-not-leak-before-verification"
UID = "Identical label <same@example.invalid>"


def gpg(home, *args, data=b""):
    return subprocess.run(
        ["gpg", "--no-options", "--homedir", str(home), "--batch", "--yes",
         "--pinentry-mode", "loopback", "--passphrase", "", *args],
        input=data, capture_output=True, check=True,
    ).stdout


def fingerprints(home, *operation):
    listing = gpg(home, "--with-colons", "--with-subkey-fingerprint", *operation)
    return [line.split(":")[9] for line in listing.decode().splitlines() if line.startswith("fpr:")]


@unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
class SignerRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.sender = cls.root / "sender"
        cls.receiver = cls.root / "receiver"
        for home in (cls.sender, cls.receiver):
            home.mkdir(mode=0o700)
            gpg(home, "--quick-generate-key", UID, "ed25519", "cert", "0")
        cls.primary, = fingerprints(cls.sender, "--list-keys")
        cls.recipient, = fingerprints(cls.receiver, "--list-keys")
        gpg(cls.receiver, "--quick-add-key", cls.recipient, "cv25519", "encr", "0")
        cls.wrong = gpg(cls.receiver, "--export", cls.recipient)
        cls.no_binding = gpg(cls.sender, "--export", cls.primary)
        gpg(cls.sender, "--quick-add-key", cls.primary, "ed25519", "sign", "0")
        cls.signing = fingerprints(cls.sender, "--list-keys")[-1]
        cls.public = gpg(cls.sender, "--export", cls.primary)
        cls.path = cls.root / (cls.primary + ".asc")
        cls.path.write_bytes(gpg(cls.sender, "--armor", "--export", cls.primary))
        cls.digest = hashlib.sha256(cls.path.read_bytes()).hexdigest()
        gpg(cls.sender, "--import", data=cls.wrong)
        cls.ciphertext = cls.encrypt(cls.primary)
        cls.false_claim = cls.encrypt(cls.recipient)
        # Re-encrypt a modified signed literal with a valid outer integrity check.
        signed = gpg(cls.sender, "--compress-algo", "none", "--local-user", cls.signing + "!",
                     "--sign", data=canonical_prefix(build_headers(
                         issuer_fingerprint=cls.primary,
                         recipient_fingerprints=[cls.recipient])) + BODY)
        assert signed.count(BODY) == 1
        cls.forged = gpg(cls.sender, "--no-literal", "--compress-algo", "none", "--armor",
                         "--trust-model", "always", "--recipient", cls.recipient,
                         "--encrypt", data=signed.replace(BODY, b"X" * len(BODY)))
        revocation = (cls.sender / "openpgp-revocs.d" / (cls.primary + ".rev")).read_bytes()
        gpg(cls.sender, "--import", data=revocation[revocation.index(b":-----BEGIN")+1:])
        cls.revoked = gpg(cls.sender, "--export", cls.primary)

    @classmethod
    def encrypt(cls, issuer):
        headers = build_headers(issuer_fingerprint=issuer, recipient_fingerprints=[cls.recipient],
                                target="signed-context")
        return gpg(cls.sender, "--compress-algo", "none", "--armor", "--trust-model", "always",
                   "--local-user", cls.signing + "!", "--recipient", cls.recipient,
                   "--sign", "--encrypt", data=canonical_prefix(headers) + BODY)

    def setUp(self):
        env = patch.dict(os.environ, GNUPGHOME=str(self.receiver))
        env.start()
        self.addCleanup(env.stop)
        self.pin = PinnedSigner.load(self.path, self.primary, self.digest)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "sealtext", *args],
                              env=dict(os.environ, PYTHONPATH=str(ROOT / "src")),
                              input=self.ciphertext, capture_output=True)

    def test_missing_and_object_only(self):
        before = gpg(self.receiver, "--export")
        with self.assertRaises(MissingSigner) as failure:
            decrypt_and_verify(input_stream=io.BytesIO(self.ciphertext))
        self.assertEqual(failure.exception.claimed, self.primary)
        self.assertEqual(failure.exception.signing_id, self.signing[-16:])
        self.assertNotIn(BODY.decode(), str(failure.exception))
        calls = []
        popen = subprocess.Popen

        def offline(command, *args, **kwargs):
            calls.append(command)
            self.assertIn("--no-options", command)
            self.assertIn("--no-auto-key-retrieve", command)
            self.assertIn("--no-auto-key-import", command)
            self.assertEqual(command[command.index("--auto-key-locate") + 1], "clear")
            self.assertFalse({"--recv-keys", "--auto-key-retrieve", "--locate-keys"} & set(command))
            return popen(command, *args, **kwargs)

        with patch("subprocess.Popen", side_effect=offline):
            with decrypt_and_verify(input_stream=io.BytesIO(self.ciphertext), candidate=self.pin) as obj:
                self.assertEqual(obj.signer_primary_fingerprint, self.primary)
                self.assertEqual(obj.signing_key_fingerprint, self.signing)
        self.assertTrue(calls)
        self.assertEqual(gpg(self.receiver, "--export"), before)

    def test_refuse_wrong_same_uid_missing_binding_revocation_and_false_claim(self):
        for data, primary, obj in (
            (self.wrong, self.primary, self.ciphertext),
            (self.wrong, self.recipient, self.ciphertext),
            (self.no_binding, self.primary, self.ciphertext),
            (self.revoked, self.primary, self.ciphertext),
            (self.public, self.primary, self.false_claim),
            (self.public, self.primary, self.forged),
        ):
            path = self.root / "bad.gpg"
            path.write_bytes(data)
            pin = PinnedSigner.load(path, primary, None)
            with self.assertRaises(SealtextError):
                decrypt_and_verify(input_stream=io.BytesIO(obj), candidate=pin, import_signer=True)
        self.assertEqual(gpg(self.receiver, "--export"), self.wrong)

    def test_expired_primary(self):
        home = self.root / "expired"
        home.mkdir(mode=0o700)
        gpg(home, "--faked-system-time", "1600000000", "--quick-generate-key",
            UID, "ed25519", "sign", "1d")
        primary, = fingerprints(home, "--list-keys")
        path = self.root / "expired.gpg"
        path.write_bytes(gpg(home, "--export", primary))
        with tempfile.TemporaryDirectory() as isolated, self.assertRaisesRegex(SealtextError, "usable"):
            PinnedSigner.load(path, primary, None).validate("gpg", isolated, primary[-16:])

    def test_mixed_secret_compression_trust_and_bad_pins(self):
        for suffix in (self.wrong, b"\xc5\x00", b"\xc7\x00", b"\xc8\x00", b"\xcc\x01\x06"):
            with self.assertRaises(SealtextError):
                public_packets(self.public + suffix)
        with self.assertRaises(SealtextError):
            public_packets(self.path.read_bytes() * 2)
        for primary, digest in ((UID, None), (self.signing[-16:], None), (self.primary, "0"*64)):
            with self.assertRaises(SealtextError):
                PinnedSigner.load(self.path, primary, digest)

    def test_cli_no_release_and_context_guard(self):
        result = self.cli("open", "--stdout")
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn(b"unverified", result.stderr)
        self.assertIn(b"advisory", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(BODY, result.stderr)
        self.assertNotIn(b"signed-context", result.stderr)
        marker = self.root / "executed"
        result = self.cli("use", "--", sys.executable, "-c",
                          f"from pathlib import Path; Path({str(marker)!r}).touch()")
        self.assertEqual(result.returncode, 7)
        self.assertFalse(marker.exists())
        self.assertEqual(result.stdout, b"")
        pins = ["--expect-issuer", self.primary, "--signer-registry", str(self.root),
                "--certificate-sha256", self.digest]
        for extra in (["--expect-target", "wrong"], ["--expect-kind", "wrong"]):
            result = self.cli("open", "--stdout", *pins, *extra)
            self.assertEqual(result.returncode, 5, result.stderr)
            self.assertEqual(result.stdout, b"")
        self.assertEqual(self.cli("open", "--stdout", *pins, "--expect-target",
                                  "signed-context").stdout, BODY)
        self.assertEqual(gpg(self.receiver, "--export"), self.wrong)

    def test_explicit_import(self):
        # Restore the recipient-only public keyring for independent test ordering.
        config = self.receiver / "gpg.conf"
        config.write_text("# existing local configuration\n")
        self.addCleanup(config.unlink)

        def custody():
            keys = self.receiver / "private-keys-v1.d"
            return (config.read_bytes(), config.stat().st_mtime_ns,
                    sorted((p.name, p.stat().st_mtime_ns) for p in keys.iterdir()),
                    sorted((p.name, p.stat().st_ino) for p in self.receiver.glob("S.gpg-agent*")),
                    tuple(line for line in gpg(self.receiver, "--export-ownertrust").splitlines()
                          if not line.startswith(b"#")),
                    fingerprints(self.receiver, "--list-secret-keys"))
        before = custody()
        refused = self.cli("inspect", "--expect-issuer", self.primary, "--signer-certificate",
                           str(self.path), "--import-signer")
        self.assertEqual(refused.returncode, 5)
        self.assertEqual(gpg(self.receiver, "--export"), self.wrong)
        result = self.cli("inspect", "--expect-issuer", self.primary, "--signer-certificate",
                          str(self.path), "--certificate-sha256", self.digest, "--import-signer")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.addCleanup(gpg, self.receiver, "--delete-key", self.primary)
        self.assertIn(self.digest.encode(), result.stderr)
        self.assertIn(str(self.path).encode(), result.stderr)
        self.assertNotIn(BODY, result.stdout)
        self.assertEqual(json.loads(result.stdout)["verified_signing_key_fingerprint"], self.signing)
        self.assertEqual(custody(), before)
        self.assertEqual(self.cli("open", "--stdout").stdout, BODY)

    def test_published_certificate(self):
        path = ROOT / "certificates/saya-sealtext-v1.asc"
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         "fe0306684e9a6f38c4bc4836bd9b92ade1fcd9f55f8bd2ffa43f3f1a273b89bf")
        public_packets(path.read_bytes())
        self.assertEqual(fingerprints(self.receiver, "--show-keys", str(path)), [
            "E66CD08EA61F73208C8AE264C4627D0D75B55539",
            "105CFA4064902D13095BAFF2DD5BB558B4F03A34",
            "A69A5B4A5C832A1BF923BCE4F0FBFDA9A95BCA5F",
        ])
