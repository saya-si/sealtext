from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sealtext.keyring import Identity, KeyringError, list_identities


PRIMARY = "A" * 40
SUB = "B" * 40


def key(
    fingerprint=PRIMARY, *, kind="pub", algo="1", validity="u", caps="escESC",
    secret="+", expires="",
) -> bytes:
    return (
        f"{kind}:{validity}:2048:{algo}:{fingerprint[-16:]}:1700000000:{expires}:::::{caps}:::{secret}::::\n"
        f"fpr:::::::::{fingerprint}:\n"
    ).encode()


class KeyringTests(unittest.TestCase):
    def listing(self, data: bytes):
        with patch("sealtext.keyring.subprocess.run") as run:
            run.return_value.stdout = data
            return list_identities()

    def test_uid_is_a_single_line_label_only(self):
        uid = (
            b"uid:r::::::::Revoked:\n"
            b"uid:u::::::::Zo\\xc3\\xab\\x3a\\nTest\\t\\x5cname\\x00"
            + "\u202e<zoe@example.invalid>\u2028".encode()
            + b":\nuid:u::::::::Alias:\n"
        )
        entries = (
            Identity(PRIMARY, r"Zoë: Test \name <zoe@example.invalid>"),
            Identity(SUB, r"Zoë: Test \name <zoe@example.invalid>"),
        )
        self.assertEqual(self.listing(key() + uid + key(SUB) + uid), (entries, entries))

    def test_usable_key_required_beyond_summary_flags(self):
        cert = key(caps="cESC", secret="#")
        for kwargs in (
            {"caps": "sa", "algo": "17"}, {"caps": "e", "algo": "16"},
            {"caps": "s", "secret": ""}, {"caps": "s", "secret": "#"},
            {"caps": "s", "secret": "D27600012401"}, {"caps": "esD"},
            {"caps": "a"}, {"caps": "es", "expires": "1700000001"},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.listing(cert + key(SUB, kind="sub", **kwargs)), ((), ()))
        self.assertEqual(self.listing(key(caps="es")), ((), ()))
        self.assertEqual(self.listing(key("C" * 64)), ((), ()))

    def test_invalid_primary_or_subkey(self):
        for validity in ("r", "e", "d", "i", "n"):
            with self.subTest(validity=validity):
                sub = key(SUB, kind="sub", caps="es")
                self.assertEqual(self.listing(key(validity=validity) + sub), ((), ()))
                bad_sub = key(SUB, kind="sub", caps="es", validity=validity)
                self.assertEqual(self.listing(key(caps="cESC") + bad_sub), ((), ()))

    def test_malformed_listing_cannot_return_partial_results(self):
        for data in (
            b"garbage", b"pub:u:\n", b"fpr:::::::::BAD:\n", key(SUB, kind="sub").split(b"fpr")[0],
            key("C" * 16), key("?" * 40), key(SUB, expires="oops"),
            key(SUB).replace(b"B" * 40, b"C" * 40), key(),
        ):
            with self.subTest(data=data), self.assertRaises(KeyringError):
                self.listing(key() + data)

    @patch.dict(os.environ, SEALTEXT_GPG="/fake/gpg")
    def test_listing_failure_is_generic_and_offline(self):
        for failure in (
            FileNotFoundError(), subprocess.TimeoutExpired("gpg", 15),
            subprocess.CalledProcessError(1, "gpg", stderr=b"private diagnostics"),
        ):
            with patch("sealtext.keyring.subprocess.run", side_effect=failure) as run:
                with self.assertRaises(KeyringError) as error:
                    list_identities(gnupghome=Path("/fake/home"))
                self.assertNotIn("private diagnostics", str(error.exception))
                args = run.call_args.args[0]
                self.assertEqual(args[0], "/fake/gpg")
                self.assertIn("--no-options", args)
                self.assertIn("--no-auto-key-retrieve", args)
                self.assertEqual(args[args.index("--auto-key-locate") + 1], "clear")
                self.assertEqual(args[args.index("--homedir") + 1], "/fake/home")
                self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)


@unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
class DisposableKeyringTests(unittest.TestCase):
    def gpg(self, home: Path, *args: str, data: bytes = b"") -> bytes:
        return subprocess.run(
            ["gpg", "--no-options", "--homedir", str(home), "--batch", "--yes",
             "--pinentry-mode", "loopback", "--passphrase", "", *args],
            input=data, capture_output=True, check=True,
        ).stdout

    def test_multiple_uids_public_only_and_secret_subkeys(self):
        with tempfile.TemporaryDirectory() as root:
            home, other = Path(root) / "source", Path(root) / "other"
            home.mkdir(mode=0o700)
            other.mkdir(mode=0o700)
            uid = "Alice: Test <alice@example.invalid>"
            alias = "Alias <alias@example.invalid>"
            self.gpg(home, "--quick-generate-key", uid, "ed25519", "cert", "0")
            listing = self.gpg(home, "--with-colons", "--list-keys")
            fpr = next(line.split(b":")[9].decode() for line in listing.splitlines()
                       if line.startswith(b"fpr:"))
            self.gpg(home, "--quick-add-uid", fpr, alias)
            self.gpg(home, "--quick-add-key", fpr, "ed25519", "sign", "0")
            self.gpg(home, "--quick-add-key", fpr, "cv25519", "encr", "0")
            self.gpg(other, "--import", data=self.gpg(home, "--export", fpr))
            recipients, signers = list_identities(gnupghome=other)
            self.assertEqual([r.fingerprint for r in recipients], [fpr])
            self.assertIn(recipients[0].label, (uid, alias))
            self.assertEqual(signers, ())

            self.gpg(other, "--import", data=self.gpg(home, "--export-secret-subkeys", fpr))
            with patch.dict(os.environ, GNUPGHOME=str(other)):
                self.assertEqual(list_identities(), (recipients, recipients))
                self.gpg(other, "--command-fd", "0", "--edit-key", fpr, data=b"disable\nsave\n")
                self.assertEqual(list_identities(), ((), ()))

    def test_expired_and_revoked_certificates(self):
        with tempfile.TemporaryDirectory() as root:
            home = Path(root)
            self.gpg(home, "--faked-system-time", "20200101T000000", "--quick-generate-key",
                     "Expired <expired@example.invalid>", "future-default", "default", "1d")
            self.assertEqual(list_identities(gnupghome=home), ((), ()))
            revocations = home / "openpgp-revocs.d"
            existing = set(revocations.glob("*.rev"))
            self.gpg(home, "--quick-generate-key", "Revoked <revoked@example.invalid>",
                     "future-default", "default", "0")
            revocation, = set(revocations.glob("*.rev")) - existing
            recipients, signers = list_identities(gnupghome=home)
            self.assertEqual([s.fingerprint for s in signers], [revocation.stem])
            self.assertEqual(recipients, signers)
            data = revocation.read_bytes()
            self.gpg(home, "--import", data=data[data.index(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):])
            self.assertEqual(list_identities(gnupghome=home), ((), ()))
