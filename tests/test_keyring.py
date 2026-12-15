from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sealtext.keyring import (
    Identity,
    KeyringError,
    list_certificates,
    list_identities,
    parse_colon_listing,
    recipient_identities,
    signer_identities,
)

PRIMARY = "A" * 40
SIGN = "B" * 40
ENCRYPT = "C" * 40


def key(
    fingerprint: str = PRIMARY,
    *,
    kind: str = "pub",
    algo: str = "22",
    validity: str = "u",
    caps: str = "cESC",
    secret: str = "#",
    expires: str = "",
    key_id: str | None = None,
) -> bytes:
    identifier = key_id or fingerprint[-16:]
    return (
        f"{kind}:{validity}:255:{algo}:{identifier}:1700000000:{expires}:::::{caps}:::{secret}::::\n"
        f"fpr:::::::::{fingerprint}:\n"
    ).encode()


def certificate(
    *,
    primary_validity: str = "u",
    uid: bytes = b"uid:u::::::::Alice\\x20Example\\x20\\x3calice@example.invalid\\x3e:\n",
    sign_secret: str = "+",
    encrypt_secret: str = "+",
    sign_validity: str = "u",
    encrypt_validity: str = "u",
    sign_expires: str = "",
    encrypt_expires: str = "",
) -> bytes:
    return b"".join(
        [
            key(validity=primary_validity),
            uid,
            key(
                SIGN,
                kind="sub",
                algo="22",
                caps="s",
                secret=sign_secret,
                validity=sign_validity,
                expires=sign_expires,
            ),
            key(
                ENCRYPT,
                kind="sub",
                algo="18",
                caps="e",
                secret=encrypt_secret,
                validity=encrypt_validity,
                expires=encrypt_expires,
            ),
        ]
    )


class KeyringModelTests(unittest.TestCase):
    def test_stub_primary_and_distinct_operational_subkeys(self) -> None:
        (cert,) = parse_colon_listing(certificate(), when=1800000000)
        self.assertEqual(cert.primary_fingerprint, PRIMARY)
        self.assertEqual(cert.label, "Alice Example <alice@example.invalid>")
        self.assertEqual(cert.primary.secret_state, "stub")
        self.assertFalse(cert.primary.secret_available)

        (signing,) = cert.usable_secret_signing_keys(when=1800000000)
        (encryption,) = cert.usable_secret_encryption_keys(when=1800000000)
        self.assertEqual((signing.fingerprint, signing.secret_state), (SIGN, "local"))
        self.assertEqual((encryption.fingerprint, encryption.key_id), (ENCRYPT, ENCRYPT[-16:]))

    def test_public_recipient_and_secret_signer_projections_are_distinct(self) -> None:
        (public_only,) = parse_colon_listing(
            certificate(sign_secret="", encrypt_secret=""), when=1800000000
        )
        self.assertEqual(
            recipient_identities((public_only,), when=1800000000),
            (Identity(PRIMARY, "Alice Example <alice@example.invalid>"),),
        )
        self.assertEqual(signer_identities((public_only,), when=1800000000), ())

        (with_signer,) = parse_colon_listing(certificate(), when=1800000000)
        self.assertEqual(
            signer_identities((with_signer,), when=1800000000),
            (Identity(PRIMARY, "Alice Example <alice@example.invalid>", "local"),),
        )

    def test_token_serial_is_configured_secret_not_on_disk_secret(self) -> None:
        (cert,) = parse_colon_listing(
            certificate(sign_secret="D27600012401000000000000", encrypt_secret="SERIAL-42"),
            when=1800000000,
        )
        signing = cert.usable_secret_signing_keys(when=1800000000)[0]
        encryption = cert.usable_secret_encryption_keys(when=1800000000)[0]
        self.assertEqual((signing.secret_state, encryption.secret_state), ("token", "token"))
        self.assertTrue(signing.secret_available)
        self.assertEqual(signer_identities((cert,), when=1800000000)[0].secret_state, "token")

    def test_uid_is_unescaped_sanitized_deduplicated_and_never_authority(self) -> None:
        uid = (
            b"uid:r::::::::Revoked:\n"
            b"uid:u::::::::Zo\\xc3\\xab\\x3a\\nTest\\t\\x5cname\\x00"
            + "\u202e<zoe@example.invalid>\u2028".encode()
            + b":\nuid:u::::::::Alias:\nuid:u::::::::Alias:\n"
        )
        (cert,) = parse_colon_listing(certificate(uid=uid), when=1800000000)
        self.assertEqual(
            cert.uids,
            (r"Zoë: Test \name <zoe@example.invalid>", "Alias"),
        )
        self.assertEqual(recipient_identities((cert,), when=1800000000)[0].fingerprint, PRIMARY)

    def test_expired_revoked_disabled_and_unsupported_keys_are_filtered(self) -> None:
        for data in (
            certificate(primary_validity="r"),
            certificate(sign_validity="e", encrypt_validity="e"),
            certificate(sign_expires="1700000001", encrypt_expires="1700000001"),
            certificate().replace(b"cESC", b"cESCD", 1),
        ):
            with self.subTest(data=data[:80]):
                (cert,) = parse_colon_listing(data, when=1800000000)
                self.assertEqual(cert.usable_secret_signing_keys(when=1800000000), ())
                self.assertEqual(cert.usable_secret_encryption_keys(when=1800000000), ())

        (disabled_signer,) = parse_colon_listing(
            certificate().replace(b":s:::+", b":sD:::+"),
            when=1800000000,
        )
        self.assertEqual(disabled_signer.usable_secret_signing_keys(when=1800000000), ())
        self.assertTrue(disabled_signer.usable_secret_encryption_keys(when=1800000000))

        (disabled_encrypter,) = parse_colon_listing(
            certificate().replace(b":e:::+", b":eD:::+"),
            when=1800000000,
        )
        self.assertTrue(disabled_encrypter.usable_secret_signing_keys(when=1800000000))
        self.assertEqual(disabled_encrypter.usable_secret_encryption_keys(when=1800000000), ())

        (unsupported_signer,) = parse_colon_listing(
            certificate().replace(
                b":22:" + SIGN[-16:].encode(), b":17:" + SIGN[-16:].encode()
            ),
            when=1800000000,
        )
        self.assertEqual(
            unsupported_signer.usable_secret_signing_keys(when=1800000000), ()
        )
        self.assertTrue(
            unsupported_signer.usable_secret_encryption_keys(when=1800000000)
        )

        (unsupported_encrypter,) = parse_colon_listing(
            certificate().replace(
                b":18:" + ENCRYPT[-16:].encode(), b":16:" + ENCRYPT[-16:].encode()
            ),
            when=1800000000,
        )
        self.assertTrue(
            unsupported_encrypter.usable_secret_signing_keys(when=1800000000)
        )
        self.assertEqual(
            unsupported_encrypter.usable_secret_encryption_keys(when=1800000000), ()
        )

    def test_v5_fingerprint_uses_prefix_key_id_but_is_not_selectable(self) -> None:
        v5 = "0123456789ABCDEF" + "A" * 48
        data = key(v5, caps="e", secret="+", key_id=v5[:16])
        (cert,) = parse_colon_listing(data, when=1800000000)
        self.assertEqual(cert.primary_fingerprint, v5)
        self.assertEqual(cert.primary.key_id, v5[:16])
        self.assertFalse(cert.primary.is_v4)
        self.assertEqual(recipient_identities((cert,), when=1800000000), ())
        self.assertEqual(signer_identities((cert,), when=1800000000), ())

        with self.assertRaises(KeyringError):
            parse_colon_listing(
                key(v5, caps="e", secret="+", key_id=v5[-16:]),
                when=1800000000,
            )

    def test_malformed_listing_fails_closed_without_partial_results(self) -> None:
        malformed = (
            b"garbage",
            b"pub:u:\n",
            b"fpr:::::::::BAD:\n",
            key(SIGN, kind="sub").split(b"fpr")[0],
            key("C" * 16),
            key("?" * 40),
            key(ENCRYPT, expires="oops"),
            key(ENCRYPT).replace(b"C" * 40, b"D" * 40),
            certificate() + key(PRIMARY),
            certificate() + key(ENCRYPT, kind="sub", algo="18", caps="e", secret="+"),
            certificate(sign_secret="token with space"),
            certificate(uid=b"uid:u::::::::Bad\\qEscape:\n"),
        )
        for data in malformed:
            with self.subTest(data=data[:60]), self.assertRaises(KeyringError):
                parse_colon_listing(data, when=1800000000)

    def test_ui_order_is_stable_by_label_then_fingerprint(self) -> None:
        second_primary = "D" * 40
        second_sign = "E" * 40
        second_encrypt = "F" * 40
        second = (
            key(second_primary)
            + b"uid:u::::::::Beta:\n"
            + key(second_sign, kind="sub", caps="s", secret="+")
            + key(second_encrypt, kind="sub", algo="18", caps="e", secret="+")
        )
        first = certificate(uid=b"uid:u::::::::alpha:\n")
        certs = parse_colon_listing(second + first, when=1800000000)
        self.assertEqual(
            [item.label for item in recipient_identities(certs, when=1800000000)],
            ["alpha", "Beta"],
        )


class KeyringCommandTests(unittest.TestCase):
    @patch.dict(os.environ, SEALTEXT_GPG="/fake/gpg")
    def test_listing_is_offline_single_snapshot_and_diagnostics_are_hidden(self) -> None:
        with patch("sealtext.keyring.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = certificate()
            certs = list_certificates(homedir=Path("/fake/home"))
            self.assertEqual(len(certs), 1)
            args = run.call_args.args[0]
            self.assertEqual(args[0], "/fake/gpg")
            self.assertIn("--no-options", args)
            self.assertIn("--no-auto-key-retrieve", args)
            self.assertEqual(args[args.index("--auto-key-locate") + 1], "clear")
            self.assertEqual(args[args.index("--homedir") + 1], "/fake/home")
            self.assertIn("--with-secret", args)
            self.assertEqual(args[-1], "--list-keys")
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)

        for failure in (
            FileNotFoundError(),
            subprocess.TimeoutExpired("gpg", 15),
        ):
            with patch("sealtext.keyring.subprocess.run", side_effect=failure):
                with self.assertRaises(KeyringError) as error:
                    list_certificates(homedir=Path("/fake/home"))
                self.assertNotIn("private", str(error.exception))

        with patch("sealtext.keyring.subprocess.run") as run:
            run.return_value.returncode = 2
            run.return_value.stdout = b""
            run.return_value.stderr = b"private diagnostics"
            with self.assertRaises(KeyringError) as error:
                list_certificates(homedir=Path("/fake/home"))
            self.assertNotIn("private diagnostics", str(error.exception))

    def test_relative_home_is_refused_before_gpg(self) -> None:
        with patch("sealtext.keyring.subprocess.run") as run:
            with self.assertRaises(KeyringError):
                list_certificates(homedir="relative/home")
            run.assert_not_called()

    def test_list_identities_uses_the_canonical_certificate_model(self) -> None:
        with patch("sealtext.keyring.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = certificate()
            recipients, signers = list_identities(gnupghome="/absolute/home")
        self.assertEqual(recipients[0].fingerprint, PRIMARY)
        self.assertEqual(signers[0].fingerprint, PRIMARY)


@unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
class DisposableKeyringTests(unittest.TestCase):
    def gpg(self, home: Path, *args: str, data: bytes = b"") -> bytes:
        return subprocess.run(
            [
                "gpg",
                "--no-options",
                "--homedir",
                str(home),
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                *args,
            ],
            input=data,
            capture_output=True,
            check=True,
        ).stdout

    def test_public_only_then_secret_subkeys(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            source, other = Path(root) / "source", Path(root) / "other"
            source.mkdir(mode=0o700)
            other.mkdir(mode=0o700)
            uid = "Alice: Test <alice@example.invalid>"
            alias = "Alias <alias@example.invalid>"
            self.gpg(source, "--quick-generate-key", uid, "ed25519", "cert", "0")
            listing = self.gpg(source, "--with-colons", "--list-keys")
            fingerprint = next(
                line.split(b":")[9].decode()
                for line in listing.splitlines()
                if line.startswith(b"fpr:")
            )
            self.gpg(source, "--quick-add-uid", fingerprint, alias)
            self.gpg(source, "--quick-add-key", fingerprint, "ed25519", "sign", "0")
            self.gpg(source, "--quick-add-key", fingerprint, "cv25519", "encr", "0")
            self.gpg(other, "--import", data=self.gpg(source, "--export", fingerprint))

            recipients, signers = list_identities(gnupghome=other)
            self.assertEqual([item.fingerprint for item in recipients], [fingerprint])
            self.assertIn(recipients[0].label, (uid, alias))
            self.assertEqual(signers, ())

            self.gpg(
                other,
                "--import",
                data=self.gpg(source, "--export-secret-subkeys", fingerprint),
            )
            recipients2, signers2 = list_identities(gnupghome=other)
            self.assertEqual(recipients2, recipients)
            self.assertEqual([item.fingerprint for item in signers2], [fingerprint])

            self.gpg(
                other,
                "--command-fd",
                "0",
                "--edit-key",
                fingerprint,
                data=b"disable\nsave\n",
            )
            self.assertEqual(list_identities(gnupghome=other), ((), ()))

    def test_expired_and_revoked_certificates(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            home = Path(root)
            self.gpg(
                home,
                "--faked-system-time",
                "20200101T000000",
                "--quick-generate-key",
                "Expired <expired@example.invalid>",
                "future-default",
                "default",
                "1d",
            )
            self.assertEqual(list_identities(gnupghome=home), ((), ()))

            revocations = home / "openpgp-revocs.d"
            existing = set(revocations.glob("*.rev"))
            self.gpg(
                home,
                "--quick-generate-key",
                "Revoked <revoked@example.invalid>",
                "future-default",
                "default",
                "0",
            )
            revocation, = set(revocations.glob("*.rev")) - existing
            recipients, signers = list_identities(gnupghome=home)
            self.assertEqual([item.fingerprint for item in signers], [revocation.stem])
            self.assertEqual(
                [item.fingerprint for item in recipients],
                [item.fingerprint for item in signers],
            )
            data = revocation.read_bytes()
            self.gpg(
                home,
                "--import",
                data=data[data.index(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):],
            )
            self.assertEqual(list_identities(gnupghome=home), ((), ()))


if __name__ == "__main__":
    unittest.main()
