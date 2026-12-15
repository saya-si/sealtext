from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from sealtext.core import FormatError, PlatformError
from sealtext.keyring import list_certificates, parse_colon_listing
from sealtext.recognition import recognize_envelope

ROOT = Path(__file__).resolve().parents[1]
PRIMARY = "0123456789ABCDEF0123456789ABCDEF01234567"
ENC_FPR = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
ENC_ID = ENC_FPR[-16:]
OTHER_ID = "A1A2A3A4A5A6A7A8"


def armor(*recipient_ids: str) -> bytes:
    packets = bytearray()
    for key_id in recipient_ids:
        packets += b"\x84\x0b\x03" + bytes.fromhex(key_id) + b"\x12\x00"
    packets += b"\xd2\x01\x01"  # Tag 18, one-byte body, SEIPD version 1.
    encoded = base64.b64encode(bytes(packets))
    return b"-----BEGIN PGP MESSAGE-----\n\n" + encoded + b"\n-----END PGP MESSAGE-----\n"


def secret_listing(*, expiry: str = "", validity: str = "-") -> str:
    return "\n".join(
        [
            f"sec:{validity}:255:22:{PRIMARY[-16:]}:1700000000:{expiry}::-:::cESC:::#::ed25519:::0:",
            f"fpr:::::::::{PRIMARY}:",
            r"uid:-::::1700000000::HASH::Mindey\x20Example\x20\x3cmindey@example.invalid\x3e::::::::::0:",
            f"ssb:{validity}:255:18:{ENC_ID}:1700000000:{expiry}:::::e:::+::cv25519::",
            f"fpr:::::::::{ENC_FPR}:",
            "",
        ]
    )


class KeyringTests(unittest.TestCase):
    def test_secret_stub_primary_and_usable_encryption_subkey(self) -> None:
        (certificate,) = parse_colon_listing(secret_listing())
        self.assertEqual(certificate.primary_fingerprint, PRIMARY)
        self.assertEqual(certificate.label, "Mindey Example <mindey@example.invalid>")
        self.assertFalse(certificate.primary.secret_available)
        (key,) = certificate.usable_secret_encryption_keys(when=1800000000)
        self.assertEqual((key.fingerprint, key.key_id), (ENC_FPR, ENC_ID))

    def test_expired_revoked_and_offline_keys_are_not_usable(self) -> None:
        for listing in (
            secret_listing(expiry="1750000000"),
            secret_listing(validity="r"),
            secret_listing().replace("e:::+::cv25519", "e:::#::cv25519"),
        ):
            with self.subTest(listing=listing):
                (certificate,) = parse_colon_listing(listing)
                self.assertEqual(certificate.usable_secret_encryption_keys(when=1800000000), ())

    def test_malformed_fingerprint_fails_closed(self) -> None:
        with self.assertRaises(PlatformError):
            parse_colon_listing(secret_listing().replace(ENC_FPR, "BAD"))


class RecognitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.certificate = parse_colon_listing(secret_listing())[0]

    def test_visible_local_recipient_is_matched_without_decrypting(self) -> None:
        data = armor(OTHER_ID, ENC_ID)
        result = recognize_envelope(data, (self.certificate,))
        self.assertEqual(result.format, "sealtext/1-envelope")
        self.assertEqual(result.outer_encryption_profile, "seipd-v1-mdc")
        self.assertEqual(result.recipient_key_ids, (OTHER_ID, ENC_ID))
        self.assertEqual(result.hidden_recipient_count, 0)
        self.assertEqual(result.ciphertext_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.local_matches[0].primary_fingerprint, PRIMARY)
        self.assertTrue(result.metadata()["local_recipient"])

    def test_hidden_recipient_remains_indeterminate(self) -> None:
        result = recognize_envelope(armor("0000000000000000"), (self.certificate,))
        self.assertEqual(result.hidden_recipient_count, 1)
        self.assertEqual(result.local_matches, ())
        self.assertFalse(result.metadata()["local_recipient"])

    def test_non_recipient_is_recognized_but_not_claimed(self) -> None:
        result = recognize_envelope(armor(OTHER_ID), (self.certificate,))
        self.assertEqual(result.local_matches, ())
        self.assertEqual(result.hidden_recipient_count, 0)

    def test_trailing_carrier_text_is_rejected(self) -> None:
        with self.assertRaises(FormatError):
            recognize_envelope(armor(ENC_ID) + b"carrier suffix", (self.certificate,))

    def test_cli_without_local_keys_reports_only_envelope(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "sealtext", "recognize", "--compact", "--without-local-keys"],
            input=armor(ENC_ID),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PYTHONPATH": str(ROOT / "src")},
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        metadata = json.loads(result.stdout)
        self.assertEqual(metadata["recipient_key_ids"], [ENC_ID])
        self.assertFalse(metadata["local_recipient"])
        self.assertNotIn("plaintext", metadata)


if __name__ == "__main__":
    unittest.main()
