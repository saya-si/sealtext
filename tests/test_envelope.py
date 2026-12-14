from __future__ import annotations

import hashlib
import unittest
from io import BytesIO

from sealtext.core import FormatError
from sealtext.envelope import (
    check_signed_message,
    encrypted_envelope,
    encrypted_recipients,
    read_armor,
)
from sealtext.recipients import Certificate, compare_recipients

ARMOR = b"-----BEGIN PGP MESSAGE-----\nComment: test\n\nMTIzNDU2Nzg5\n-----END PGP MESSAGE-----\n"


class EnvelopeTests(unittest.TestCase):
    def test_unpadded_base64_with_and_without_crc(self) -> None:
        # RFC 4880 CRC-24 of "123456789" is 0x21cf02, Base64 Ic8C.
        for armor in (ARMOR, ARMOR.replace(b"-----END", b"=Ic8C\n-----END").replace(b"\n", b"\r\n")):
            with self.subTest(armor=armor):
                packets = BytesIO()
                self.assertEqual(read_armor(BytesIO(armor), packets), hashlib.sha256(armor).hexdigest())
                self.assertEqual(packets.read(), b"123456789")

    def test_invalid_armor(self) -> None:
        for armor in (
            ARMOR.replace(b"-----END", b"=AAAA\n-----END"),
            ARMOR.replace(b"MTIzNDU2Nzg5", b"Yf=="),  # Nonzero unused bits.
            ARMOR.replace(b"MTIzNDU2Nzg5", b"YQ==\nYQ=="),
            ARMOR.replace(b"Comment: test", b"\xff"),
            ARMOR.replace(b"\n\n", b"\n"),
            b" " + ARMOR,
            ARMOR + b"\n",
        ):
            with self.subTest(armor=armor), self.assertRaises(FormatError):
                read_armor(BytesIO(armor), BytesIO())

    def test_packet_boundaries(self) -> None:
        # Minimal framing only. The cryptographic checks run in the GnuPG tests.
        recipient = b"\x84\x0b\x03" + bytes.fromhex("0123456789ABCDEF") + b"\x12\x00"

        # The smallest RFC-valid partial chunk is one byte. The fixed prefix may
        # span several chunks; accepting partial lengths must not assume 512 bytes.
        mdc = recipient + b"\xd2\xe0\x01\x00"
        parsed = encrypted_envelope(BytesIO(mdc))
        self.assertEqual(parsed.recipient_key_ids, ("0123456789ABCDEF",))
        self.assertEqual(parsed.profile, "seipd-v1-mdc")

        aead = recipient + b"\xd4\xe0\x01\xe0\x09\xe0\x02\xe0\x10\x00"
        parsed = encrypted_envelope(BytesIO(aead))
        self.assertEqual(parsed.profile, "aead-v1-ocb")
        self.assertEqual((parsed.cipher_algorithm, parsed.aead_algorithm), (9, 2))
        self.assertEqual(encrypted_recipients(BytesIO(aead)), ("0123456789ABCDEF",))

        for bad in (
            mdc[len(recipient):], recipient, mdc[:-1], mdc + mdc[len(recipient):],
            mdc + recipient,
            recipient + b"\xd2\x01\x02",  # Unsupported SEIPD version.
            recipient + b"\xd4\x04\x02\x09\x02\x10",  # Unsupported AEAD version.
            recipient + b"\xd4\x04\x01\x02\x02\x10",  # Unsupported cipher.
            recipient + b"\xd4\x04\x01\x09\x03\x10",  # Unsupported AEAD mode.
            recipient + b"\xd4\x04\x01\x09\x02\x39",  # Invalid chunk exponent.
            recipient + b"\xd2\xff\xff\xff\xff\xff",  # Truncated four-octet length.
            b"\x87" + mdc,  # Indeterminate length.
            b"\xc1\xe0\x03\x00" + mdc,  # Partial length on a fixed-size PKESK.
        ):
            with self.subTest(data=bad.hex()), self.assertRaises(FormatError):
                encrypted_envelope(BytesIO(bad))

    def test_signature_profile(self) -> None:
        one_pass = b"\x90\x0d\x03\x00\x08\x16" + bytes(8) + b"\x01"
        literal = b"\xcb\x06b" + bytes(5)
        signature = b"\x88\x04\x04\x00\x16\x08"
        for bad in (
            one_pass + literal + signature[:-1] + b"\x0a",  # Mismatched hashes.
            (one_pass + literal + signature).replace(b"\x08", b"\x02"),  # SHA-1.
            one_pass + literal + literal + signature,
            one_pass + literal + signature + signature,
        ):
            with self.subTest(packets=bad), self.assertRaises(FormatError):
                check_signed_message(BytesIO(bad))


class RecipientComparisonTests(unittest.TestCase):
    def test_unresolved_and_ambiguous_mappings(self) -> None:
        a, b = "A" * 40, "B" * 40
        key_id, other = "1" * 16, "2" * 16
        cert = Certificate(encryption_ids={key_id})
        result = compare_recipients([a, b], (key_id, other), {a: cert})
        self.assertEqual(result["status"], "indeterminate")
        self.assertEqual(result["unmatched_visible_key_ids"], [other])
        self.assertEqual(result["unresolved_recipient_fingerprints"], [b])

        result = compare_recipients([a, b], (key_id,), {a: cert, b: cert})
        self.assertEqual(result["status"], "indeterminate")
        self.assertEqual(result["ambiguous_key_ids"], [key_id])

    def test_visible_extra_id_is_reported_even_with_hidden_recipient(self) -> None:
        primary, key_id, extra = "A" * 40, "1" * 16, "2" * 16
        local = {primary: Certificate(encryption_ids={key_id})}
        result = compare_recipients([primary], (key_id, extra, "0" * 16), local)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["hidden_recipient_count"], 1)
        self.assertEqual(result["unmatched_visible_key_ids"], [extra])
