from __future__ import annotations

import os
import unittest

from sealtext.core import (
    FormatError,
    build_headers,
    canonical_prefix,
    check_expectations,
    normalize_fingerprint,
    parse_payload_fd,
)

FPR_A = "A" * 40
FPR_B = "B" * 40


@unittest.skipUnless(hasattr(os, "memfd_create"), "requires Linux memfd_create")
class CoreTests(unittest.TestCase):
    def payload_fd(self, payload: bytes) -> int:
        fd = os.memfd_create("sealtext-test")
        os.write(fd, payload)
        os.lseek(fd, 0, os.SEEK_SET)
        self.addCleanup(os.close, fd)
        return fd

    def test_normalizes_grouped_fingerprint(self) -> None:
        grouped = "AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA"
        self.assertEqual(normalize_fingerprint(grouped), FPR_A)

    def test_build_and_parse_canonical_payload(self) -> None:
        headers = build_headers(
            issuer_fingerprint=FPR_A,
            recipient_fingerprints=[FPR_B, FPR_A, FPR_B],
            kind="note",
            target="origin:https://example.invalid",
            object_id="urn:uuid:00000000-0000-4000-8000-000000000001",
            version=3,
            created_at=1_800_000_000,
        )
        body = "hello, 世界".encode()
        parsed = parse_payload_fd(self.payload_fd(canonical_prefix(headers) + body))
        self.assertEqual(parsed.headers["recipient-fingerprints"], f"{FPR_A},{FPR_B}")
        self.assertEqual(parsed.body_length, len(body))
        self.assertEqual(
            parsed.body_sha256,
            "c88252170e412e23540b947985ba0d7e37043f3be426a819b96f8d77b53c60de",
        )

    def test_rejects_noncanonical_header_order(self) -> None:
        payload = (
            b"sealtext/1\n"
            b"version: 1\n"
            b"content-type: text/plain; charset=utf-8\n\nhello"
        )
        with self.assertRaisesRegex(FormatError, "sorted lexicographically"):
            parse_payload_fd(self.payload_fd(payload))

    def test_rejects_non_utf8_body(self) -> None:
        headers = build_headers(
            issuer_fingerprint=FPR_A,
            recipient_fingerprints=[FPR_B],
            object_id="urn:uuid:00000000-0000-4000-8000-000000000002",
            created_at=1_800_000_000,
        )
        with self.assertRaisesRegex(FormatError, "valid UTF-8"):
            parse_payload_fd(self.payload_fd(canonical_prefix(headers) + b"\xff"))

    def test_expectation_guard(self) -> None:
        headers = build_headers(
            issuer_fingerprint=FPR_A,
            recipient_fingerprints=[FPR_B],
            kind="credential",
            target="origin:https://example.invalid",
            object_id="urn:uuid:00000000-0000-4000-8000-000000000003",
            created_at=1_800_000_000,
        )
        parsed = parse_payload_fd(self.payload_fd(canonical_prefix(headers) + b"x"))
        check_expectations(
            parsed,
            expected_kind="credential",
            expected_target="origin:https://example.invalid",
            expected_issuer=FPR_A,
        )
        with self.assertRaisesRegex(Exception, "expected target"):
            check_expectations(parsed, expected_target="origin:https://other.invalid")


if __name__ == "__main__":
    unittest.main()
