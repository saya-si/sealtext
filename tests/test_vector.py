from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path

from sealtext.core import FormatError, ParsedPayload, canonical_prefix, parse_payload_fd

VECTORS = Path(__file__).resolve().parents[1] / "vectors"
VALID = json.loads((VECTORS / "v1-valid.json").read_text(encoding="utf-8"))


def parse(payload: bytes) -> ParsedPayload:
    fd = os.memfd_create("sealtext-vector")
    try:
        os.write(fd, payload)
        return parse_payload_fd(fd)
    finally:
        os.close(fd)


@unittest.skipUnless(hasattr(os, "memfd_create"), "requires Linux memfd_create")
class VectorTests(unittest.TestCase):
    def test_canonical_bytes(self) -> None:
        for name, case in VALID.items():
            with self.subTest(name=name):
                path = VECTORS / name
                payload = path.read_bytes()
                checksum = path.with_suffix(".sha256").read_text().split()
                self.assertEqual(checksum, [hashlib.sha256(payload).hexdigest(), name])
                body = case["body"].encode("utf-8")
                unsorted = dict(reversed(case["headers"].items()))
                self.assertEqual(canonical_prefix(unsorted) + body, payload)

                parsed = parse(payload)
                self.assertEqual(parsed.headers, case["headers"])
                self.assertEqual(payload[parsed.body_offset:], body)
                self.assertEqual(parsed.body_length, len(body))
                self.assertEqual(parsed.body_sha256, hashlib.sha256(body).hexdigest())

    def test_invalid_mutations(self) -> None:
        base = (VECTORS / "v1-basic.payload").read_bytes()
        mutations = json.loads((VECTORS / "v1-invalid.json").read_text(encoding="utf-8"))
        for reason, (old, new) in mutations.items():
            with self.subTest(reason=reason):
                self.assertEqual(base.count(old.encode()), 1)
                with self.assertRaises(FormatError):
                    parse(base.replace(old.encode(), new.encode()))

    def test_utf8_boundaries(self) -> None:
        base = (VECTORS / "v1-empty.payload").read_bytes()
        self.assertEqual(parse(base + b"\x00").body_length, 1)
        for payload in (base.replace(b"unspecified", b"\xff"), base + b"\xe2\x82"):
            with self.subTest(payload=payload), self.assertRaises(FormatError):
                parse(payload)

    def test_header_limits(self) -> None:
        base = VALID["v1-empty.payload"]["headers"]
        for name, value in (
            ("x-" + "a" * 61, "v"),
            ("kind", "a" * 64),
            ("target", "é" * 8192),
            ("created-at", "1" * 16384),
            ("version", "1" * 16384),
        ):
            with self.subTest(name=name):
                headers = base | {name: value}
                prefix = canonical_prefix(headers)
                self.assertEqual(parse(prefix).headers, headers)
                if name.startswith("x-"):
                    long_name, long_value = name + "a", value
                else:
                    long_name, long_value = name, value + "1"
                with self.assertRaises(FormatError):
                    canonical_prefix(base | {long_name: long_value})
                field = f"{name}: {value}".encode()
                too_long = f"{long_name}: {long_value}".encode()
                with self.assertRaises(FormatError):
                    parse(prefix.replace(field, too_long))

    def test_header_block_limit(self) -> None:
        headers = VALID["v1-empty.payload"]["headers"] | dict.fromkeys(
            ("x-a", "x-b", "x-c"), "x" * 16384
        )
        headers["x-d"] = "x" * (65536 - len(canonical_prefix(headers)) - len(b"x-d: \n"))
        prefix = canonical_prefix(headers)
        self.assertEqual(len(prefix), 65536)
        self.assertEqual(parse(prefix + b"body").headers, headers)
        with self.assertRaises(FormatError):
            parse(prefix[:-2] + b"x\n\n")
        with self.assertRaises(FormatError):
            canonical_prefix(headers | {"x-d": headers["x-d"] + "x"})


if __name__ == "__main__":
    unittest.main()
