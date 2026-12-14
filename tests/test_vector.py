from __future__ import annotations

import hashlib
import os
import unittest
from pathlib import Path

from sealtext.core import parse_payload_fd

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(hasattr(os, "memfd_create"), "requires Linux memfd_create")
class VectorTests(unittest.TestCase):
    def test_v1_basic_vector(self) -> None:
        payload = (ROOT / "vectors" / "v1-basic.payload").read_bytes()
        expected = (ROOT / "vectors" / "v1-basic.sha256").read_text().split()[0]
        self.assertEqual(hashlib.sha256(payload).hexdigest(), expected)

        fd = os.memfd_create("sealtext-vector")
        try:
            os.write(fd, payload)
            parsed = parse_payload_fd(fd)
        finally:
            os.close(fd)

        self.assertEqual(parsed.headers["kind"], "note")
        self.assertEqual(parsed.headers["target"], "project:sealtext-vector")
        self.assertEqual(parsed.body_length, len(b"hello, sealtext\n"))


if __name__ == "__main__":
    unittest.main()
