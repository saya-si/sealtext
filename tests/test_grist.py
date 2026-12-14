from __future__ import annotations

import csv
import hashlib
import io
import json
import unittest
from dataclasses import replace
from itertools import product

from sealtext.grist import (
    SealedRow,
    check_witness,
    export_csv,
    export_json,
    import_csv,
    import_json,
    plan_upserts,
)

# Deliberately fake armor. The decomposed accent and trailing spaces are significant.
DUMMY = (
    "-----BEGIN PGP MESSAGE-----\n"
    'Comment: "cafe\u0301", 世界  \n\n'
    "DUMMY\n"
    "-----END PGP MESSAGE-----"
).encode("utf-8")


class GristRoundTripTests(unittest.TestCase):
    def test_exact_bytes_and_digests(self) -> None:
        # Vary each line break independently. The final newline is optional.
        lines = DUMMY.split(b"\n")
        endings = (b"\n", b"\r\n", b"\r")
        samples = [
            b"".join(line + sep for line, sep in zip(lines, breaks, strict=True))
            for breaks in product(endings, endings, endings, endings, (*endings, b""))
        ]
        rows = [
            SealedRow.from_bytes(f"urn:example:{i}", 1, data)
            for i, data in enumerate(samples)
        ]
        for export, load in ((export_json, import_json), (export_csv, import_csv)):
            with self.subTest(format=export.__name__):
                self.assertEqual(load(export([])), [])
                restored = load(export(rows))
                self.assertEqual(restored, rows)
                for row, data in zip(restored, samples, strict=True):
                    self.assertEqual(row.ciphertext_bytes(), data)
                    digest = "sha256:" + hashlib.sha256(data).hexdigest()
                    self.assertEqual(row.ciphertext_sha256, digest)

    def test_grist_fields_are_text_and_round_trip_without_record_ids(self) -> None:
        previous = "sha256:" + hashlib.sha256(DUMMY).hexdigest()
        data = DUMMY + b"\r\n"
        row = SealedRow.from_bytes("urn:example:note", 2, data, supersedes=previous)
        fields = {
            "object_id": "urn:example:note",
            "version": "2",
            "ciphertext": data.decode("utf-8"),
            "ciphertext_sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
            "supersedes": previous,
            "status": "active",
        }
        self.assertEqual(json.loads(export_json([row])), {"records": [{"fields": fields}]})
        stream = io.StringIO(export_csv([row]).decode("utf-8"), newline="")
        self.assertEqual(list(csv.DictReader(stream)), [fields])

        grist = {"records": [{"id": 42, "fields": fields}]}
        imported = import_json(json.dumps(grist).encode("utf-8"))
        self.assertEqual(import_csv(export_csv(imported)), [row])

    def test_csv_accepts_file_bom_and_reordered_text_columns(self) -> None:
        row = SealedRow.from_bytes("urn:example:csv", 9007199254740993, DUMMY + b"\r\n\r\n")
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=list(reversed(row.to_fields())))
        writer.writeheader()
        writer.writerow(row.to_fields())
        self.assertEqual(import_csv(stream.getvalue().encode("utf-8-sig")), [row])


class GristValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.row = SealedRow.from_bytes("urn:example:one", 1, DUMMY)

    def test_import_verifies_full_digest_even_for_line_ending_changes(self) -> None:
        for export, load in ((export_json, import_json), (export_csv, import_csv)):
            with self.subTest(format=export.__name__):
                original = export([self.row])
                changed = replace(self.row, ciphertext=self.row.ciphertext + "\n")
                altered = export([changed]).replace(
                    changed.ciphertext_sha256.encode(), self.row.ciphertext_sha256.encode()
                )
                for data in (
                    altered,
                    original.replace(b"DUMMY", b"OTHER"),
                    original.replace(b"sha256:", b""),
                ):
                    with self.assertRaisesRegex(ValueError, "ciphertext_sha256"):
                        load(data)

    def test_rejects_malformed_fields(self) -> None:
        fields = self.row.to_fields()
        for change in (
            {"object_id": ""},
            {"object_id": "urn:has space"},
            {"version": "0"},
            {"version": "01"},
            {"version": "+1"},
            {"version": 1},
            {"status": "trusted"},
            {"supersedes": "sha256:abc"},
            {"ciphertext": None},
            {"ciphertext": "DUMMY"},
            {"extra": "unexpected"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                SealedRow.from_fields(fields | change)
        with self.assertRaises(ValueError):
            replace(self.row, version=True)
        with self.assertRaises(ValueError):
            SealedRow.from_bytes(self.row.object_id, 1, DUMMY.replace(b"DUMMY", b"\xff"))

    def test_rejects_ambiguous_or_incomplete_exports(self) -> None:
        data = export_csv([self.row])
        for invalid in (
            b"",
            data.replace(b"status", b"version"),
            data.replace(b",active", b""),
            data.replace(b",active", b",active,extra"),
            data.split(b"-----END")[0],
        ):
            with self.assertRaises(ValueError):
                import_csv(invalid)
        for invalid in (
            b"[]",
            b'{"records": {}}',
            b'{"records":[{}]}',
            b'{"records":[],"records":[]}',
            export_json([self.row]).replace(b'"version":', b'"version":"2","version":'),
        ):
            with self.assertRaises(ValueError):
                import_json(invalid)

    def test_duplicate_keys_in_untrusted_exports_are_rejected(self) -> None:
        data = export_csv([self.row])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            import_csv(data + data.split(b"\r\n", 1)[1])
        document = json.loads(export_json([self.row]))
        document["records"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            import_json(json.dumps(document).encode())

    def test_large_cell_uses_json_without_changing_csv_reader_limit(self) -> None:
        limit = csv.field_size_limit()
        data = DUMMY.replace(b"DUMMY", b"X" * limit)
        large = SealedRow.from_bytes(self.row.object_id, 1, data)
        self.assertEqual(import_json(export_json([large])), [large])
        with self.assertRaisesRegex(ValueError, "use JSON"):
            export_csv([large])
        self.assertEqual(csv.field_size_limit(), limit)


class GristHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.first = SealedRow.from_bytes("urn:example:one", 1, DUMMY)
        self.second = SealedRow.from_bytes(
            self.first.object_id, 2, DUMMY + b"\n", supersedes=self.first.ciphertext_sha256
        )

    def test_upserts_use_both_key_parts_and_are_idempotent(self) -> None:
        updated = replace(self.first, status="superseded")
        other = replace(self.first, object_id="urn:example:two")
        desired = [other, self.second, updated]
        self.assertEqual(
            plan_upserts([self.first], desired),
            {other.key: "insert", self.second.key: "insert", self.first.key: "update_status"},
        )
        self.assertEqual(plan_upserts(desired, desired), {row.key: "noop" for row in desired})
        self.assertEqual(self.first.status, "active")

    def test_upserts_refuse_to_rewrite_history_or_guess_between_duplicates(self) -> None:
        for conflict in (
            replace(self.second, ciphertext=self.first.ciphertext),
            replace(self.second, supersedes=""),
        ):
            with self.assertRaisesRegex(ValueError, "conflicting"):
                plan_upserts([self.second], [self.first, conflict])
        duplicates = [self.first, self.first]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            plan_upserts(duplicates, [self.first])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            plan_upserts([], duplicates)

    def test_local_witness_detects_replay_and_same_version_replacement(self) -> None:
        witness = {
            "object_id": self.second.object_id,
            "version": self.second.version,
            "ciphertext_sha256": self.second.ciphertext_sha256,
        }
        check_witness(self.second, **witness)
        with self.assertRaisesRegex(ValueError, "rollback"):
            check_witness(self.first, **witness)
        with self.assertRaisesRegex(ValueError, "object_id"):
            check_witness(replace(self.second, object_id="urn:example:two"), **witness)
        # Replacing both the cell and its checksum passes storage validation.
        changed = replace(self.second, ciphertext=self.first.ciphertext)
        [imported] = import_json(export_json([changed]))
        with self.assertRaisesRegex(ValueError, "different ciphertext"):
            check_witness(imported, **witness)


if __name__ == "__main__":
    unittest.main()
