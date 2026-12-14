from __future__ import annotations

import csv
import hashlib
import io
import json
import unittest
from dataclasses import replace
from itertools import product

from sealtext.grist import (
    GRIST_FIELD_MAP,
    SealedRow,
    check_witness,
    export_csv,
    export_json,
    import_csv,
    import_json,
    plan_upserts,
    project_grist_fields,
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


class GristCarrierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = DUMMY + b"\r\n"
        self.fields = {
            "Object_ID": "urn:example:carrier",
            "Version": 2,
            "Ciphertext": self.data.decode(),
            "Ciphertext_SHA256": "sha256:" + hashlib.sha256(self.data).hexdigest(),
            "Supersedes_SHA256": "sha256:" + hashlib.sha256(DUMMY).hexdigest(),
            "Status": "test",
            "Alias": "demo",
            "Is_Test": True,
            "Notes": "ignored, even\nacross lines",
            "Carrier_Verified": True,
        }

    def _json(self, **changes: object) -> bytes:
        record = {"id": 42, "fields": self.fields | changes, "metadata": {"source": "dummy"}}
        return json.dumps({"records": [record], "total": 1}).encode()

    def test_api_records_export_only_the_portable_projection(self) -> None:
        for version, status in ((2, "test"), ("2", "compromised")):
            with self.subTest(version=version, status=status):
                [row] = import_json(self._json(Version=version, Status=status))
                expected = SealedRow.from_bytes(
                    "urn:example:carrier",
                    2,
                    self.data,
                    supersedes=self.fields["Supersedes_SHA256"],
                    status=status,
                )
                self.assertEqual(row, expected)
                self.assertEqual(row.ciphertext_bytes(), self.data)
                self.assertEqual(
                    json.loads(export_json([row])),
                    {"records": [{"fields": expected.to_fields()}]},
                )

    def test_csv_accepts_extra_columns_but_rejects_duplicate_core_headers(self) -> None:
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=list(self.fields))
        writer.writeheader()
        writer.writerow(self.fields)
        data = stream.getvalue().encode()
        self.assertEqual(import_csv(data), import_json(self._json()))
        for alias in (b"Status", b"status"):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                import_csv(data.replace(b"Alias", alias))

    def test_rejects_invalid_api_versions(self) -> None:
        for value in (True, 2.0, 0, -1, "0", "02", "+2", "2 ", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                import_json(self._json(Version=value))

    def test_integer_and_decimal_text_represent_the_same_upsert_key(self) -> None:
        numeric = import_json(self._json())
        text = import_json(self._json(Version="2", Alias="other", Carrier_Verified=False))
        self.assertEqual(plan_upserts(numeric, text), {numeric[0].key: "noop"})
        changed = import_json(self._json(Status="compromised"))
        self.assertEqual(plan_upserts(text, changed), {numeric[0].key: "update_status"})

    def test_direct_projection_requires_exactly_one_source_per_field(self) -> None:
        [expected] = import_json(self._json())
        for name, column in GRIST_FIELD_MAP.items():
            with self.subTest(field=name):
                fields = dict(self.fields)
                value = fields.pop(column)
                with self.assertRaisesRegex(ValueError, "missing"):
                    project_grist_fields(fields)
                fields[name] = value
                self.assertEqual(project_grist_fields(fields), expected)
                fields[column] = value
                with self.assertRaisesRegex(ValueError, "ambiguous"):
                    project_grist_fields(fields)

    def test_custom_map_round_trips_only_selected_fields(self) -> None:
        field_map = {**GRIST_FIELD_MAP, "object_id": "Ref", "version": "Revision"}
        expected = import_json(self._json())
        self.fields["Ref"] = self.fields.pop("Object_ID")
        self.fields["Revision"] = self.fields.pop("Version")
        self.assertEqual(project_grist_fields(self.fields, field_map=field_map), expected[0])
        self.assertEqual(import_json(self._json(), field_map=field_map), expected)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            import_json(self._json(Version=2), field_map=field_map)
        for export, load in ((export_json, import_json), (export_csv, import_csv)):
            with self.subTest(format=export.__name__):
                data = export(expected, field_map=field_map)
                self.assertIn(b"Revision", data)
                self.assertNotIn(b"Alias", data)
                self.assertEqual(load(data, field_map=field_map), expected)
                with self.assertRaisesRegex(ValueError, "missing"):
                    load(data)
                with self.assertRaisesRegex(ValueError, "missing"):
                    load(export(expected), field_map=field_map)

    def test_incomplete_or_ambiguous_mappings_are_rejected(self) -> None:
        for invalid in (
            {"version": "Revision"},
            {**GRIST_FIELD_MAP, "unknown": "Notes"},
            {**GRIST_FIELD_MAP, "version": " "},
            {**GRIST_FIELD_MAP, "object_id": "Ref", "version": "Ref"},
            {**GRIST_FIELD_MAP, "object_id": "version"},
        ):
            with self.subTest(field_map=invalid):
                with self.assertRaises(ValueError):
                    import_json(self._json(), field_map=invalid)
                with self.assertRaises(ValueError):
                    export_csv([], field_map=invalid)

    def test_carrier_metadata_cannot_override_integrity_checks(self) -> None:
        with self.assertRaisesRegex(ValueError, "ciphertext_sha256"):
            import_json(self._json(Ciphertext=DUMMY.decode()))
        with self.assertRaises(ValueError):
            import_json(self._json(version="2"))
        with self.assertRaises(ValueError):
            import_json(self._json().replace(b'"Version":', b'"Version":2,"Version":'))
        del self.fields["Supersedes_SHA256"]
        with self.assertRaises(ValueError):
            import_json(self._json())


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
            {"status": "two words"},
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

    def test_status_is_a_bounded_advisory_token(self) -> None:
        for status in ("test", "compromised", "pending_review-2", "a" * 64):
            with self.subTest(status=status):
                row = replace(self.row, status=status)
                self.assertEqual(import_csv(export_csv([row])), [row])
        for status in ("", "Active", "0", "test\n", "á", "a" * 65):
            with self.subTest(status=status), self.assertRaises(ValueError):
                replace(self.row, status=status)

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
