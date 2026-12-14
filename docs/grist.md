# Offline Grist adapter

`sealtext.grist` reads and writes complete armored objects using only the
Python standard library. All conversion and planning happens in memory.
There is no Grist client, network access, key handling, or decryption in the
adapter. The same fields can live in another table or in an export file.

## Portable fields and Grist columns

A working `Sealed_Objects` table can include aliases, hints, timestamps,
notes, and verification flags. A Grist view or export can expose just the
six fields below. The adapter can also read a full table export. It discards
unrelated metadata before constructing a `SealedRow`. Those extra fields never
affect integrity checks, upsert decisions, or subsequent exports.

| Portable field | Grist column ID | Value |
|---|---|---|
| `object_id` | `Object_ID` | Stable absolute URI from the signed `object-id`, such as an opaque UUID URN. |
| `version` | `Version` | Positive integer or canonical decimal text without leading zeros. |
| `ciphertext` | `Ciphertext` | Complete armored PGP message, including boundary lines and any final newline. |
| `ciphertext_sha256` | `Ciphertext_SHA256` | `sha256:` followed by 64 lowercase hex digits of SHA-256 over the exact armored bytes. |
| `supersedes` | `Supersedes_SHA256` | Digest of the prior armored object in the same form, or the empty string if absent. |
| `status` | `Status` | Advisory token such as `active`, `test`, `compromised`, `superseded`, or `retired`. |

Keep the pair `(object_id, version)` unique. Grist JSON can supply `Version`
as an integer. Booleans and floating-point values are rejected. Use decimal
text for versions that might lose precision in the carrier. The other five
values must be text. Status accepts 1–64 characters matching
`[a-z][a-z0-9_-]{0,63}`. No label or carrier verification flag establishes
authenticity or authorizes release.

Readers of the table can see every index field and the OpenPGP envelope.
Keep sensitive hints, plaintext, body hashes, and private keys out of the table.

## Choosing a field map

By default, `import_json` and `import_csv` recognize either spelling in each
row of the table above. Names are case-sensitive. Each field must have exactly
one source. For example, a row containing both `Version` and `version` is
ambiguous even if the two values agree. For an already decoded record,
call `project_grist_fields(record["fields"])` to obtain a `SealedRow`.
Use `import_json` on raw JSON to detect duplicate keys before a decoder
can overwrite them.

The optional `field_map` argument maps all six portable names to distinct
column IDs. An explicit map requires those exact IDs. Another recognized
alias for the same field still causes an error. Start from `GRIST_FIELD_MAP`
to customize individual names.

Exports always contain six text fields. By default they use the lowercase
portable names accepted by `SealedRow.from_fields()`. Pass a map to either
export function to select different column IDs. Preserve the original table
separately if its extra metadata matters.

## Round trip with dummy armor

Run this example with the package installed or with `PYTHONPATH=src` from the
checkout. The synthetic text exercises quoting and mixed line endings. It
cannot be decrypted.

```python
from hashlib import sha256

from sealtext.grist import (
    GRIST_FIELD_MAP, SealedRow, export_csv, export_json, import_csv, import_json,
    plan_upserts,
)

dummy = (
    "-----BEGIN PGP MESSAGE-----\r\n"
    'Comment: "café", 世界\n\n'
    "DUMMY\r\n"
    "-----END PGP MESSAGE-----"
).encode("utf-8")
row = SealedRow.from_bytes("urn:example:demo", 1, dummy)
assert plan_upserts([], [row]) == {row.key: "insert"}

for export, load in ((export_json, import_json), (export_csv, import_csv)):
    [restored] = load(export([row]))
    assert restored.ciphertext_bytes() == dummy
    assert restored.ciphertext_sha256 == "sha256:" + sha256(dummy).hexdigest()
    assert plan_upserts([restored], [row]) == {row.key: "noop"}

columns = {**GRIST_FIELD_MAP, "object_id": "Ref", "version": "Revision"}
data = export_json([row], field_map=columns)
assert import_json(data, field_map=columns) == [row]
```

Use `Path.read_bytes()` and `Path.write_bytes()` for both objects and exports.
The adapter encodes text as UTF-8 without Unicode normalization, trimming, or
newline translation. JSON escaping and CSV quoting affect only the container.
Editing a cell or passing it through spreadsheet type inference can change the
bytes. Keep multiline fields quoted and avoid formula evaluation.

- **JSON** uses the Grist records shape `{"records":[{"fields":{...}}]}`.
  Only values inside `fields` can supply the projection. Record IDs and
  other metadata on the record or document are ignored.
- **CSV** has one header row containing the required IDs in any order. The reader
  accepts a UTF-8 file BOM. The writer uses CRLF between records. For cells
  larger than Python's `csv.field_size_limit()`, use JSON.
- **Validation** rejects missing or ambiguous fields, duplicate CSV headers,
  duplicate JSON keys, malformed values, and checksum mismatches with
  `ValueError`. The armor boundary check only catches obvious input mistakes.
  It cannot verify an OpenPGP message.

## Idempotent writes

`plan_upserts(existing, incoming)` returns one action per incoming
`(object_id, version)` without modifying either collection. The version in
Python is an integer. A new key plans `insert`, an identical row plans `noop`,
and a status-only change plans `update_status`. A writer should apply only the
status field for that action. Missing rows are left alone.

Duplicate keys in either input or a change to ciphertext or `supersedes` at
an existing key reject the entire plan. Use a new version for a new sealing,
even if the plaintext stayed the same. A concurrent writer needs to recheck
the keys and contents before applying the plan.

## Offline recovery and rollback checks

A storage editor can replace **both** the ciphertext and its digest, invent
metadata, omit a row, or replay an older valid object. A checksum catches
accidental changes. Only local OpenPGP verification binds the signed contents
to the issuer.

1. On an independent machine, load the export with `import_csv` or
   `import_json` and recover the original bytes with `row.ciphertext_bytes()`.
   No Grist account, row number, or server is needed.
2. For a real sealed object, use the authorized recipient's private key and
   the trusted issuer's public key locally. Feed the bytes to `sealtext inspect`.
   Check the verified issuer against a locally pinned fingerprint. Compare the
   signed `object-id`, `version`, and optional `supersedes` with the row and
   check the expected context. Reject any disagreement.
3. Keep the last accepted object ID, integer version, and ciphertext digest
   **outside** the table. Call
   `check_witness(row, object_id=known_id, version=latest, ciphertext_sha256=digest)`
   from `sealtext.grist` after verification. A different ID, older version, or
   changed digest at the same version raises `ValueError`. A higher version
   passes this lower-bound check. Check the signed predecessor link separately
   if continuity is required. Only advance the witness after local acceptance.
4. Pass the same ciphertext bytes to `sealtext open` or `sealtext use`
   with the expected issuer, object ID, and context guards. A storage status
   cannot authorize release.

Without a trusted witness, a valid signature alone cannot establish freshness.
Removing a recipient or retiring a row leaves historical copies decryptable
with the old keys. Rotate the underlying value if access must end.

The adapter tests prove byte preservation using dummy armor. They do not
exercise a live Grist installation or private-key recovery. Sealtext remains
pre-alpha. See the [threat model](threat-model.md).
