"""Offline Sealed_Objects rows. Storage checks never authenticate an issuer."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

TABLE = "Sealed_Objects"
COLUMNS = ("object_id", "version", "ciphertext", "ciphertext_sha256", "supersedes", "status")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
Key = tuple[str, int]
Action = Literal["insert", "noop", "update_status"]


@dataclass(frozen=True)
class SealedRow:
    """One immutable object version with an advisory storage status."""

    object_id: str
    version: int
    ciphertext: str
    supersedes: str = ""
    status: str = "active"

    def __post_init__(self) -> None:
        for value in (self.object_id, self.ciphertext, self.supersedes, self.status):
            if not isinstance(value, str) or "\x00" in value:
                raise ValueError("expected text without NUL")
            value.encode("utf-8", errors="strict")

        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:[^\s]+", self.object_id):
            raise ValueError("object_id must be an absolute URI without whitespace")
        if type(self.version) is not int or self.version < 1:
            raise ValueError("version must be a positive integer")
        if self.supersedes and not _DIGEST.fullmatch(self.supersedes):
            raise ValueError("invalid supersedes digest")
        if self.status not in ("active", "superseded", "retired"):
            raise ValueError("invalid storage status")

        # Catch accidental non-armored input. Only inspect the boundaries here.
        lines = self.ciphertext.rstrip("\r\n").splitlines()
        if (
            len(lines) < 3
            or lines[0] != "-----BEGIN PGP MESSAGE-----"
            or lines[-1] != "-----END PGP MESSAGE-----"
        ):
            raise ValueError("expected a complete armored PGP message")

    @classmethod
    def from_bytes(
        cls,
        object_id: str,
        version: int,
        ciphertext: bytes,
        *,
        supersedes: str = "",
        status: str = "active",
    ) -> SealedRow:
        return cls(object_id, version, ciphertext.decode("utf-8"), supersedes, status)

    @property
    def key(self) -> Key:
        return self.object_id, self.version

    def ciphertext_bytes(self) -> bytes:
        return self.ciphertext.encode("utf-8")

    @property
    def ciphertext_sha256(self) -> str:
        return "sha256:" + hashlib.sha256(self.ciphertext_bytes()).hexdigest()

    def to_fields(self) -> dict[str, str]:
        return {
            "object_id": self.object_id,
            "version": str(self.version),
            "ciphertext": self.ciphertext,
            "ciphertext_sha256": self.ciphertext_sha256,
            "supersedes": self.supersedes,
            "status": self.status,
        }

    @classmethod
    def from_fields(cls, fields: Mapping[str, str]) -> SealedRow:
        if set(fields) != set(COLUMNS) or not all(isinstance(v, str) for v in fields.values()):
            raise ValueError("expected exactly the six Sealed_Objects text columns")
        if not re.fullmatch(r"[1-9][0-9]*", fields["version"]):
            raise ValueError("version must be canonical positive decimal text")
        row = cls(
            object_id=fields["object_id"],
            version=int(fields["version"]),
            ciphertext=fields["ciphertext"],
            supersedes=fields["supersedes"],
            status=fields["status"],
        )
        if row.ciphertext_sha256 != fields["ciphertext_sha256"]:
            raise ValueError("ciphertext_sha256 mismatch")
        return row


def _index(rows: Iterable[SealedRow]) -> dict[Key, SealedRow]:
    result = {}
    for row in rows:
        if row.key in result:
            raise ValueError("duplicate (object_id, version)")
        result[row.key] = row
    return result


def plan_upserts(
    existing: Iterable[SealedRow], incoming: Iterable[SealedRow]
) -> dict[Key, Action]:
    """Plan a batch without writing it. A conflict rejects the whole plan."""
    current = _index(existing)
    actions: dict[Key, Action] = {}
    for key, row in _index(incoming).items():
        old = current.get(key)
        if old is None:
            actions[key] = "insert"
        elif old.ciphertext != row.ciphertext or old.supersedes != row.supersedes:
            raise ValueError("conflicting ciphertext or supersedes for existing object version")
        elif old.status != row.status:
            actions[key] = "update_status"
        else:
            actions[key] = "noop"
    return actions


def check_witness(
    row: SealedRow, *, object_id: str, version: int, ciphertext_sha256: str
) -> None:
    """Compare a locally verified object with an independently trusted checkpoint.

    Check signed identity and version before relying on this comparison. An
    untrusted row alone can claim any higher version.
    """
    if type(version) is not int or version < 1 or not _DIGEST.fullmatch(ciphertext_sha256):
        raise ValueError("invalid local witness")
    if row.object_id != object_id:
        raise ValueError("object_id does not match local witness")
    if row.version < version:
        raise ValueError("rollback below locally witnessed version")
    if row.version == version and row.ciphertext_sha256 != ciphertext_sha256:
        raise ValueError("different ciphertext at locally witnessed version")


def export_json(rows: Iterable[SealedRow]) -> bytes:
    records = [{"fields": row.to_fields()} for row in _index(rows).values()]
    return json.dumps({"records": records}, ensure_ascii=False).encode("utf-8")


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def import_json(data: bytes) -> list[SealedRow]:
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
    if (
        not isinstance(obj, dict)
        or set(obj) != {"records"}
        or not isinstance(obj["records"], list)
    ):
        raise ValueError("expected a Grist records object")
    rows = []
    for record in obj["records"]:
        if (
            not isinstance(record, dict)
            or set(record) - {"id", "fields"}
            or not isinstance(record.get("fields"), dict)
        ):
            raise ValueError("expected a Grist record with fields")
        rows.append(SealedRow.from_fields(record["fields"]))
    return list(_index(rows).values())


def export_csv(rows: Iterable[SealedRow]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=COLUMNS)
    writer.writeheader()
    for row in _index(rows).values():
        fields = row.to_fields()
        # The stdlib writer has no size limit, but its reader does.
        if any(len(value) > csv.field_size_limit() for value in fields.values()):
            raise ValueError("CSV field too large for this reader, use JSON")
        writer.writerow(fields)
    return stream.getvalue().encode("utf-8")


def import_csv(data: bytes) -> list[SealedRow]:
    # Accept an optional file BOM. Preserve embedded CR, LF and CRLF verbatim.
    reader = csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    try:
        columns = next(reader, [])
        if len(columns) != len(COLUMNS) or set(columns) != set(COLUMNS):
            raise ValueError("expected the Sealed_Objects CSV header")
        rows = (
            SealedRow.from_fields(dict(zip(columns, values, strict=True)))
            for values in reader
        )
        return list(_index(rows).values())
    except csv.Error as exc:
        raise ValueError("malformed CSV or field too large for this reader") from exc
