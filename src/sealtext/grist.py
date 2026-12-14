"""Portable sealed rows and an offline adapter for untrusted Grist data."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

TABLE = "Sealed_Objects"
COLUMNS = ("object_id", "version", "ciphertext", "ciphertext_sha256", "supersedes", "status")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
Key = tuple[str, int]
Action = Literal["insert", "noop", "update_status"]


@dataclass(frozen=True)
class SealedRow:
    """Portable projection of one immutable object version and its advisory status."""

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
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", self.status):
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
        """Validate exactly the portable six text fields, without carrier metadata."""
        if set(fields) != set(COLUMNS) or not all(isinstance(v, str) for v in fields.values()):
            raise ValueError("expected exactly the six portable text fields")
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


# Field maps always point from portable names to carrier column IDs.
GRIST_FIELD_MAP = MappingProxyType(
    {
        "object_id": "Object_ID",
        "version": "Version",
        "ciphertext": "Ciphertext",
        "ciphertext_sha256": "Ciphertext_SHA256",
        "supersedes": "Supersedes_SHA256",
        "status": "Status",
    }
)
_PORTABLE_MAP = MappingProxyType({name: name for name in COLUMNS})


def _validate_map(field_map: Mapping[str, str]) -> None:
    if set(field_map) != set(COLUMNS):
        raise ValueError("field map must cover exactly the six portable fields")
    for name, column in field_map.items():
        if (
            not isinstance(column, str)
            or not column.strip()
            or re.search(r"[\0\r\n\ufeff]", column)
        ):
            raise ValueError("invalid column ID in field map")
        reserved = column in COLUMNS or column in GRIST_FIELD_MAP.values()
        if reserved and column not in (name, GRIST_FIELD_MAP[name]):
            raise ValueError("field map assigns another field's reserved column ID")
    if len(set(field_map.values())) != len(COLUMNS):
        raise ValueError("duplicate column ID in field map")


def _resolve_columns(
    columns: Iterable[str], field_map: Mapping[str, str] | None
) -> dict[str, str]:
    """Require one unambiguous source for each field, even with an explicit map."""
    available = set(columns)
    resolved = {}
    for name, grist_id in GRIST_FIELD_MAP.items():
        aliases = {name, grist_id}
        if field_map is not None:
            aliases.add(field_map[name])
        matches = aliases & available
        if len(matches) > 1:
            raise ValueError(f"ambiguous columns for {name}")
        if not matches or (field_map is not None and field_map[name] not in matches):
            raise ValueError(f"missing column for {name}")
        resolved[name] = matches.pop()
    return resolved


def project_grist_fields(
    fields: Mapping[str, object], *, field_map: Mapping[str, str] | None = None
) -> SealedRow:
    """Extract one portable row from a Grist record's fields dictionary."""
    if field_map is not None:
        _validate_map(field_map)
    return _project(fields, _resolve_columns(fields, field_map))


def _project(fields: Mapping[str, object], columns: Mapping[str, str]) -> SealedRow:
    portable = {}
    for name, column in columns.items():
        value = fields[column]
        # JSON booleans and floating-point numbers are never integer versions.
        if name == "version" and type(value) is int:
            value = str(value)
        if not isinstance(value, str):
            raise ValueError(f"expected text for {name}")
        portable[name] = value
    return SealedRow.from_fields(portable)


def _mapped_fields(row: SealedRow, field_map: Mapping[str, str]) -> dict[str, str]:
    return {field_map[name]: value for name, value in row.to_fields().items()}


def export_json(
    rows: Iterable[SealedRow], *, field_map: Mapping[str, str] = _PORTABLE_MAP
) -> bytes:
    _validate_map(field_map)
    records = [{"fields": _mapped_fields(row, field_map)} for row in _index(rows).values()]
    return json.dumps({"records": records}, ensure_ascii=False).encode("utf-8")


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def import_json(data: bytes, *, field_map: Mapping[str, str] | None = None) -> list[SealedRow]:
    """Project Grist records, ignoring unrelated metadata at every level."""
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(obj, dict) or not isinstance(obj.get("records"), list):
        raise ValueError("expected a Grist records object")
    if not obj["records"] and field_map is not None:
        _validate_map(field_map)
    rows = []
    for record in obj["records"]:
        if not isinstance(record, dict) or not isinstance(record.get("fields"), dict):
            raise ValueError("expected a Grist record with fields")
        rows.append(project_grist_fields(record["fields"], field_map=field_map))
    return list(_index(rows).values())


def export_csv(
    rows: Iterable[SealedRow], *, field_map: Mapping[str, str] = _PORTABLE_MAP
) -> bytes:
    _validate_map(field_map)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=[field_map[name] for name in COLUMNS])
    writer.writeheader()
    for row in _index(rows).values():
        fields = _mapped_fields(row, field_map)
        # The stdlib writer has no size limit, but its reader does.
        if any(len(value) > csv.field_size_limit() for value in fields.values()):
            raise ValueError("CSV field too large for this reader, use JSON")
        writer.writerow(fields)
    return stream.getvalue().encode("utf-8")


def import_csv(data: bytes, *, field_map: Mapping[str, str] | None = None) -> list[SealedRow]:
    if field_map is not None:
        _validate_map(field_map)
    # Accept an optional file BOM. Preserve embedded CR, LF and CRLF verbatim.
    reader = csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    try:
        columns = next(reader, [])
        if len(columns) != len(set(columns)):
            raise ValueError("duplicate CSV column")
        resolved = _resolve_columns(columns, field_map)
        rows = (
            _project(dict(zip(columns, values, strict=True)), resolved)
            for values in reader
        )
        return list(_index(rows).values())
    except csv.Error as exc:
        raise ValueError("malformed CSV or field too large for this reader") from exc
