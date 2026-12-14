from __future__ import annotations

import codecs
import hashlib
import os
import re
import time
import uuid
from dataclasses import dataclass
from typing import BinaryIO, Mapping, Sequence

MAGIC = b"sealtext/1\n"
CONTENT_TYPE = "text/plain; charset=utf-8"
MAX_HEADER_BYTES = 64 * 1024
CHUNK_SIZE = 64 * 1024

_HEADER_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
_FINGERPRINT_RE = re.compile(r"^[A-F0-9]{40}(?:[A-F0-9]{24})?$")
_OBJECT_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$")
_SUPERSEDES_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

REQUIRED_HEADERS = frozenset(
    {
        "content-type",
        "created-at",
        "issuer-fingerprint",
        "kind",
        "object-id",
        "recipient-fingerprints",
        "target",
        "version",
    }
)
KNOWN_HEADERS = REQUIRED_HEADERS | {"supersedes"}


class SealtextError(Exception):
    """Base class for expected Sealtext failures."""


class FormatError(SealtextError):
    """The inner Sealtext payload is malformed or non-canonical."""


class PolicyError(SealtextError):
    """A caller-requested policy constraint was not satisfied."""


class PlatformError(SealtextError):
    """The host lacks a required local security primitive."""


@dataclass(frozen=True)
class ParsedPayload:
    headers: dict[str, str]
    body_offset: int
    body_length: int
    body_sha256: str


def normalize_fingerprint(value: str) -> str:
    compact = "".join(value.strip().split())
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    compact = compact.upper()
    if not _FINGERPRINT_RE.fullmatch(compact):
        raise FormatError(
            "OpenPGP fingerprints must be complete 40- or 64-hexadecimal-character values"
        )
    return compact


def normalize_recipient_fingerprints(values: Sequence[str]) -> tuple[str, ...]:
    normalized = tuple(sorted({normalize_fingerprint(value) for value in values}))
    if not normalized:
        raise FormatError("at least one recipient fingerprint is required")
    return normalized


def new_object_id() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def build_headers(
    *,
    issuer_fingerprint: str,
    recipient_fingerprints: Sequence[str],
    kind: str = "text",
    target: str = "unspecified",
    object_id: str | None = None,
    version: int = 1,
    supersedes: str | None = None,
    created_at: int | None = None,
) -> dict[str, str]:
    recipients = normalize_recipient_fingerprints(recipient_fingerprints)
    headers = {
        "content-type": CONTENT_TYPE,
        "created-at": str(int(time.time()) if created_at is None else created_at),
        "issuer-fingerprint": normalize_fingerprint(issuer_fingerprint),
        "kind": kind,
        "object-id": object_id or new_object_id(),
        "recipient-fingerprints": ",".join(recipients),
        "target": target,
        "version": str(version),
    }
    if supersedes is not None:
        headers["supersedes"] = supersedes
    validate_headers(headers)
    return headers


def _validate_header_value(name: str, value: str) -> None:
    if not isinstance(value, str):
        raise FormatError(f"header {name!r} must be text")
    if not value:
        raise FormatError(f"header {name!r} must not be empty")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise FormatError(f"header {name!r} contains a forbidden control character")
    if len(value.encode("utf-8")) > 16 * 1024:
        raise FormatError(f"header {name!r} is too large")


def validate_headers(headers: Mapping[str, str]) -> None:
    names = set(headers)
    missing = REQUIRED_HEADERS - names
    if missing:
        raise FormatError(f"missing required header(s): {', '.join(sorted(missing))}")

    unsupported = {
        name
        for name in names
        if name not in KNOWN_HEADERS and not name.startswith("x-")
    }
    if unsupported:
        raise FormatError(
            f"unsupported header(s) without x- extension prefix: {', '.join(sorted(unsupported))}"
        )

    for name, value in headers.items():
        if not _HEADER_NAME_RE.fullmatch(name):
            raise FormatError(f"invalid header name: {name!r}")
        _validate_header_value(name, value)

    if headers["content-type"] != CONTENT_TYPE:
        raise FormatError(f"content-type must be exactly {CONTENT_TYPE!r}")

    try:
        created_at = int(headers["created-at"], 10)
    except ValueError as exc:
        raise FormatError("created-at must be a non-negative Unix timestamp") from exc
    if created_at < 0 or str(created_at) != headers["created-at"]:
        raise FormatError("created-at must be a canonical non-negative Unix timestamp")

    issuer = normalize_fingerprint(headers["issuer-fingerprint"])
    if issuer != headers["issuer-fingerprint"]:
        raise FormatError("issuer-fingerprint is not in canonical uppercase form")

    recipients_raw = headers["recipient-fingerprints"].split(",")
    recipients = normalize_recipient_fingerprints(recipients_raw)
    canonical_recipients = ",".join(recipients)
    if canonical_recipients != headers["recipient-fingerprints"]:
        raise FormatError(
            "recipient-fingerprints must be sorted, unique, uppercase full fingerprints"
        )

    if not _KIND_RE.fullmatch(headers["kind"]):
        raise FormatError("kind must be a lowercase token of at most 64 characters")

    if not _OBJECT_ID_RE.fullmatch(headers["object-id"]):
        raise FormatError("object-id must be an absolute URI without whitespace")

    try:
        version = int(headers["version"], 10)
    except ValueError as exc:
        raise FormatError("version must be a positive decimal integer") from exc
    if version < 1 or str(version) != headers["version"]:
        raise FormatError("version must be a canonical positive decimal integer")

    supersedes = headers.get("supersedes")
    if supersedes is not None and not _SUPERSEDES_RE.fullmatch(supersedes):
        raise FormatError("supersedes must be sha256:<64 lowercase hexadecimal characters>")


def canonical_prefix(headers: Mapping[str, str]) -> bytes:
    validate_headers(headers)
    encoded = bytearray(MAGIC)
    for name in sorted(headers):
        encoded.extend(name.encode("ascii"))
        encoded.extend(b": ")
        encoded.extend(headers[name].encode("utf-8"))
        encoded.extend(b"\n")
    encoded.extend(b"\n")
    if len(encoded) > MAX_HEADER_BYTES:
        raise FormatError("canonical header block exceeds 64 KiB")
    return bytes(encoded)


def parse_payload_fd(fd: int) -> ParsedPayload:
    duplicate = os.dup(fd)
    try:
        with os.fdopen(duplicate, "rb", closefd=True) as stream:
            stream.seek(0)
            first = stream.readline(MAX_HEADER_BYTES + 1)
            if first != MAGIC:
                raise FormatError("payload does not begin with the exact sealtext/1 magic line")

            total = len(first)
            previous_name: str | None = None
            headers: dict[str, str] = {}

            while True:
                remaining = MAX_HEADER_BYTES - total
                if remaining <= 0:
                    raise FormatError("header block exceeds 64 KiB")
                raw_line = stream.readline(remaining + 1)
                total += len(raw_line)
                if not raw_line:
                    raise FormatError("payload ended before the required blank header terminator")
                if total > MAX_HEADER_BYTES:
                    raise FormatError("header block exceeds 64 KiB")
                if raw_line == b"\n":
                    break
                if not raw_line.endswith(b"\n") or b"\r" in raw_line:
                    raise FormatError("headers must use canonical LF line endings")
                try:
                    line = raw_line[:-1].decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    raise FormatError("header block is not valid UTF-8") from exc
                if ": " not in line:
                    raise FormatError("every header line must contain ': '")
                name, value = line.split(": ", 1)
                if previous_name is not None and name <= previous_name:
                    raise FormatError("headers must be unique and sorted lexicographically")
                if name in headers:
                    raise FormatError(f"duplicate header: {name}")
                headers[name] = value
                previous_name = name

            validate_headers(headers)
            body_offset = stream.tell()
            digest = hashlib.sha256()
            body_length = 0
            decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")

            while chunk := stream.read(CHUNK_SIZE):
                digest.update(chunk)
                body_length += len(chunk)
                try:
                    decoder.decode(chunk, final=False)
                except UnicodeDecodeError as exc:
                    raise FormatError("body is not valid UTF-8") from exc
            try:
                decoder.decode(b"", final=True)
            except UnicodeDecodeError as exc:
                raise FormatError("body ends with an incomplete UTF-8 sequence") from exc

            return ParsedPayload(
                headers=headers,
                body_offset=body_offset,
                body_length=body_length,
                body_sha256=digest.hexdigest(),
            )
    except Exception:
        # os.fdopen owns duplicate after successful construction; close only if construction failed.
        try:
            os.close(duplicate)
        except OSError:
            pass
        raise


def copy_body(fd: int, parsed: ParsedPayload, output: BinaryIO) -> None:
    duplicate = os.dup(fd)
    with os.fdopen(duplicate, "rb", closefd=True) as stream:
        stream.seek(parsed.body_offset)
        remaining = parsed.body_length
        while remaining:
            chunk = stream.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise FormatError("decrypted payload was truncated after verification")
            output.write(chunk)
            remaining -= len(chunk)
        output.flush()


def open_body(fd: int, parsed: ParsedPayload) -> BinaryIO:
    duplicate = os.dup(fd)
    stream = os.fdopen(duplicate, "rb", closefd=True)
    stream.seek(parsed.body_offset)
    return stream


def check_expectations(
    parsed: ParsedPayload,
    *,
    expected_kind: str | None = None,
    expected_target: str | None = None,
    expected_object_id: str | None = None,
    expected_issuer: str | None = None,
) -> None:
    expectations = {
        "kind": expected_kind,
        "target": expected_target,
        "object-id": expected_object_id,
    }
    for header, expected in expectations.items():
        if expected is not None and parsed.headers[header] != expected:
            raise PolicyError(
                f"expected {header}={expected!r}, got {parsed.headers[header]!r}"
            )

    if expected_issuer is not None:
        normalized = normalize_fingerprint(expected_issuer)
        actual = parsed.headers["issuer-fingerprint"]
        if actual != normalized:
            raise PolicyError(f"expected issuer {normalized}, got {actual}")
