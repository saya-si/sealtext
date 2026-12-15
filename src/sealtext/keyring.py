"""Parse local OpenPGP certificate metadata without handling secret key bytes."""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .core import PlatformError

_BAD_VALIDITY = frozenset({"r", "e", "d", "i"})
_FINGERPRINT = re.compile(r"[0-9A-F]{40,64}\Z")
_KEY_ID = re.compile(r"[0-9A-F]{16}\Z")


@dataclass(frozen=True)
class KeyMaterial:
    fingerprint: str
    key_id: str
    capabilities: frozenset[str]
    validity: str
    created: int | None
    expires: int | None
    secret_state: str
    is_primary: bool

    def usable_at(self, when: int) -> bool:
        return self.validity not in _BAD_VALIDITY and (
            self.expires is None or self.expires > when
        )

    @property
    def secret_available(self) -> bool:
        # '+' is a local key file, '>' is a smartcard/token-backed key. A '#'
        # primary is an intentional offline stub and cannot perform operations.
        return self.secret_state in {"+", ">"}


@dataclass(frozen=True)
class Certificate:
    primary_fingerprint: str
    primary: KeyMaterial
    uids: tuple[str, ...]
    subkeys: tuple[KeyMaterial, ...]

    @property
    def label(self) -> str:
        return self.uids[0] if self.uids else self.primary_fingerprint

    def usable_encryption_keys(self, *, when: int | None = None) -> tuple[KeyMaterial, ...]:
        now = int(time.time()) if when is None else when
        if not self.primary.usable_at(now):
            return ()
        return tuple(
            key
            for key in (self.primary, *self.subkeys)
            if "e" in key.capabilities and key.usable_at(now)
        )

    def usable_secret_encryption_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        return tuple(
            key
            for key in self.usable_encryption_keys(when=when)
            if key.secret_available
        )

    def usable_secret_signing_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        now = int(time.time()) if when is None else when
        if not self.primary.usable_at(now):
            return ()
        return tuple(
            key
            for key in (self.primary, *self.subkeys)
            if "s" in key.capabilities and key.usable_at(now) and key.secret_available
        )


@dataclass
class _MutableKey:
    key_id: str
    capabilities: frozenset[str]
    validity: str
    created: int | None
    expires: int | None
    secret_state: str
    is_primary: bool
    fingerprint: str = ""

    def freeze(self) -> KeyMaterial:
        if not _FINGERPRINT.fullmatch(self.fingerprint):
            raise PlatformError("GnuPG returned a key without a full fingerprint")
        if not _KEY_ID.fullmatch(self.key_id):
            raise PlatformError("GnuPG returned a noncanonical key ID")
        return KeyMaterial(
            fingerprint=self.fingerprint,
            key_id=self.key_id,
            capabilities=self.capabilities,
            validity=self.validity,
            created=self.created,
            expires=self.expires,
            secret_state=self.secret_state,
            is_primary=self.is_primary,
        )


@dataclass
class _MutableCertificate:
    primary: _MutableKey
    uids: list[str]
    subkeys: list[_MutableKey]

    def freeze(self) -> Certificate:
        primary = self.primary.freeze()
        return Certificate(
            primary_fingerprint=primary.fingerprint,
            primary=primary,
            uids=tuple(dict.fromkeys(self.uids)),
            subkeys=tuple(key.freeze() for key in self.subkeys),
        )


def _timestamp(value: str) -> int | None:
    if not value:
        return None
    if not value.isascii() or not value.isdecimal():
        raise PlatformError("GnuPG returned a malformed timestamp")
    parsed = int(value)
    return parsed or None


def _unescape(value: str) -> str:
    """Decode GnuPG --with-colons string escapes as UTF-8."""
    output = bytearray()
    index = 0
    raw = value.encode("utf-8", errors="strict")
    while index < len(raw):
        if raw[index] != 0x5C:  # backslash
            output.append(raw[index])
            index += 1
            continue
        if index + 3 < len(raw) and raw[index + 1] == ord("x"):
            try:
                output.append(int(raw[index + 2 : index + 4], 16))
            except ValueError as exc:
                raise PlatformError("GnuPG returned a malformed string escape") from exc
            index += 4
            continue
        if index + 1 < len(raw):
            escapes = {ord("n"): b"\n", ord("r"): b"\r", ord("\\"): b"\\"}
            replacement = escapes.get(raw[index + 1])
            if replacement is not None:
                output.extend(replacement)
                index += 2
                continue
        raise PlatformError("GnuPG returned an unsupported string escape")
    return output.decode("utf-8", errors="replace")


def parse_colon_listing(text: str) -> tuple[Certificate, ...]:
    """Parse a public or secret `--with-colons` key listing.

    Only certificate identity, capability, validity, expiry and secret-presence
    markers are retained. Secret key bytes never cross this interface.
    """
    certificates: list[Certificate] = []
    current: _MutableCertificate | None = None
    pending: _MutableKey | None = None

    def finish() -> None:
        nonlocal current, pending
        if current is None:
            return
        if pending is not None and not pending.fingerprint:
            raise PlatformError("GnuPG key record was not followed by a fingerprint")
        certificates.append(current.freeze())
        current = None
        pending = None

    for raw_line in text.splitlines():
        fields = raw_line.split(":")
        if len(fields) < 15:
            fields.extend([""] * (15 - len(fields)))
        record = fields[0]

        if record in {"pub", "sec"}:
            finish()
            pending = _MutableKey(
                key_id=fields[4].upper(),
                capabilities=frozenset(fields[11]),
                validity=fields[1],
                created=_timestamp(fields[5]),
                expires=_timestamp(fields[6]),
                secret_state=fields[14],
                is_primary=True,
            )
            current = _MutableCertificate(pending, [], [])
            continue

        if current is None:
            continue

        if record in {"sub", "ssb"}:
            if pending is not None and not pending.fingerprint:
                raise PlatformError("GnuPG key record was not followed by a fingerprint")
            pending = _MutableKey(
                key_id=fields[4].upper(),
                capabilities=frozenset(fields[11]),
                validity=fields[1],
                created=_timestamp(fields[5]),
                expires=_timestamp(fields[6]),
                secret_state=fields[14],
                is_primary=False,
            )
            current.subkeys.append(pending)
        elif record == "fpr" and pending is not None and not pending.fingerprint:
            pending.fingerprint = fields[9].upper()
        elif record == "uid":
            current.uids.append(_unescape(fields[9]))

    finish()
    return tuple(certificates)


def list_certificates(
    *,
    gpg_bin: str = "gpg",
    homedir: str | os.PathLike[str] | None = None,
    secret: bool = False,
) -> tuple[Certificate, ...]:
    command = [
        gpg_bin,
        "--batch",
        "--with-colons",
        "--with-fingerprint",
        "--with-subkey-fingerprint",
        "--fixed-list-mode",
        "--list-secret-keys" if secret else "--list-keys",
    ]
    if homedir is not None:
        path = Path(homedir)
        if not path.is_absolute():
            raise PlatformError("GnuPG home must be an absolute path")
        if not path.is_dir():
            raise PlatformError("GnuPG home does not exist or is not a directory")
        command[1:1] = ["--homedir", str(path)]
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
            text=True,
            encoding="utf-8",
            errors="strict",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PlatformError("could not enumerate the local GnuPG keyring") from exc
    if result.returncode != 0:
        raise PlatformError("GnuPG keyring enumeration failed")
    # Never expose diagnostics to a desktop interaction surface because paths
    # and key labels may be private.
    return parse_colon_listing(result.stdout)
