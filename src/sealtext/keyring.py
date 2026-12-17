"""Canonical local OpenPGP certificate model for Sealtext desktop adapters.

This module parses public metadata and secret-presence markers only. Secret key
bytes never cross the interface. Composer, recognizer, and future mediators must
share this model rather than interpreting GnuPG listings independently.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .core import PlatformError
from .envelope import SIGNATURE_ALGORITHMS

_V4_FINGERPRINT = re.compile(r"[0-9A-F]{40}\Z")
_FINGERPRINT = re.compile(r"[0-9A-F]{40}(?:[0-9A-F]{24})?\Z")
_KEY_ID = re.compile(r"[0-9A-F]{16}\Z")
_RECORD = re.compile(rb"[a-z0-9]{3}\Z")
_ALLOWED_VALIDITY = frozenset({"-", "o", "q", "m", "f", "u", "s"})
_ENCRYPTION_ALGORITHMS = frozenset({1, 18})  # RSA, ECDH
_SIGNING_ALGORITHMS = frozenset(SIGNATURE_ALGORITHMS)


class KeyringError(PlatformError):
    """The local GnuPG key listing was unavailable or internally inconsistent."""


@dataclass(frozen=True)
class KeyMaterial:
    fingerprint: str
    key_id: str
    algorithm: int
    capabilities: frozenset[str]
    validity: str
    created: int | None
    expires: int | None
    secret_state: str
    secret_marker: str
    is_primary: bool

    def usable_at(self, when: int) -> bool:
        return (
            self.validity in _ALLOWED_VALIDITY
            and (self.expires is None or self.expires > when)
        )

    @property
    def is_v4(self) -> bool:
        return bool(_V4_FINGERPRINT.fullmatch(self.fingerprint))

    @property
    def secret_available(self) -> bool:
        # `local` is on-disk secret material. `token` is a configured token or
        # smartcard serial; the device may still need to be inserted/unlocked.
        return self.secret_state in {"local", "token"}


@dataclass(frozen=True)
class Certificate:
    primary_fingerprint: str
    primary: KeyMaterial
    uids: tuple[str, ...]
    subkeys: tuple[KeyMaterial, ...]

    @property
    def label(self) -> str:
        return self.uids[0] if self.uids else self.primary_fingerprint

    def _certificate_usable(self, now: int) -> bool:
        return (
            self.primary.is_v4
            and self.primary.usable_at(now)
            and "D" not in self.primary.capabilities
        )

    def usable_encryption_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        now = int(time.time()) if when is None else when
        if not self._certificate_usable(now):
            return ()
        # Uppercase flags summarize the certificate. Lowercase flags belong to
        # the concrete key. Requiring both catches malformed/incomplete listings.
        if "E" not in self.primary.capabilities and "e" not in self.primary.capabilities:
            return ()
        return tuple(
            key
            for key in (self.primary, *self.subkeys)
            if key.algorithm in _ENCRYPTION_ALGORITHMS
            and "e" in key.capabilities
            and "D" not in key.capabilities
            and key.usable_at(now)
            and key.is_v4
        )

    def usable_secret_encryption_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        return tuple(
            key
            for key in self.usable_encryption_keys(when=when)
            if key.secret_available
        )

    def usable_signing_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        now = int(time.time()) if when is None else when
        if not self._certificate_usable(now):
            return ()
        if "S" not in self.primary.capabilities and "s" not in self.primary.capabilities:
            return ()
        return tuple(
            key
            for key in (self.primary, *self.subkeys)
            if key.algorithm in _SIGNING_ALGORITHMS
            and "s" in key.capabilities
            and "D" not in key.capabilities
            and key.usable_at(now)
            and key.is_v4
        )

    def usable_secret_signing_keys(
        self, *, when: int | None = None
    ) -> tuple[KeyMaterial, ...]:
        return tuple(key for key in self.usable_signing_keys(when=when) if key.secret_available)


@dataclass(frozen=True)
class Identity:
    """Compact UI projection. Fingerprints, never labels, select authority."""

    fingerprint: str
    label: str
    secret_state: str = "absent"


@dataclass
class _MutableKey:
    key_id: str
    algorithm: int
    capabilities: frozenset[str]
    validity: str
    created: int | None
    expires: int | None
    secret_state: str
    secret_marker: str
    is_primary: bool
    fingerprint: str = ""

    def freeze(self) -> KeyMaterial:
        if not _FINGERPRINT.fullmatch(self.fingerprint):
            raise KeyringError("GnuPG returned a key without a full fingerprint")
        if not _KEY_ID.fullmatch(self.key_id):
            raise KeyringError("GnuPG returned a noncanonical key ID")
        expected_key_id = (
            self.fingerprint[:16] if len(self.fingerprint) == 64 else self.fingerprint[-16:]
        )
        if self.key_id != expected_key_id:
            raise KeyringError("GnuPG key ID and fingerprint are inconsistent")
        return KeyMaterial(
            fingerprint=self.fingerprint,
            key_id=self.key_id,
            algorithm=self.algorithm,
            capabilities=self.capabilities,
            validity=self.validity,
            created=self.created,
            expires=self.expires,
            secret_state=self.secret_state,
            secret_marker=self.secret_marker,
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


def _timestamp(value: bytes) -> int | None:
    if not value:
        return None
    if not re.fullmatch(rb"[0-9]{1,12}", value):
        raise KeyringError("GnuPG returned a malformed timestamp")
    parsed = int(value)
    return parsed or None


def _secret(marker: bytes) -> tuple[str, str]:
    if not marker:
        return "absent", ""
    if marker == b"+":
        return "local", "+"
    if marker == b"#":
        return "stub", "#"
    if len(marker) > 128 or any(byte < 0x21 or byte > 0x7E for byte in marker):
        raise KeyringError("GnuPG returned a malformed token serial")
    return "token", marker.decode("ascii")


def _unescape_label(raw: bytes) -> str:
    """Decode GnuPG's C escapes and reduce the UID to a safe one-line label."""

    output = bytearray()
    index = 0
    controls = {
        ord("a"): 0x07,
        ord("b"): 0x08,
        ord("t"): 0x09,
        ord("n"): 0x0A,
        ord("v"): 0x0B,
        ord("f"): 0x0C,
        ord("r"): 0x0D,
        ord("e"): 0x1B,
        ord("\\"): 0x5C,
    }
    while index < len(raw):
        if raw[index] != 0x5C:
            output.append(raw[index])
            index += 1
            continue
        if index + 3 < len(raw) and raw[index + 1] == ord("x"):
            try:
                output.append(int(raw[index + 2 : index + 4], 16))
            except ValueError as exc:
                raise KeyringError("GnuPG returned a malformed string escape") from exc
            index += 4
            continue
        if index + 1 >= len(raw) or raw[index + 1] not in controls:
            raise KeyringError("GnuPG returned an unsupported string escape")
        output.append(controls[raw[index + 1]])
        index += 2

    text = output.decode("utf-8", errors="replace")
    text = "".join(character if character.isprintable() else " " for character in text)
    text = " ".join(text.split())
    if len(text) > 120:
        text = text[:119] + "…"
    return text


def _record_usable(validity: bytes, expires: bytes, when: int) -> bool:
    try:
        state = validity.decode("ascii")
    except UnicodeDecodeError as exc:
        raise KeyringError("GnuPG returned a malformed validity marker") from exc
    expiration = _timestamp(expires)
    return state in _ALLOWED_VALIDITY and (expiration is None or expiration > when)


def _new_key(fields: list[bytes], *, primary: bool) -> _MutableKey:
    if len(fields) < 15:
        raise KeyringError("incomplete GnuPG key record")
    try:
        algorithm = int(fields[3])
        validity = fields[1].decode("ascii")
        key_id = fields[4].decode("ascii").upper()
        capabilities = frozenset(fields[11].decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise KeyringError("malformed GnuPG key record") from exc
    secret_state, secret_marker = _secret(fields[14])
    return _MutableKey(
        key_id=key_id,
        algorithm=algorithm,
        capabilities=capabilities,
        validity=validity,
        created=_timestamp(fields[5]),
        expires=_timestamp(fields[6]),
        secret_state=secret_state,
        secret_marker=secret_marker,
        is_primary=primary,
    )


def parse_colon_listing(
    listing: bytes | str, *, when: int | None = None
) -> tuple[Certificate, ...]:
    """Parse one `--with-colons --with-secret --list-keys` snapshot."""

    data = listing.encode("utf-8") if isinstance(listing, str) else listing
    now = int(time.time()) if when is None else when
    certificates: list[Certificate] = []
    current: _MutableCertificate | None = None
    pending: _MutableKey | None = None

    def finish() -> None:
        nonlocal current, pending
        if current is None:
            return
        if pending is not None and not pending.fingerprint:
            raise KeyringError("GnuPG key record was not followed by a fingerprint")
        certificates.append(current.freeze())
        current = None
        pending = None

    for raw_line in data.splitlines():
        if not raw_line:
            continue
        fields = raw_line.split(b":")
        record = fields[0]
        if not _RECORD.fullmatch(record):
            raise KeyringError("malformed GnuPG key listing")

        if record in {b"pub", b"sec"}:
            finish()
            pending = _new_key(fields, primary=True)
            current = _MutableCertificate(pending, [], [])
            continue

        if current is None:
            # Trust/configuration records before the first certificate are not
            # authority data. Orphan authority records are malformed.
            if record in {b"sub", b"ssb", b"fpr", b"uid"}:
                raise KeyringError("orphan GnuPG authority record")
            continue

        if record in {b"sub", b"ssb"}:
            if pending is not None and not pending.fingerprint:
                raise KeyringError("GnuPG key record was not followed by a fingerprint")
            pending = _new_key(fields, primary=False)
            current.subkeys.append(pending)
        elif record == b"fpr":
            if pending is None or pending.fingerprint or len(fields) < 10:
                raise KeyringError("unexpected GnuPG fingerprint record")
            try:
                pending.fingerprint = fields[9].decode("ascii").upper()
            except UnicodeDecodeError as exc:
                raise KeyringError("invalid GnuPG fingerprint record") from exc
        elif record == b"uid":
            if pending is not None and not pending.fingerprint:
                raise KeyringError("user ID preceded its key fingerprint")
            if len(fields) < 10:
                raise KeyringError("incomplete GnuPG user ID record")
            if _record_usable(fields[1], fields[6] if len(fields) > 6 else b"", now):
                label = _unescape_label(fields[9])
                if label:
                    current.uids.append(label)

    finish()
    primary_fingerprints = [certificate.primary_fingerprint for certificate in certificates]
    if len(primary_fingerprints) != len(set(primary_fingerprints)):
        raise KeyringError("duplicate GnuPG primary fingerprint")
    all_fingerprints = [
        key.fingerprint
        for certificate in certificates
        for key in (certificate.primary, *certificate.subkeys)
    ]
    if len(all_fingerprints) != len(set(all_fingerprints)):
        raise KeyringError("duplicate GnuPG key fingerprint")
    return tuple(certificates)


def _gpg_base(gpg_bin: str) -> list[str]:
    return [
        gpg_bin,
        "--no-options",
        "--batch",
        "--yes",
        "--no-tty",
        "--auto-key-locate",
        "clear",
        "--no-auto-key-retrieve",
        "--no-auto-key-import",
        "--disable-dirmngr",
    ]


def list_certificates(
    *,
    gpg_bin: str | None = None,
    homedir: str | os.PathLike[str] | None = None,
) -> tuple[Certificate, ...]:
    """Return one offline snapshot of public certificates and secret markers."""

    executable = gpg_bin or os.environ.get("SEALTEXT_GPG", "gpg")
    command = _gpg_base(executable)
    if homedir is not None:
        path = Path(homedir)
        if not path.is_absolute():
            raise KeyringError("GnuPG home must be an absolute path")
        command.extend(["--homedir", str(path)])
    command.extend(
        [
            "--with-colons",
            "--with-fingerprint",
            "--with-subkey-fingerprint",
            "--with-secret",
            "--fixed-list-mode",
            "--list-options",
            "show-unusable-subkeys",
            "--list-keys",
        ]
    )
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KeyringError("could not enumerate the local GnuPG keyring") from exc
    if result.returncode != 0:
        raise KeyringError("GnuPG keyring enumeration failed")
    return parse_colon_listing(result.stdout)


def recipient_identities(
    certificates: tuple[Certificate, ...], *, when: int | None = None
) -> tuple[Identity, ...]:
    result = [
        Identity(certificate.primary_fingerprint, certificate.label)
        for certificate in certificates
        if certificate.usable_encryption_keys(when=when)
    ]
    return tuple(sorted(result, key=lambda item: (item.label.casefold(), item.fingerprint)))


def signer_identities(
    certificates: tuple[Certificate, ...], *, when: int | None = None
) -> tuple[Identity, ...]:
    result: list[Identity] = []
    for certificate in certificates:
        keys = certificate.usable_secret_signing_keys(when=when)
        if not keys:
            continue
        state = "local" if any(key.secret_state == "local" for key in keys) else "token"
        result.append(
            Identity(certificate.primary_fingerprint, certificate.label, secret_state=state)
        )
    return tuple(sorted(result, key=lambda item: (item.label.casefold(), item.fingerprint)))


def list_identities(
    *,
    gpg_bin: str | None = None,
    gnupghome: str | os.PathLike[str] | None = None,
) -> tuple[tuple[Identity, ...], tuple[Identity, ...]]:
    """Return encryption recipients and locally configured signing identities."""

    certificates = list_certificates(gpg_bin=gpg_bin, homedir=gnupghome)
    return recipient_identities(certificates), signer_identities(certificates)
