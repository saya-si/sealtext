"""Local OpenPGP choices for the composer. Only the fingerprint selects a key."""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass

from .core import SealtextError
from .envelope import SIGNATURE_ALGORITHMS
from .gpg import _gpg_base

_SIGNING_IDS = {str(n).encode("ascii") for n in SIGNATURE_ALGORITHMS}


class KeyringError(SealtextError):
    """GnuPG failed or returned an inconsistent key listing."""


@dataclass(frozen=True)
class Identity:
    fingerprint: str
    label: str


@dataclass
class _Certificate:
    capabilities: bytes
    label: str = ""
    encrypt: bool = False
    sign: bool = False


def _label(raw: bytes) -> str:
    # Undo GnuPG's C quoting once, at the byte level. Keep line separators
    # and bidi overrides out of the single-line label.
    def unescape(match: re.Match[bytes]) -> bytes:
        if match[1]:
            return bytes([int(match[1], 16)])
        return b"\\" if match[0] == b"\\\\" else b" "

    raw = re.sub(rb"\\(?:x([a-fA-F0-9]{2})|[\\abtnvfre])", unescape, raw)
    text = "".join(c if c.isprintable() else " " for c in raw.decode("utf-8", "replace"))
    text = " ".join(text.split())
    return text if len(text) <= 120 else text[:119] + "…"


def _usable(fields: list[bytes], now: int) -> bool:
    # Unknown trust is normal for imported keys. UID trust is not authority.
    if fields[1] not in (b"-", b"o", b"q", b"m", b"f", b"u", b"s"):
        return False
    expires = fields[6]
    if expires and not re.fullmatch(rb"[0-9]{1,10}", expires):
        raise KeyringError("invalid expiration in GnuPG key listing")
    return not expires or int(expires) > now


def _parse(listing: bytes) -> tuple[tuple[Identity, ...], tuple[Identity, ...]]:
    now = int(time.time())
    certificates: dict[str, _Certificate] = {}
    primary = None
    key = None
    for line in listing.split(b"\n"):
        if not line:
            continue
        fields = line.split(b":")
        record = fields[0]
        if len(fields) < 2 or not re.fullmatch(rb"[a-z0-9]{3}", record):
            raise KeyringError("malformed GnuPG key listing")
        if record in (b"pub", b"sub"):
            if key is not None or len(fields) < 15 or (record == b"sub" and primary is None):
                raise KeyringError("incomplete GnuPG key record")
            key = fields
        elif record == b"fpr":
            # Revocation-key records can intervene before the fingerprint.
            if key is None or len(fields) < 10 or not re.fullmatch(
                rb"[0-9A-F]{40}(?:[0-9A-F]{24})?", fields[9]
            ):
                raise KeyringError("invalid GnuPG fingerprint record")
            fingerprint = fields[9].decode("ascii")
            if len(fingerprint) == 40 and key[4] != fields[9][-16:]:
                raise KeyringError("inconsistent GnuPG key ID and fingerprint")
            caps = key[11]
            if len(fingerprint) != 40 or b"D" in caps or not _usable(key, now):
                caps = b""
            if key[0] == b"pub":
                if fingerprint in certificates:
                    raise KeyringError("duplicate GnuPG primary fingerprint")
                primary = certificates[fingerprint] = _Certificate(caps)
            # Uppercase flags summarize the whole certificate. Require the
            # corresponding lowercase flag on a usable key of the right type.
            if b"E" in primary.capabilities and b"e" in caps and key[3] in (b"1", b"18"):
                primary.encrypt = True
            # Field 15 must confirm a local secret on this signing key.
            # '#' is a stub and a token serial alone cannot confirm presence.
            if (b"S" in primary.capabilities and b"s" in caps
                    and key[14] == b"+" and key[3] in _SIGNING_IDS):
                primary.sign = True
            key = None
        elif record == b"uid":
            if key is not None or primary is None or len(fields) < 10:
                raise KeyringError("invalid GnuPG user ID record")
            if not primary.label and _usable(fields, now):
                primary.label = _label(fields[9])
    if key is not None:
        raise KeyringError("missing GnuPG fingerprint record")

    recipients, signers = [], []
    for fingerprint, cert in certificates.items():
        identity = Identity(fingerprint, cert.label or "(no user ID)")
        if cert.encrypt:
            recipients.append(identity)
        if cert.sign:
            signers.append(identity)
    return tuple(recipients), tuple(signers)


def list_identities(
    *, gnupghome: str | os.PathLike[str] | None = None,
) -> tuple[tuple[Identity, ...], tuple[Identity, ...]]:
    """Return local recipients and signers from one snapshot of the configured home."""
    command = _gpg_base(os.environ.get("SEALTEXT_GPG", "gpg"))
    if gnupghome is not None:
        command.extend(["--homedir", os.fspath(gnupghome)])
    command.extend([
        "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint",
        "--with-secret", "--list-keys",
    ])
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise KeyringError("could not list local GnuPG keys") from exc
    return _parse(result.stdout)
