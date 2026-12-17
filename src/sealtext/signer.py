"""Offline, caller-pinned public certificates. Never use a UID as authority."""
from __future__ import annotations

import hashlib
from io import BytesIO
import os
from pathlib import Path
import stat
import subprocess
from dataclasses import dataclass

from .core import PolicyError, normalize_fingerprint
from .envelope import _packets, read_armor
from .gpg import VerificationError, _gpg_base
from .keyring import parse_colon_listing

MAX_CERTIFICATE = 1024 * 1024


def read_local(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PolicyError("select a regular local certificate file")
            data = stream.read(MAX_CERTIFICATE + 1)
    except OSError as exc:
        raise PolicyError("cannot read local signer certificate") from exc
    if not data or len(data) > MAX_CERTIFICATE:
        raise PolicyError("empty or oversized signer certificate")
    return data


def public_packets(data: bytes) -> bytes:
    if data.startswith(b"-----BEGIN"):
        packets = BytesIO()
        read_armor(BytesIO(data), packets, public_key=True)
        data = packets.getvalue()
    # Check every packet before giving GnuPG even a temporary import.
    tags = [tag for tag, _ in _packets(BytesIO(data))]
    if tags[:1] != [6] or any(tag not in (2, 13, 14, 17) for tag in tags[1:]):
        raise PolicyError("expected exactly one transferable public certificate")
    return data


@dataclass(frozen=True)
class PinnedSigner:
    primary: str
    path: Path
    sha256: str
    packets: bytes

    @classmethod
    def load(cls, path: Path, primary: str, expected_digest: str | None):
        primary = normalize_fingerprint(primary)
        data = read_local(path)
        digest = hashlib.sha256(data).hexdigest()
        if expected_digest is not None and digest != expected_digest.lower():
            raise PolicyError("signer certificate SHA-256 mismatch")
        return cls(primary, path.absolute(), digest, public_packets(data))

    def import_public(self, gpg: str, home: str | None = None):
        command = _gpg_base(gpg) + ["--no-autostart", "--no-auto-check-trustdb"]
        if home is not None:
            command.extend(["--homedir", home])
        result = subprocess.run(
            command + ["--no-armor", "--import-options",
                       "import-minimal,keep-ownertrust", "--import"],
            input=self.packets, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if result.returncode:
            raise VerificationError("public certificate import failed")

    def validate(self, gpg: str, home: str, signing_id: str) -> str:
        self.import_public(gpg, home)
        result = subprocess.run(
            _gpg_base(gpg) + ["--homedir", home, "--no-autostart", "--with-colons",
                              "--with-subkey-fingerprint", "--list-options",
                              "show-unusable-subkeys", "--list-keys"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        certs = parse_colon_listing(result.stdout)
        if result.returncode or len(certs) != 1 or certs[0].primary_fingerprint != self.primary:
            raise VerificationError("certificate does not match the pinned primary")
        matches = [key.fingerprint for key in certs[0].usable_signing_keys()
                   if key.key_id == signing_id]
        if len(matches) != 1:
            raise VerificationError("no unique usable signing key bound to the pinned primary")
        return matches[0]
