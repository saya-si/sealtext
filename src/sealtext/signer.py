"""Offline recovery from an explicitly selected, fingerprint-pinned export."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .core import PolicyError, normalize_fingerprint
from .envelope import check_public_certificate, read_armor
from .keyring import _gpg_base, parse_colon_listing

MAX_CERTIFICATE = 4 * 1024 * 1024


def _public_gpg(gpg: str, home: str | None, *args: str, data: bytes = b"") -> bytes:
    command = _gpg_base(gpg) + ["--no-autostart", "--no-auto-check-trustdb"]
    if home is not None:
        command.extend(["--homedir", home])
    result = subprocess.run(
        [*command, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    if result.returncode:
        raise PolicyError("GnuPG refused the public certificate")
    return result.stdout


def _import(gpg: str, home: str | None, packets: bytes) -> None:
    _public_gpg(
        gpg, home, "--no-armor", "--import-options",
        "keep-ownertrust,fast-import,self-sigs-only", "--import", data=packets,
    )


@dataclass(frozen=True)
class SignerCertificate:
    path: Path
    issuer: str
    sha256: str | None = None
    permanent: bool = False

    def read(self) -> tuple[bytes, str]:
        # Hash and validate the same bounded snapshot that will be imported.
        try:
            with open(self.path, "rb", opener=lambda p, f: os.open(p, f | os.O_NONBLOCK)) as src:
                if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                    raise PolicyError("select a regular public certificate file")
                raw = src.read(MAX_CERTIFICATE + 1)
        except OSError as exc:
            raise PolicyError("cannot read the selected public certificate") from exc
        if len(raw) > MAX_CERTIFICATE:
            raise PolicyError("public certificate exceeds 4 MiB")
        digest = hashlib.sha256(raw).hexdigest()
        if self.sha256 is not None and digest != self.sha256.lower():
            raise PolicyError("certificate SHA-256 mismatch")
        if self.permanent and not self.sha256:
            raise PolicyError("confirm import with the reviewed certificate SHA-256")
        if raw.startswith(b"-----"):
            packets = io.BytesIO()
            read_armor(io.BytesIO(raw), packets, label=b"PUBLIC KEY BLOCK")
        else:
            packets = io.BytesIO(raw)
        check_public_certificate(packets)
        return packets.getvalue(), digest

    def stage(self, gpg: str, home: str, claim: str, signing_id: str) -> tuple[bytes, str, str]:
        pin = normalize_fingerprint(self.issuer)
        if not re.fullmatch("[A-F0-9]{40}", pin) or pin != claim:
            raise PolicyError("expected primary does not match the unverified issuer")
        packets, digest = self.read()
        _import(gpg, home, packets)

        def signing_key() -> str:
            listing = _public_gpg(
                gpg, home, "--with-colons", "--with-fingerprint",
                "--with-subkey-fingerprint", "--list-keys",
            )
            certs = parse_colon_listing(listing)
            if len(certs) != 1 or certs[0].primary_fingerprint != pin:
                raise PolicyError("certificate does not match the pinned primary")
            keys = [k for k in certs[0].usable_signing_keys() if k.key_id == signing_id]
            if len(keys) != 1:
                raise PolicyError("no unique usable signing key bound to the pinned primary")
            return keys[0].fingerprint

        key = signing_key()
        # A stale export must not hide a locally known revocation or expiry.
        existing = _public_gpg(gpg, None, "--export", pin)
        if existing:
            _import(gpg, home, existing)
            if signing_key() != key:
                raise PolicyError("local signing key binding conflicts with certificate")
        return packets, digest, key

    def import_public(self, gpg: str, packets: bytes) -> None:
        if not self.permanent:
            raise PolicyError("permanent import was not confirmed")
        _import(gpg, None, packets)
