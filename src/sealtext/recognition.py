"""Recognize a Sealtext/OpenPGP envelope without decrypting its payload."""

from __future__ import annotations

import io
from dataclasses import asdict, dataclass

from .envelope import encrypted_envelope, read_armor
from .keyring import Certificate


@dataclass(frozen=True)
class RecipientMatch:
    key_id: str
    key_fingerprint: str
    primary_fingerprint: str
    label: str


@dataclass(frozen=True)
class Recognition:
    format: str
    ciphertext_sha256: str
    outer_encryption_profile: str
    recipient_key_ids: tuple[str, ...]
    hidden_recipient_count: int
    local_matches: tuple[RecipientMatch, ...]

    def metadata(self) -> dict[str, object]:
        result = asdict(self)
        result["ciphertext_sha256"] = f"sha256:{self.ciphertext_sha256}"
        result["local_recipient"] = bool(self.local_matches)
        return result


def recognize_envelope(
    data: bytes, secret_certificates: tuple[Certificate, ...]
) -> Recognition:
    source = io.BytesIO(data)
    packets = io.BytesIO()
    digest = read_armor(source, packets)
    envelope = encrypted_envelope(packets)

    local_by_id: dict[str, list[RecipientMatch]] = {}
    for certificate in secret_certificates:
        for key in certificate.usable_secret_encryption_keys():
            local_by_id.setdefault(key.key_id, []).append(
                RecipientMatch(
                    key_id=key.key_id,
                    key_fingerprint=key.fingerprint,
                    primary_fingerprint=certificate.primary_fingerprint,
                    label=certificate.label,
                )
            )

    hidden = sum(key_id == "0000000000000000" for key_id in envelope.recipient_key_ids)
    matches: list[RecipientMatch] = []
    seen: set[tuple[str, str]] = set()
    for key_id in envelope.recipient_key_ids:
        for match in local_by_id.get(key_id, ()):
            marker = (match.primary_fingerprint, match.key_fingerprint)
            if marker not in seen:
                matches.append(match)
                seen.add(marker)

    return Recognition(
        format="sealtext/1-envelope",
        ciphertext_sha256=digest,
        outer_encryption_profile=envelope.profile,
        recipient_key_ids=envelope.recipient_key_ids,
        hidden_recipient_count=hidden,
        local_matches=tuple(matches),
    )
