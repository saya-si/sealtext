"""Check the Sealtext subset of OpenPGP framing. GnuPG handles all cryptography."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

from .core import FormatError

# RFC 4880 algorithm numbers, with the widely deployed EdDSALegacy signature.
SIGNATURE_ALGORITHMS = {1, 19, 22}
HASH_ALGORITHMS = {8, 9, 10}


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Authenticated-encryption framing visible outside the signed payload."""

    recipient_key_ids: tuple[str, ...]
    profile: str
    cipher_algorithm: int
    aead_algorithm: int | None = None


def _crc24(crc: int, data: bytes) -> int:
    """OpenPGP armor's optional transport checksum (RFC 4880 §6.1)."""
    for octet in data:
        crc ^= octet << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc


def read_armor(source: BinaryIO, packets: BinaryIO, *, label: bytes = b"MESSAGE") -> str:
    """Decode one message and hash its exact input, including line endings.

    GnuPG 2.2 and 2.4 can mistake the end delimiter for data when the
    optional checksum is absent and the last Base64 line has no padding.
    """
    digest = hashlib.sha256()

    def line() -> bytes:
        raw = source.readline(1027)
        digest.update(raw)
        return raw.removesuffix(b"\r\n").removesuffix(b"\n")

    if line() != b"-----BEGIN PGP " + label + b"-----":
        raise FormatError("unexpected OpenPGP armor type")
    while header := line():
        if len(header) > 1024 or not re.fullmatch(rb"[A-Za-z0-9-]+: [ -~]*", header):
            raise FormatError("invalid OpenPGP armor header")

    crc = 0xB704CE
    data = line()
    while re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", data):
        if len(data) > 76 or len(data) % 4:
            raise FormatError("invalid OpenPGP armor line length")
        decoded = base64.b64decode(data, validate=True)
        if base64.b64encode(decoded) != data:
            raise FormatError("noncanonical OpenPGP armor padding")
        packets.write(decoded)
        crc = _crc24(crc, decoded)
        padded = data.endswith(b"=")
        data = line()
        if padded:
            break
    if not packets.tell():
        raise FormatError("missing OpenPGP armor data")
    if data.startswith(b"="):
        if data[1:] != base64.b64encode(crc.to_bytes(3, "big")):
            raise FormatError("invalid OpenPGP armor checksum")
        data = line()
    if data != b"-----END PGP " + label + b"-----" or source.read(1):
        raise FormatError("expected a single complete OpenPGP armor block")
    packets.seek(0)
    return digest.hexdigest()


def _read(stream: BinaryIO, count: int) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise FormatError("truncated OpenPGP packet")
    return data


def _length(stream: BinaryIO) -> tuple[int, bool]:
    """New-format body length and partial flag (RFC 4880 §4.2.2)."""
    first = _read(stream, 1)[0]
    if first < 192:
        return first, False
    if first < 224:
        return 192 + ((first - 192) << 8) + _read(stream, 1)[0], False
    if first < 255:
        return 1 << (first & 31), True
    return int.from_bytes(_read(stream, 4), "big"), False


def _packets(stream: BinaryIO) -> Iterator[tuple[int, bytes]]:
    """Read only packet tags and short prefixes. Never allocate a packet's length."""
    end = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    while stream.tell() < end:
        first = _read(stream, 1)[0]
        if not first & 0x80:
            raise FormatError("invalid OpenPGP packet tag")
        if first & 0x40:
            tag = first & 63
            size, partial = _length(stream)
            if partial and tag not in (11, 18, 20):
                raise FormatError("invalid partial OpenPGP length")
        else:
            tag = (first >> 2) & 15
            if first & 3 == 3:
                raise FormatError("indeterminate OpenPGP length")
            size = int.from_bytes(_read(stream, 1 << (first & 3)), "big")
            partial = False

        # A partial packet may begin with a one-byte chunk. Accumulate a small
        # prefix across chunks rather than assuming the first chunk contains
        # the packet's complete fixed header. Never allocate the packet body.
        prefix = bytearray()
        while True:
            take = min(size, 14 - len(prefix))
            if take:
                prefix.extend(_read(stream, take))
            stream.seek(size - take, os.SEEK_CUR)
            if not partial:
                break
            size, partial = _length(stream)
        if stream.tell() > end:
            raise FormatError("truncated OpenPGP packet body")
        yield tag, bytes(prefix)
    stream.seek(0)


def encrypted_envelope(stream: BinaryIO) -> EncryptedEnvelope:
    """Require public-key recipients and one supported encrypted-data packet.

    GnuPG 2.4.4 can emit the pre-RFC-9580 tag-20 OCB packet when a certificate
    advertises AEAD, even under ``--rfc4880``. Later GnuPG versions commonly
    emit the RFC-4880 tag-18 MDC packet for the same operation. Sealtext 1
    accepts both as outer carriers; GnuPG still performs the cryptographic
    integrity check before any signed payload is parsed or released.
    """
    recipients: list[str] = []
    profile: tuple[str, int, int | None] | None = None
    for tag, header in _packets(stream):
        if profile is None and tag == 1 and len(header) >= 10 and header[0] == 3:
            if header[9] not in (1, 18):
                raise FormatError("expected RSA or ECDH recipient")
            recipients.append(header[1:9].hex().upper())
        elif profile is None and tag == 18 and header.startswith(b"\x01"):
            profile = ("seipd-v1-mdc", 0, None)
        elif (
            profile is None
            and tag == 20
            and len(header) >= 4
            and header[0] == 1
            and header[1] in (7, 8, 9)
            and header[2] == 2
            and header[3] <= 56
        ):
            # Draft AEAD Encrypted Data Packet v1, OCB mode. This is the packet
            # emitted by GnuPG 2.4.4 for AEAD-advertising v4 certificates.
            profile = ("aead-v1-ocb", header[1], header[2])
        else:
            raise FormatError("unsupported OpenPGP envelope packet")
    if not recipients or profile is None:
        raise FormatError("expected public-key recipients and integrity-protected ciphertext")
    name, cipher, aead = profile
    return EncryptedEnvelope(tuple(recipients), name, cipher, aead)


def encrypted_recipients(stream: BinaryIO) -> tuple[str, ...]:
    """Compatibility helper returning the visible recipient key IDs only."""
    return encrypted_envelope(stream).recipient_key_ids


def check_signed_message(stream: BinaryIO) -> str:
    """Check the unwrapped packet sequence before GnuPG verifies the signature."""
    packets = _packets(stream)
    ops, one_pass = next(packets, (None, b""))
    literal, data = next(packets, (None, b""))
    sig, signature = next(packets, (None, b""))
    if (ops, literal, sig) != (4, 11, 2) or next(packets, None) is not None:
        raise FormatError("expected one uncompressed one-pass signed message")
    if not data.startswith(b"b"):
        raise FormatError("expected binary OpenPGP literal data")
    if (
        len(one_pass) != 13 or one_pass[:2] != b"\x03\x00" or one_pass[-1] != 1
        or one_pass[2] not in HASH_ALGORITHMS or one_pass[3] not in SIGNATURE_ALGORITHMS
        or signature[:4] != bytes((4, 0, one_pass[3], one_pass[2]))
    ):
        raise FormatError("expected matching v3 one-pass and v4 binary SHA-2 signature")
    return one_pass[4:12].hex().upper()


def check_public_certificate(stream: BinaryIO) -> None:
    """Reject containers, secret/trust packets and extra primaries before GPG."""
    packets = _packets(stream)
    tag, primary = next(packets, (None, b""))
    if tag != 6 or not primary.startswith(b"\x04"):
        raise FormatError("expected one v4 public certificate")
    for tag, prefix in packets:
        if tag not in (2, 13, 14, 17) or not prefix:
            raise FormatError("unexpected packet in public certificate")
