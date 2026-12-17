from __future__ import annotations

import codecs
import os
import subprocess
import tempfile
from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO, Mapping

if TYPE_CHECKING:
    from .signer import PinnedSigner

from .core import (
    CHUNK_SIZE,
    FormatError,
    ParsedPayload,
    PlatformError,
    SealtextError,
    canonical_prefix,
    normalize_fingerprint,
    parse_payload_fd,
)
from .envelope import (
    HASH_ALGORITHMS,
    SIGNATURE_ALGORITHMS,
    EncryptedEnvelope,
    check_signed_message,
    encrypted_envelope,
    read_armor,
)
from .recipients import Certificate, certificates, compare_recipients


class CryptoError(SealtextError):
    """GnuPG could not complete the requested cryptographic operation."""


class VerificationError(SealtextError):
    """A decrypted object did not satisfy Sealtext verification rules."""


class MissingSigner(VerificationError):
    def __init__(self, claimed: str, signing_id: str):
        self.claimed = claimed
        self.signing_id = signing_id
        super().__init__(
            "Ciphertext is locally decryptable. Signer certificate is missing. "
            f"Claimed issuer (unverified): {claimed}. Signing key ID (advisory): {signing_id}. "
            "No plaintext has been released."
        )


@dataclass
class VerifiedObject:
    fd: int
    parsed: ParsedPayload
    signing_key_fingerprint: str
    signer_primary_fingerprint: str
    ciphertext_sha256: str
    outer_recipient_key_ids: tuple[str, ...]
    outer_encryption_profile: str
    recipient_comparison: dict[str, object]

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "VerifiedObject":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def metadata(self) -> dict[str, object]:
        return {
            "format": "sealtext/1",
            "headers": dict(self.parsed.headers),
            "verified_signer_fingerprint": self.signer_primary_fingerprint,
            "verified_signing_key_fingerprint": self.signing_key_fingerprint,
            "outer_recipient_key_ids": list(self.outer_recipient_key_ids),
            "outer_encryption_profile": self.outer_encryption_profile,
            "recipient_comparison": self.recipient_comparison,
            "ciphertext_sha256": f"sha256:{self.ciphertext_sha256}",
            "body_sha256": f"sha256:{self.parsed.body_sha256}",
            "body_bytes": self.parsed.body_length,
        }


def _memfile(name: str, *, buffering: int = 0) -> BinaryIO:
    if not hasattr(os, "memfd_create"):
        raise PlatformError(
            "this pre-alpha implementation requires Linux memfd_create; "
            "it will not silently fall back to a persistent plaintext temporary file"
        )
    return os.fdopen(os.memfd_create(name), "w+b", buffering=buffering)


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
    ]


def _local_certificates(gpg_bin: str) -> dict[str, Certificate]:
    # Keep decrypted recipient declarations (including hidden recipients)
    # out of subprocess arguments. Match the local listing in memory.
    try:
        result = subprocess.run(
            _gpg_base(gpg_bin) + [
                "--with-colons", "--with-fingerprint", "--with-subkey-fingerprint",
                "--list-options", "show-unusable-subkeys", "--list-keys",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CryptoError(f"GnuPG executable not found: {gpg_bin}") from exc
    return certificates(result.stdout) if result.returncode == 0 else {}


Status = dict[str, list[list[str]]]


def _one(records: Status, tag: str) -> list[str]:
    entries = records.get(tag, [])
    if len(entries) != 1:
        raise VerificationError(f"expected exactly one {tag} status, observed {len(entries)}")
    return entries[0]


def _write_payload(stream: BinaryIO, prefix: bytes, body: BinaryIO) -> None:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    try:
        stream.write(prefix)
        while chunk := body.read(CHUNK_SIZE):
            if not isinstance(chunk, bytes):
                raise FormatError("body stream must yield bytes")
            decoder.decode(chunk, final=False)
            stream.write(chunk)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError as exc:
        raise FormatError("body is not valid UTF-8") from exc


def _run_gpg(
    gpg_bin: str, args: list[str], source: BinaryIO, output: BinaryIO, *,
    prefix: bytes | None = None, signing_id: str | None = None,
) -> Status:
    # Never parse human diagnostics or key user IDs as machine status. Separate
    # anonymous files also avoid a pipe deadlock while streaming a large body.
    with _memfile("sealtext-status", buffering=-1) as status, _memfile("sealtext-diagnostics") as errors:
        fd = status.fileno()
        try:
            with subprocess.Popen(
                _gpg_base(gpg_bin) + ["--status-fd", str(fd), *args],
                pass_fds=(fd,),
                stdin=source if prefix is None else subprocess.PIPE,
                stdout=output,
                stderr=errors,
            ) as process:
                if prefix is not None:
                    assert process.stdin is not None
                    with process.stdin:
                        _write_payload(process.stdin, prefix, source)
        except FileNotFoundError as exc:
            raise CryptoError(f"GnuPG executable not found: {gpg_bin}") from exc
        except OSError as exc:
            raise CryptoError(f"could not process GnuPG input: {exc}") from exc

        records: Status = {}
        status.seek(0)
        for raw in status:
            if raw.startswith(b"[GNUPG:] "):
                tag, *fields = raw.removeprefix(b"[GNUPG:] ").decode("utf-8", "replace").split()
                records.setdefault(tag, []).append(fields)
        fatal = records.keys() & {
            "BADMDC", "ERRMDC", "BADSIG", "DECRYPTION_FAILED", "ERRSIG", "FAILURE",
            "NODATA", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "BADARMOR",
        }
        if (signing_id and process.returncode == 2
                and fatal - {"FAILURE"} == {"ERRSIG", "NO_PUBKEY"}
                and all(row[:1] == ["gpg-exit"] for row in records.get("FAILURE", []))):
            error = _one(records, "ERRSIG")
            if (len(error) >= 6 and error[0] == signing_id and error[5] == "9"
                    and _one(records, "NO_PUBKEY") == [signing_id]
                    and _one(records, "PLAINTEXT")[:1] == ["62"]
                    and not ({"VALIDSIG", "GOODSIG"} & records.keys())):
                _one(records, "NEWSIG")
                # Extract only a canonical fingerprint. Never expose parser diagnostics,
                # unverified context, body, or a GnuPG filename on this path.
                try:
                    claimed = parse_payload_fd(output.fileno()).headers["issuer-fingerprint"]
                except FormatError:
                    raise VerificationError("invalid unverified payload") from None
                raise MissingSigner(claimed, signing_id)
        if process.returncode or fatal:
            if signing_id:
                raise VerificationError("OpenPGP signature verification failed")
            errors.seek(max(0, errors.tell() - 4096))
            detail = errors.read().decode("utf-8", "replace").strip()
            reason = ", ".join(sorted(fatal)) or f"exit {process.returncode}"
            raise CryptoError(f"GnuPG failed ({reason}): {detail}")
        output.seek(0)
        return records


def seal_to_stream(
    *,
    headers: Mapping[str, str],
    body_stream: BinaryIO,
    output_stream: BinaryIO,
    gpg_bin: str = "gpg",
) -> None:
    prefix = canonical_prefix(headers)
    signer = headers["issuer-fingerprint"]
    recipients = headers["recipient-fingerprints"].split(",")
    requested = [signer, *recipients]
    local = _local_certificates(gpg_bin)
    if any(len(fingerprint) != 40 for fingerprint in requested):
        raise CryptoError("this OpenPGP profile requires v4 primary keys")
    if set(requested) - local.keys():
        raise CryptoError("signer and recipients must be locally available primary-key fingerprints")

    args = [
        "--rfc4880", "--trust-model", "always", "--no-encrypt-to",
        "--compress-algo", "none", "--cipher-algo", "AES256",
        "--personal-digest-preferences", "SHA512 SHA384 SHA256",
        "--armor", "--local-user", signer, "--sign",
    ]
    for recipient in recipients:
        args.extend(["--recipient", recipient])
    args.extend(["--encrypt", "--output", "-"])

    with (
        _memfile("sealtext-ciphertext", buffering=-1) as armor,
        _memfile("sealtext-packets") as packets,
    ):
        records = _run_gpg(gpg_bin, args, body_stream, armor, prefix=prefix)
        signature = _one(records, "SIG_CREATED")
        _one(records, "END_ENCRYPTION")
        if (
            len(signature) < 6
            or signature[0] != "S"
            or signature[1] not in map(str, SIGNATURE_ALGORITHMS)
            or signature[2] not in map(str, HASH_ALGORITHMS)
            or signature[3] != "00"
            or signature[5] not in local[signer].signing_keys
        ):
            raise CryptoError("GnuPG did not produce the requested binary signature")
        read_armor(armor, packets)
        envelope = encrypted_envelope(packets)
        if compare_recipients(
            recipients, envelope.recipient_key_ids, local
        )["status"] != "consistent":
            raise CryptoError("GnuPG did not encrypt to the requested visible recipients")
        armor.seek(0)
        while chunk := armor.read(CHUNK_SIZE):
            output_stream.write(chunk)
        output_stream.flush()


def _parse_valid_signature(records: Status) -> tuple[str, str]:
    _one(records, "NEWSIG")
    _one(records, "GOODSIG")
    fields = _one(records, "VALIDSIG")
    if len(fields) < 10 or fields[4] != "4" or fields[8] != "00":
        raise VerificationError("expected a v4 binary signature with a primary fingerprint")
    try:
        return normalize_fingerprint(fields[0]), normalize_fingerprint(fields[9])
    except FormatError as exc:
        raise VerificationError("invalid verified signing or primary fingerprint") from exc


def _check_encryption_status(envelope: EncryptedEnvelope, records: Status) -> None:
    """Bind GnuPG's verified cipher status to the parsed outer profile."""
    for tag in ("DECRYPTION_KEY", "DECRYPTION_OKAY", "GOODMDC", "END_DECRYPTION"):
        _one(records, tag)
    info = _one(records, "DECRYPTION_INFO")
    if envelope.profile == "seipd-v1-mdc":
        valid = (
            len(info) >= 2
            and info[0] == "2"
            and info[1] in {"7", "8", "9"}
            and info[2:] in ([], ["0"])
        )
    elif envelope.profile == "aead-v1-ocb":
        valid = (
            len(info) == 3
            and info[0] == "0"
            and info[1] == str(envelope.cipher_algorithm)
            and info[2] == str(envelope.aead_algorithm)
        )
    else:  # Defensive: encrypted_envelope() only constructs supported profiles.
        valid = False
    if not valid:
        raise VerificationError(
            f"GnuPG encryption status does not match {envelope.profile}"
        )


def _verify_signed(
    gpg_bin: str, signed: BinaryIO, plaintext: BinaryIO,
    signing_id: str, home: str | None = None,
) -> tuple[str, str, ParsedPayload]:
    signed.seek(0)
    plaintext.seek(0)
    plaintext.truncate()
    options = ["--homedir", home, "--no-autostart"] if home else []
    records = _run_gpg(gpg_bin, [*options, "--no-armor", "--decrypt"], signed, plaintext,
                       signing_id=signing_id)
    if _one(records, "PLAINTEXT")[:1] != ["62"]:
        raise VerificationError("expected one binary literal")
    signing, primary = _parse_valid_signature(records)
    if len(signing) != 40 or signing_id != signing[-16:]:
        raise VerificationError("one-pass signature key ID does not match the signing key")
    try:
        parsed = parse_payload_fd(plaintext.fileno())
    except FormatError:
        raise VerificationError("invalid signed Sealtext context") from None
    if parsed.headers["issuer-fingerprint"] != primary:
        raise VerificationError(
            "signed issuer-fingerprint does not match the verified OpenPGP primary key"
        )
    return signing, primary, parsed


def decrypt_and_verify(
    *,
    input_stream: BinaryIO,
    gpg_bin: str = "gpg",
    candidate: PinnedSigner | None = None,
    import_signer: bool = False,
) -> VerifiedObject:
    with (
        _memfile("sealtext-packets") as packets,
        _memfile("sealtext-signed") as signed,
        _memfile("sealtext-verified-plaintext") as plaintext,
    ):
        digest = read_armor(input_stream, packets)
        envelope = encrypted_envelope(packets)

        # Unwrap once so we can enforce the inner packet profile without
        # asking GnuPG to decompress or recursively decrypt arbitrary input.
        records = _run_gpg(gpg_bin, ["--no-armor", "--unwrap", "--decrypt"], packets, signed)
        _check_encryption_status(envelope, records)

        signing_id = check_signed_message(signed)
        try:
            verified = _verify_signed(gpg_bin, signed, plaintext, signing_id)
        except MissingSigner as missing:
            if candidate is None:
                raise
            if candidate.primary != missing.claimed:
                raise VerificationError("pin does not match the unverified issuer") from None

        if candidate is not None:
            # Only the already unwrapped signed packets enter this verification.
            # The disposable home never receives recipient decryption authority.
            with tempfile.TemporaryDirectory(prefix="sealtext-signer-") as home:
                expected = candidate.validate(gpg_bin, home, signing_id)
                verified = _verify_signed(gpg_bin, signed, plaintext, signing_id, home)
                if verified[:2] != (expected, candidate.primary):
                    raise VerificationError("signature does not match pinned certificate")
                if import_signer:
                    candidate.import_verified(gpg_bin, home)
            if import_signer:
                verified = _verify_signed(gpg_bin, signed, plaintext, signing_id)
                if verified[:2] != (expected, candidate.primary):
                    raise VerificationError("local verification differs after public import")

        signing_fingerprint, primary_fingerprint, parsed = verified
        declared = parsed.headers["recipient-fingerprints"].split(",")
        comparison = compare_recipients(
            declared, envelope.recipient_key_ids, _local_certificates(gpg_bin)
        )
        return VerifiedObject(
            fd=os.dup(plaintext.fileno()),
            parsed=parsed,
            signing_key_fingerprint=signing_fingerprint,
            signer_primary_fingerprint=primary_fingerprint,
            ciphertext_sha256=digest,
            outer_recipient_key_ids=envelope.recipient_key_ids,
            outer_encryption_profile=envelope.profile,
            recipient_comparison=comparison,
        )
