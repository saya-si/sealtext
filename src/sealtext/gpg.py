from __future__ import annotations

import codecs
import hashlib
import os
import subprocess
from dataclasses import dataclass
from typing import BinaryIO, Mapping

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


class CryptoError(SealtextError):
    """GnuPG could not complete the requested cryptographic operation."""


class VerificationError(SealtextError):
    """A decrypted object did not satisfy Sealtext verification rules."""


@dataclass
class VerifiedObject:
    fd: int
    parsed: ParsedPayload
    signing_key_fingerprint: str
    signer_primary_fingerprint: str
    ciphertext_sha256: str
    outer_recipient_key_ids: tuple[str, ...]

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
            "ciphertext_sha256": f"sha256:{self.ciphertext_sha256}",
            "body_sha256": f"sha256:{self.parsed.body_sha256}",
            "body_bytes": self.parsed.body_length,
        }


def _memfd(name: str) -> int:
    if not hasattr(os, "memfd_create"):
        raise PlatformError(
            "this pre-alpha implementation requires Linux memfd_create; "
            "it will not silently fall back to a persistent plaintext temporary file"
        )
    flags = getattr(os, "MFD_CLOEXEC", 0)
    return os.memfd_create(name, flags=flags)


def _gpg_base(gpg_bin: str) -> list[str]:
    return [
        gpg_bin,
        "--no-options",
        "--batch",
        "--yes",
        "--no-tty",
        "--status-fd",
        "2",
        "--auto-key-locate",
        "clear",
        "--no-auto-key-retrieve",
    ]


def _status_records(stderr: bytes) -> list[tuple[str, tuple[str, ...]]]:
    records: list[tuple[str, tuple[str, ...]]] = []
    for raw_line in stderr.splitlines():
        prefix = b"[GNUPG:] "
        if not raw_line.startswith(prefix):
            continue
        text = raw_line[len(prefix) :].decode("utf-8", errors="replace")
        fields = text.split()
        if fields:
            records.append((fields[0], tuple(fields[1:])))
    return records


def _diagnostic(stderr: bytes) -> str:
    lines = []
    for raw_line in stderr.splitlines():
        if raw_line.startswith(b"[GNUPG:] "):
            continue
        line = raw_line.decode("utf-8", errors="replace").strip()
        if line:
            lines.append(line)
    if not lines:
        return "no additional GnuPG diagnostic was emitted"
    return "\n".join(lines[-20:])[-4096:]


def _copy_fd_to_stream(fd: int, output: BinaryIO) -> None:
    duplicate = os.dup(fd)
    with os.fdopen(duplicate, "rb", closefd=True) as stream:
        stream.seek(0)
        while chunk := stream.read(CHUNK_SIZE):
            output.write(chunk)
    output.flush()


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

    ciphertext_fd = _memfd("sealtext-ciphertext")
    try:
        ciphertext_output = os.fdopen(os.dup(ciphertext_fd), "wb", closefd=True)
        args = _gpg_base(gpg_bin) + [
            "--trust-model",
            "always",
            "--compress-algo",
            "none",
            "--armor",
            "--local-user",
            signer,
            "--sign",
        ]
        for recipient in recipients:
            args.extend(["--recipient", recipient])
        args.extend(["--encrypt", "--output", "-"])

        try:
            process = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=ciphertext_output,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            ciphertext_output.close()
            raise CryptoError(f"GnuPG executable not found: {gpg_bin}") from exc

        assert process.stdin is not None
        assert process.stderr is not None
        decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        write_error: Exception | None = None

        try:
            process.stdin.write(prefix)
            while chunk := body_stream.read(CHUNK_SIZE):
                if not isinstance(chunk, bytes):
                    raise FormatError("body stream must yield bytes")
                decoder.decode(chunk, final=False)
                process.stdin.write(chunk)
            decoder.decode(b"", final=True)
        except (BrokenPipeError, OSError, UnicodeDecodeError, FormatError) as exc:
            write_error = exc
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

        stderr = process.stderr.read()
        return_code = process.wait()
        ciphertext_output.close()

        if write_error is not None:
            if isinstance(write_error, UnicodeDecodeError):
                raise FormatError("body is not valid UTF-8") from write_error
            if isinstance(write_error, FormatError):
                raise write_error
            raise CryptoError(
                f"could not stream plaintext to GnuPG: {write_error}; {_diagnostic(stderr)}"
            ) from write_error

        records = _status_records(stderr)
        tags = {tag for tag, _ in records}
        if return_code != 0 or "SIG_CREATED" not in tags or "END_ENCRYPTION" not in tags:
            raise CryptoError(
                f"GnuPG failed to sign and encrypt the object (exit {return_code}): "
                f"{_diagnostic(stderr)}"
            )

        _copy_fd_to_stream(ciphertext_fd, output_stream)
    finally:
        os.close(ciphertext_fd)


def _copy_ciphertext_to_memfd(input_stream: BinaryIO) -> tuple[int, str]:
    fd = _memfd("sealtext-input-ciphertext")
    digest = hashlib.sha256()
    try:
        with os.fdopen(os.dup(fd), "wb", closefd=True) as output:
            while chunk := input_stream.read(CHUNK_SIZE):
                if not isinstance(chunk, bytes):
                    raise FormatError("ciphertext input stream must yield bytes")
                digest.update(chunk)
                output.write(chunk)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd, digest.hexdigest()
    except Exception:
        os.close(fd)
        raise


def _parse_valid_signature(
    records: list[tuple[str, tuple[str, ...]]],
) -> tuple[str, str]:
    valid = [fields for tag, fields in records if tag == "VALIDSIG"]
    if len(valid) != 1:
        raise VerificationError(
            f"sealtext/1 requires exactly one valid OpenPGP signature; observed {len(valid)}"
        )

    fields = valid[0]
    if not fields:
        raise VerificationError("GnuPG emitted an incomplete VALIDSIG status record")

    try:
        signing_fingerprint = normalize_fingerprint(fields[0])
    except FormatError as exc:
        raise VerificationError("GnuPG emitted an invalid signing-key fingerprint") from exc

    primary_fingerprint = signing_fingerprint
    # GnuPG's final VALIDSIG field is the primary-key fingerprint when a signing
    # subkey was used. Older implementations may omit it.
    if len(fields) >= 10:
        try:
            primary_fingerprint = normalize_fingerprint(fields[9])
        except FormatError:
            primary_fingerprint = signing_fingerprint

    return signing_fingerprint, primary_fingerprint


def decrypt_and_verify(
    *,
    input_stream: BinaryIO,
    gpg_bin: str = "gpg",
) -> VerifiedObject:
    ciphertext_fd, ciphertext_digest = _copy_ciphertext_to_memfd(input_stream)
    plaintext_fd = _memfd("sealtext-verified-plaintext")

    try:
        ciphertext_input = os.fdopen(os.dup(ciphertext_fd), "rb", closefd=True)
        plaintext_output = os.fdopen(os.dup(plaintext_fd), "wb", closefd=True)
        try:
            result = subprocess.run(
                _gpg_base(gpg_bin) + ["--decrypt"],
                stdin=ciphertext_input,
                stdout=plaintext_output,
                stderr=subprocess.PIPE,
                check=False,
            )
        except FileNotFoundError as exc:
            raise CryptoError(f"GnuPG executable not found: {gpg_bin}") from exc
        finally:
            ciphertext_input.close()
            plaintext_output.close()

        records = _status_records(result.stderr)
        tags = {tag for tag, _ in records}
        fatal_tags = {
            "BADMDC",
            "BADSIG",
            "DECRYPTION_FAILED",
            "ERRSIG",
            "FAILURE",
            "NODATA",
        }
        observed_fatal = sorted(tags & fatal_tags)

        if result.returncode != 0 or observed_fatal:
            details = ", ".join(observed_fatal) if observed_fatal else "none"
            raise CryptoError(
                f"GnuPG could not decrypt and verify the object (exit {result.returncode}; "
                f"fatal status tags: {details}): {_diagnostic(result.stderr)}"
            )
        if "DECRYPTION_OKAY" not in tags:
            raise VerificationError("input was not a successfully decrypted OpenPGP object")

        signing_fingerprint, primary_fingerprint = _parse_valid_signature(records)
        parsed = parse_payload_fd(plaintext_fd)
        declared_issuer = parsed.headers["issuer-fingerprint"]
        if declared_issuer != primary_fingerprint:
            raise VerificationError(
                "signed issuer-fingerprint does not match the verified OpenPGP primary key: "
                f"declared {declared_issuer}, verified {primary_fingerprint}"
            )

        recipient_ids = tuple(
            fields[0].upper()
            for tag, fields in records
            if tag == "ENC_TO" and fields
        )

        os.close(ciphertext_fd)
        ciphertext_fd = -1
        return VerifiedObject(
            fd=plaintext_fd,
            parsed=parsed,
            signing_key_fingerprint=signing_fingerprint,
            signer_primary_fingerprint=primary_fingerprint,
            ciphertext_sha256=ciphertext_digest,
            outer_recipient_key_ids=recipient_ids,
        )
    except Exception:
        os.close(plaintext_fd)
        raise
    finally:
        if ciphertext_fd >= 0:
            os.close(ciphertext_fd)
