from __future__ import annotations

import argparse
import getpass
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from collections.abc import Sequence

from . import __version__
from .core import (
    FormatError,
    PlatformError,
    PolicyError,
    SealtextError,
    build_headers,
    check_expectations,
    copy_body,
    open_body,
    normalize_fingerprint,
)
from .gpg import CryptoError, MissingSigner, VerificationError, decrypt_and_verify, seal_to_stream
from .keyring import list_certificates
from .recognition import recognize_envelope
from .runtime import disable_core_dumps
from .signer import PinnedSigner

EXIT_CRYPTO = 3
EXIT_VERIFICATION = 4
EXIT_POLICY = 5
EXIT_PLATFORM = 6
EXIT_MISSING_SIGNER = 7
MAX_ARMORED_OBJECT = 128 * 1024



def _add_expectations(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--expect-kind", help="require an exact signed kind value")
    parser.add_argument("--expect-target", help="require an exact signed target value")
    parser.add_argument("--expect-object-id", help="require an exact signed object-id")
    parser.add_argument(
        "--expect-issuer",
        help="require this verified OpenPGP primary-key fingerprint",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sealtext",
        description=(
            "Produce and consume portable, signed, recipient-encrypted UTF-8 text. "
            "Sealtext is a ciphertext primitive, not a password manager."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sealtext {__version__}")
    parser.add_argument(
        "--gpg",
        default=os.environ.get("SEALTEXT_GPG", "gpg"),
        help="GnuPG executable (default: %(default)s; env: SEALTEXT_GPG)",
    )

    commands = parser.add_subparsers(dest="command_name", required=True)

    seal = commands.add_parser(
        "seal",
        help="sign and encrypt UTF-8 text from standard input",
    )
    seal.add_argument(
        "-r",
        "--recipient",
        action="append",
        required=True,
        help="full recipient primary-key fingerprint; repeat for multiple recipients",
    )
    seal.add_argument(
        "-s", "--signer", required=True, help="full issuer primary-key fingerprint"
    )
    seal.add_argument("--kind", help="signed semantic kind token (default: text)")
    seal.add_argument(
        "--target",
        help="signed use/storage context (default: unspecified)",
    )
    seal.add_argument(
        "--context-stdin",
        action="store_true",
        help="read kind and target as two LF-terminated UTF-8 lines before the body",
    )
    seal.add_argument("--object-id", help="stable absolute URI; defaults to a UUID URN")
    seal.add_argument("--object-version", default="1", help="positive decimal object version")
    seal.add_argument(
        "--supersedes", help="sha256:<digest> of the object this one supersedes"
    )
    seal.add_argument(
        "--prompt",
        action="store_true",
        help="read one line without terminal echo instead of reading standard input",
    )

    inspect = commands.add_parser(
        "inspect",
        help="decrypt and verify, then print authenticated metadata without the body",
    )
    inspect.add_argument(
        "--compact", action="store_true", help="emit compact JSON instead of indented JSON"
    )

    recognize = commands.add_parser(
        "recognize",
        help="parse envelope recipients without decrypting or exposing plaintext",
    )
    recognize.add_argument(
        "--compact", action="store_true", help="emit compact JSON instead of indented JSON"
    )
    recognize.add_argument(
        "--homedir",
        help="absolute GnuPG home used only to match locally usable secret recipients",
    )
    recognize.add_argument(
        "--without-local-keys",
        action="store_true",
        help="report envelope recipient IDs without enumerating a local secret keyring",
    )

    open_parser = commands.add_parser(
        "open",
        aliases=["read"],
        help="decrypt, verify, and explicitly release plaintext to standard output",
    )
    open_parser.add_argument(
        "--stdout",
        action="store_true",
        help="required acknowledgement that plaintext will be written to standard output",
    )
    open_parser.add_argument(
        "--allow-terminal",
        action="store_true",
        help="allow plaintext output when standard output is an interactive terminal",
    )
    _add_expectations(open_parser)

    use = commands.add_parser(
        "use",
        help="decrypt and verify, then pass plaintext only to a child process on stdin",
    )
    _add_expectations(use)
    use.add_argument(
        "child_command",
        nargs=argparse.REMAINDER,
        help="child command after --; no shell is used",
    )

    inspect.add_argument("--expect-issuer", help="require this full primary fingerprint")
    inspect.add_argument("--import-signer", action="store_true",
                         help="explicitly import the verified public certificate (requires SHA-256)")
    for command in (inspect, open_parser, use):
        sources = command.add_mutually_exclusive_group()
        sources.add_argument("--signer-certificate", type=Path, help="local public certificate file")
        sources.add_argument("--signer-registry", type=Path, help="local directory of PRIMARY.asc files")
        command.add_argument("--certificate-sha256", help="pin exact certificate file bytes")
        command.add_argument("--missing-signer-json", action="store_true", help=argparse.SUPPRESS)
    return parser


def _expectations(args: argparse.Namespace) -> dict[str, str | None]:
    return {
        "expected_kind": getattr(args, "expect_kind", None),
        "expected_target": getattr(args, "expect_target", None),
        "expected_object_id": getattr(args, "expect_object_id", None),
        "expected_issuer": getattr(args, "expect_issuer", None),
    }


def _run_seal(args: argparse.Namespace) -> int:
    if not args.prompt and sys.stdin.isatty():
        raise PolicyError(
            "refusing echoed interactive plaintext; pipe/redirect UTF-8 text or use --prompt"
        )
    if args.context_stdin:
        if args.prompt or args.kind is not None or args.target is not None:
            raise PolicyError("--context-stdin cannot be combined with --prompt, --kind or --target")
        # Keep the composer's private context out of process arguments as well.
        lines = [sys.stdin.buffer.readline(16384 + 1) for _ in range(2)]
        if any(not line.endswith(b"\n") for line in lines):
            raise FormatError("expected two complete context lines")
        try:
            args.kind, args.target = (line[:-1].decode("utf-8") for line in lines)
        except UnicodeDecodeError as exc:
            raise FormatError("context must be valid UTF-8") from exc

    headers = build_headers(
        issuer_fingerprint=args.signer,
        recipient_fingerprints=args.recipient,
        kind="text" if args.kind is None else args.kind,
        target="unspecified" if args.target is None else args.target,
        object_id=args.object_id,
        version=args.object_version,
        supersedes=args.supersedes,
    )

    if args.prompt:
        body: io.BytesIO | object = io.BytesIO(
            getpass.getpass("Plaintext: ").encode("utf-8")
        )
    else:
        body = sys.stdin.buffer

    seal_to_stream(
        headers=headers,
        body_stream=body,  # type: ignore[arg-type]
        output_stream=sys.stdout.buffer,
        gpg_bin=args.gpg,
    )
    return 0


def _candidate(args: argparse.Namespace) -> PinnedSigner | None:
    path = args.signer_certificate
    importing = getattr(args, "import_signer", False)
    if path is None and args.signer_registry is None:
        if importing or args.certificate_sha256:
            raise PolicyError("select a local signer certificate")
        return None
    if not args.expect_issuer:
        raise PolicyError("supply an independently pinned --expect-issuer fingerprint")
    if (importing or args.signer_registry) and not args.certificate_sha256:
        raise PolicyError("registry and import require --certificate-sha256")
    if args.signer_registry:
        path = args.signer_registry / (normalize_fingerprint(args.expect_issuer) + ".asc")
    signer = PinnedSigner.load(path, args.expect_issuer, args.certificate_sha256)
    print(f"Signer certificate {str(signer.path)!a} SHA-256 {signer.sha256}", file=sys.stderr)
    return signer


def _run_inspect(args: argparse.Namespace) -> int:
    with decrypt_and_verify(input_stream=sys.stdin.buffer, gpg_bin=args.gpg,
                            candidate=_candidate(args), import_signer=args.import_signer) as verified:
        check_expectations(verified.parsed, **_expectations(args))
        if args.compact:
            json.dump(
                verified.metadata(),
                sys.stdout,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        else:
            json.dump(
                verified.metadata(),
                sys.stdout,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
        sys.stdout.write("\n")
    return 0


def _run_recognize(args: argparse.Namespace) -> int:
    if sys.stdin.isatty():
        raise PolicyError("recognize requires one armored object on standard input")
    data = sys.stdin.buffer.read(MAX_ARMORED_OBJECT + 1)
    if len(data) > MAX_ARMORED_OBJECT:
        raise FormatError("armored object exceeds the recognition limit")
    certificates = () if args.without_local_keys else list_certificates(
        gpg_bin=args.gpg, homedir=args.homedir
    )
    metadata = recognize_envelope(data, certificates).metadata()
    if args.compact:
        json.dump(metadata, sys.stdout, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    else:
        json.dump(metadata, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")
    return 0


def _warn_recipients(comparison: dict[str, object]) -> None:
    status = comparison["status"]
    if status != "consistent":
        print(
            f"sealtext: warning: visible recipient comparison is {status}. "
            "Use inspect for details. Recipient exclusivity cannot be verified.",
            file=sys.stderr,
        )


def _run_open(args: argparse.Namespace) -> int:
    if not args.stdout:
        raise PolicyError("open requires --stdout to make plaintext release explicit")
    if sys.stdout.isatty() and not args.allow_terminal:
        raise PolicyError(
            "refusing to reveal plaintext in an interactive terminal without --allow-terminal"
        )

    with decrypt_and_verify(input_stream=sys.stdin.buffer, gpg_bin=args.gpg,
                            candidate=_candidate(args)) as verified:
        check_expectations(verified.parsed, **_expectations(args))
        _warn_recipients(verified.recipient_comparison)
        copy_body(verified.fd, verified.parsed, sys.stdout.buffer)
    return 0


def _run_use(args: argparse.Namespace) -> int:
    command = list(args.child_command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        raise PolicyError("use requires a child command after --")

    with decrypt_and_verify(input_stream=sys.stdin.buffer, gpg_bin=args.gpg,
                            candidate=_candidate(args)) as verified:
        check_expectations(verified.parsed, **_expectations(args))
        _warn_recipients(verified.recipient_comparison)
        with open_body(verified.fd, verified.parsed) as plaintext:
            try:
                result = subprocess.run(command, stdin=plaintext, check=False)
            except FileNotFoundError as exc:
                raise PolicyError(f"child executable not found: {command[0]}") from exc
    return int(result.returncode)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    try:
        disable_core_dumps()
        if args.command_name == "seal":
            return _run_seal(args)
        if args.command_name == "inspect":
            return _run_inspect(args)
        if args.command_name == "recognize":
            return _run_recognize(args)
        if args.command_name in {"open", "read"}:
            return _run_open(args)
        if args.command_name == "use":
            return _run_use(args)
        parser.error(f"unknown command: {args.command_name}")
    except MissingSigner as exc:
        if args.missing_signer_json:
            print(json.dumps({"unverified_issuer": exc.claimed, "advisory_key_id": exc.signing_id}))
        print(f"sealtext: {exc}", file=sys.stderr)
        return EXIT_MISSING_SIGNER
    except VerificationError as exc:
        print(f"sealtext: verification failed: {exc}", file=sys.stderr)
        return EXIT_VERIFICATION
    except CryptoError as exc:
        print(f"sealtext: cryptographic operation failed: {exc}", file=sys.stderr)
        return EXIT_CRYPTO
    except PolicyError as exc:
        print(f"sealtext: policy refused operation: {exc}", file=sys.stderr)
        return EXIT_POLICY
    except PlatformError as exc:
        print(f"sealtext: unsupported platform: {exc}", file=sys.stderr)
        return EXIT_PLATFORM
    except FormatError as exc:
        print(f"sealtext: invalid object or argument: {exc}", file=sys.stderr)
        return EXIT_VERIFICATION
    except SealtextError as exc:
        print(f"sealtext: {exc}", file=sys.stderr)
        return EXIT_CRYPTO
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 141
    except KeyboardInterrupt:
        print("sealtext: interrupted", file=sys.stderr)
        return 130

    return 2
