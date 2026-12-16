"""Dispatch one explicit Shielded Compose invocation from the current selection.

This process is short-lived. It invokes one configured live-selection provider
after an explicit global-shortcut activation, classifies the bounded result,
then replaces itself with either the private composer or the ciphertext action
surface. It never monitors clipboard history and does not require an input
method.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path
from types import FrameType
from typing import Iterator, NoReturn

from .core import FormatError, PlatformError
from .mediator import validate_ciphertext
from .runtime import disable_core_dumps

class SelectionDispatchInterrupted(Exception):
    """The mediator cancelled this one-shot explicit selection dispatch."""


def _raise_interrupted(_number: int, _frame: FrameType | None) -> None:
    raise SelectionDispatchInterrupted


@contextmanager
def termination_boundary() -> Iterator[None]:
    """Unwind SIGINT/SIGTERM so an owned selection provider is drained."""
    previous = {
        number: signal.getsignal(number)
        for number in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        for number in previous:
            signal.signal(number, _raise_interrupted)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


MAX_SELECTION = 128 * 1024
MAX_DRAFT = 64 * 1024
DEFAULT_TIMEOUT = 0.75


def _absolute_executable(parser: argparse.ArgumentParser, value: str, name: str) -> str:
    path = Path(value)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        parser.error(f"{name} must be an absolute executable file")
    return str(path)


def _group_exists(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _terminate(process: subprocess.Popen[bytes]) -> None:
    group = process.pid
    try:
        os.killpg(group, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 0.15
    while _group_exists(group) and time.monotonic() < deadline:
        time.sleep(0.01)
    if _group_exists(group):
        try:
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if process.poll() is None:
        try:
            process.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def read_selection(
    reader: str, *arguments: str, timeout: float = DEFAULT_TIMEOUT
) -> bytes:
    """Read one bounded, provider-witnessed selection."""
    process = subprocess.Popen(
        [reader, *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    assert process.stdout is not None
    fd = process.stdout.fileno()
    os.set_blocking(fd, False)
    selector = selectors.DefaultSelector()
    selector.register(fd, selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout
    eof = False
    try:
        while not eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate(process)
                return b""
            events = selector.select(remaining)
            if not events:
                if process.poll() is not None:
                    break
                continue
            for _key, _mask in events:
                try:
                    chunk = os.read(fd, min(65536, MAX_SELECTION + 1 - total))
                except BlockingIOError:
                    continue
                if not chunk:
                    eof = True
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_SELECTION:
                    _terminate(process)
                    return b""
        try:
            status = process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _terminate(process)
            return b""
        if _group_exists(process.pid):
            _terminate(process)
            return b""
        return b"".join(chunks) if status == 0 else b""
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            _terminate(process)


def _selection_kind(data: bytes) -> str:
    if not data or b"\x00" in data:
        return "none"
    try:
        validate_ciphertext(data)
    except FormatError:
        if len(data) > MAX_DRAFT:
            return "none"
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return "none"
        return "draft"
    return "ciphertext"


def _replace_stdin(fd: int) -> None:
    if fd == 0:
        os.set_inheritable(0, True)
        return
    try:
        os.dup2(fd, 0, inheritable=True)
    finally:
        os.close(fd)


def _stdin_from_bytes(data: bytes) -> None:
    if not data:
        _replace_stdin(os.open(os.devnull, os.O_RDONLY))
        return

    required = (
        "MFD_CLOEXEC",
        "MFD_ALLOW_SEALING",
        "F_ADD_SEALS",
        "F_GET_SEALS",
        "F_SEAL_SEAL",
        "F_SEAL_SHRINK",
        "F_SEAL_GROW",
        "F_SEAL_WRITE",
    )
    if not hasattr(os, "memfd_create") or any(
        not hasattr(os if name.startswith("MFD_") else fcntl, name)
        for name in required
    ):
        raise PlatformError("sealed anonymous selection transport is unavailable")

    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    fd = os.memfd_create("sealtext-explicit-selection", flags)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short anonymous selection write")
            view = view[written:]
        os.lseek(fd, 0, os.SEEK_SET)
        seals = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
            raise PlatformError("anonymous selection transport did not seal")
        _replace_stdin(fd)
        fd = -1
    finally:
        if fd >= 0:
            os.close(fd)


def _exec(
    program: str,
    arguments: list[str],
    data: bytes,
    *,
    environment: dict[str, str] | None = None,
) -> NoReturn:
    _stdin_from_bytes(data)
    os.execve(
        program,
        [program, *arguments],
        os.environ.copy() if environment is None else environment,
    )
    raise AssertionError("unreachable")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sealtext-dispatch",
        description="Route one explicit Ctrl+E activation from one witnessed live selection.",
    )
    parser.add_argument("--composer", required=True)
    parser.add_argument("--actions", required=True)
    parser.add_argument("--sealtext-cli", required=True)
    parser.add_argument("--gpg-home")
    parser.add_argument("--gpg", default="gpg")
    parser.add_argument("--selection-reader")
    parser.add_argument("--selection-timeout", type=float, default=DEFAULT_TIMEOUT)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--stdout", action="store_true")
    output.add_argument("--copy", action="store_true")
    parser.add_argument(
        "--focus-loss",
        choices=("mask", "cancel", "ignore"),
        default="mask",
    )
    parser.add_argument("--anchor")
    args = parser.parse_args(argv)
    args.composer = _absolute_executable(parser, args.composer, "--composer")
    args.actions = _absolute_executable(parser, args.actions, "--actions")
    args.sealtext_cli = _absolute_executable(parser, args.sealtext_cli, "--sealtext-cli")
    if args.selection_reader:
        args.selection_reader = _absolute_executable(
            parser, args.selection_reader, "--selection-reader"
        )
    if args.gpg_home is not None and not Path(args.gpg_home).is_absolute():
        parser.error("--gpg-home must be absolute")
    if not 0.05 <= args.selection_timeout <= 5.0:
        parser.error("--selection-timeout must be between 0.05 and 5 seconds")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        with termination_boundary():
            disable_core_dumps()
            data = (
                read_selection(args.selection_reader, timeout=args.selection_timeout)
                if args.selection_reader
                else b""
            )
            kind = _selection_kind(data)
            surface_environment = os.environ.copy()
            if args.gpg_home:
                surface_environment["GNUPGHOME"] = args.gpg_home

            if kind == "ciphertext":
                action_args = [
                    "--sealtext-cli",
                    args.sealtext_cli,
                    "--gpg",
                    args.gpg,
                    "--composer",
                    args.composer,
                ]
                if args.gpg_home:
                    action_args.extend(("--gpg-home", args.gpg_home))
                _exec(
                    args.actions,
                    action_args,
                    data,
                    environment=surface_environment,
                )

            composer_args = ["--focus-loss", args.focus_loss]
            composer_args.insert(0, "--copy" if args.copy else "--stdout")
            if args.anchor:
                composer_args.append(f"--anchor={args.anchor}")
            if kind == "draft":
                composer_args.append("--draft-stdin")
            _exec(
                args.composer,
                composer_args,
                data if kind == "draft" else b"",
                environment=surface_environment,
            )
    except SelectionDispatchInterrupted:
        return 130
    except (OSError, PlatformError):
        print("sealtext-dispatch: private surface unavailable", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
