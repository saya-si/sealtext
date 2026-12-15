"""Linux process hardening shared by the CLI and desktop worker."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from collections.abc import Sequence

from .core import PlatformError

_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4


def _linux_prctl() -> object:
    if not sys.platform.startswith("linux"):
        raise PlatformError("process dump protection requires Linux")
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
        prctl.restype = ctypes.c_int
        prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        return prctl
    except (ImportError, AttributeError, OSError) as exc:
        raise PlatformError("could not access Linux process controls") from exc


def disable_core_dumps() -> None:
    """Disable file and piped process dumps, then verify the boundary.

    RLIMIT_CORE blocks ordinary core files. Linux dumpability controls piped
    core collectors and ptrace-style memory access in the plaintext-owning
    process. A zero coredump_filter is inherited across exec so descendant
    executables contribute no memory mappings even if exec resets dumpability.
    """
    try:
        import ctypes
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if resource.getrlimit(resource.RLIMIT_CORE) != (0, 0):
            raise OSError("core resource limit did not stick")

        # Linux preserves coredump_filter across fork and exec. Excluding all
        # mappings keeps GnuPG and other descendants from contributing memory
        # even on hosts whose core_pattern pipes dumps to a collector.
        filter_path = Path("/proc/self/coredump_filter")
        current_filter = int(filter_path.read_text(encoding="ascii").strip(), 16)
        # After PR_SET_DUMPABLE=0 Linux may make this proc entry unwritable,
        # so repeated hardening must verify and preserve an existing zero
        # rather than attempting an unnecessary second write.
        if current_filter != 0:
            filter_path.write_text("0\n", encoding="ascii")
        if int(filter_path.read_text(encoding="ascii").strip(), 16) != 0:
            raise OSError("core dump memory filter did not stick")

        prctl = _linux_prctl()
        if prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:  # type: ignore[operator]
            raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE failed")
        if prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:  # type: ignore[operator]
            raise OSError("process remained dumpable")
    except (ImportError, AttributeError, OSError, ValueError) as exc:
        raise PlatformError("could not disable process memory dumps") from exc


def enter_private_session() -> None:
    """Make the caller the leader of a new POSIX session/process group."""
    if os.name != "posix" or not hasattr(os, "setsid"):
        raise PlatformError("private process sessions require POSIX setsid")
    try:
        os.setsid()
    except OSError as exc:
        raise PlatformError("could not create a private process session") from exc


def exec_program(program: str, arguments: Sequence[str]) -> None:
    """Enter the owned session, harden it, then execute one pinned program."""
    path = Path(program)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise PlatformError("worker program must be an absolute executable file")
    enter_private_session()
    disable_core_dumps()
    try:
        os.execv(str(path), [str(path), *arguments])
    except OSError as exc:
        raise PlatformError("could not execute the worker program") from exc


def exec_sealtext_cli(arguments: Sequence[str]) -> None:
    """Enter the owned session, harden it, then replace self with the CLI."""
    enter_private_session()
    disable_core_dumps()
    argv = [sys.executable, "-P", "-m", "sealtext", *arguments]
    try:
        os.execv(sys.executable, argv)
    except OSError as exc:
        raise PlatformError("could not execute the Sealtext CLI") from exc
