"""IME-independent GlobalShortcuts service for the two-stage Sealtext shield.

Version 1 intentionally returns only through the shield's explicit ciphertext
clipboard mode. Direct target insertion belongs to a later Fcitx/accessibility
backend with target-context revalidation.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import signal
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .core import FormatError, PlatformError, PolicyError
from .fcitx_return import FcitxReturnError, FcitxReturnSession
from .mediator import MAX_CIPHERTEXT, validate_ciphertext
from .desktop_entry import (
    APPLICATION_ID,
    install_desktop_entry,
    remove_desktop_entry,
)
from .portal_shortcuts import (
    GlobalShortcutsPortal,
    PortalError,
    ShortcutActivation,
    ShortcutSpec,
)
from .runtime import disable_core_dumps


@dataclass(frozen=True)
class MediatorSettings:
    composer: str
    gpg_home: str | None
    preferred_trigger: str | None
    parent_window: str
    bus_address: str | None
    app_id: str | None = APPLICATION_ID
    fcitx_broker: str | None = None

    def __post_init__(self) -> None:
        composer = Path(self.composer)
        if not composer.is_absolute() or not composer.is_file() or not os.access(composer, os.X_OK):
            raise ValueError("composer must be an absolute executable file")
        if self.gpg_home is not None:
            home = Path(self.gpg_home)
            if not home.is_absolute() or not home.is_dir():
                raise ValueError("GnuPG home must be an existing absolute directory")
        if len(self.parent_window) > 512 or any(ord(char) < 0x20 for char in self.parent_window):
            raise ValueError("invalid parent-window identifier")
        if self.app_id is not None and not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+",
            self.app_id,
        ):
            raise ValueError("invalid portal application ID")
        if self.fcitx_broker is not None:
            broker = Path(self.fcitx_broker)
            if not broker.is_absolute() or len(os.fsencode(self.fcitx_broker)) >= 104:
                raise ValueError("Fcitx broker path must be a short absolute path")


class ComposerSupervisor:
    """Allow at most one private composer and own its whole process group."""

    GRACE_SECONDS = 2.0

    def __init__(self, settings: MediatorSettings) -> None:
        self.settings = settings
        self.process: asyncio.subprocess.Process | None = None
        self.wait_task: asyncio.Task[bool] | None = None
        self.return_session: FcitxReturnSession | None = None
        self._lock = asyncio.Lock()
        self._stopping = False

    @property
    def active(self) -> bool:
        return self.wait_task is not None

    async def activate(self, activation: ShortcutActivation) -> bool:
        async with self._lock:
            if self._stopping or self.active:
                return False
            environment = os.environ.copy()
            if self.settings.gpg_home:
                environment["GNUPGHOME"] = self.settings.gpg_home
            if activation.activation_token:
                environment["XDG_ACTIVATION_TOKEN"] = activation.activation_token
            else:
                environment.pop("XDG_ACTIVATION_TOKEN", None)

            session: FcitxReturnSession | None = None
            try:
                session = await FcitxReturnSession.try_begin(self.settings.fcitx_broker)
            except (FcitxReturnError, OSError):
                # The precision backend is optional. Its absence or refusal
                # retains the explicit ciphertext-only clipboard path.
                session = None

            arguments = ["--focus-loss", "mask"]
            output = asyncio.subprocess.DEVNULL
            if session is None:
                arguments.insert(0, "--copy")
            else:
                anchor = session.anchor
                arguments[:0] = [
                    "--stdout",
                    (
                        f"--anchor={anchor.x},{anchor.y},"
                        f"{anchor.width},{anchor.height}"
                    ),
                ]
                output = asyncio.subprocess.PIPE

            try:
                process = await asyncio.create_subprocess_exec(
                    self.settings.composer,
                    *arguments,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=output,
                    stderr=asyncio.subprocess.DEVNULL,
                    env=environment,
                    start_new_session=True,
                )
            except BaseException:
                if session is not None:
                    session.close()
                raise
            self.process = process
            self.return_session = session
            self.wait_task = asyncio.create_task(self._wait(process, session))
            return True

    @staticmethod
    async def _read_bounded(
        stream: asyncio.StreamReader,
        maximum: int,
    ) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await stream.read(min(65536, maximum + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise PolicyError("composer returned oversized ciphertext")

    async def _terminate_group(self, process: asyncio.subprocess.Process) -> None:
        group = process.pid
        if process.returncode is None:
            try:
                os.killpg(group, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(process.wait(), self.GRACE_SECONDS)
            except asyncio.TimeoutError:
                try:
                    os.killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await process.wait()
        if self._group_exists(group):
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass

    async def _wait(
        self,
        process: asyncio.subprocess.Process,
        session: FcitxReturnSession | None,
    ) -> bool:
        committed = False
        clean_exit = False
        try:
            output = b""
            if session is not None:
                assert process.stdout is not None
                output = await self._read_bounded(
                    process.stdout,
                    min(MAX_CIPHERTEXT, session.maximum_ciphertext),
                )
            status = await process.wait()
            clean_exit = status == 0 and not self._group_exists(process.pid)
            if clean_exit and session is not None and output:
                # The composer already validates its result. Parse the outer
                # envelope again in the mediator before crossing the backend.
                ciphertext = validate_ciphertext(output)
                committed = await session.commit(ciphertext.data)
        except (OSError, FormatError, PolicyError, FcitxReturnError):
            clean_exit = False
        finally:
            if not clean_exit:
                await self._terminate_group(process)
            if session is not None:
                session.close(send_cancel=not committed)
            # A successful direct commit is intentionally silent. A stale
            # context fails closed; the user may invoke the shield again and
            # the portable clipboard fallback remains available without Fcitx.
            async with self._lock:
                if self.process is process:
                    self.process = None
                    self.return_session = None
                    self.wait_task = None
        return clean_exit and (session is None or committed)

    @staticmethod
    def _group_exists(group: int) -> bool:
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    async def stop(self) -> None:
        async with self._lock:
            self._stopping = True
            process = self.process
            task = self.wait_task
            session = self.return_session
            if session is not None:
                session.close()
                self.return_session = None
        if process is None:
            return
        group = process.pid
        try:
            os.killpg(group, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), self.GRACE_SECONDS)
        except asyncio.TimeoutError:
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()
        if self._group_exists(group):
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if task is not None and task is not asyncio.current_task():
            try:
                await task
            except asyncio.CancelledError:
                pass
        async with self._lock:
            if self.process is process:
                self.process = None
            if self.wait_task is task:
                self.wait_task = None


class DesktopMediator:
    SHORTCUT_ID = "shielded-compose"

    def __init__(self, settings: MediatorSettings) -> None:
        self.settings = settings
        self.supervisor = ComposerSupervisor(settings)
        self.portal: GlobalShortcutsPortal | None = None
        self.stop_event = asyncio.Event()
        self.bound_shortcuts: tuple[dict[str, object], ...] = ()

    async def activated(self, activation: ShortcutActivation) -> None:
        if activation.shortcut_id != self.SHORTCUT_ID:
            return
        await self.supervisor.activate(activation)

    async def start(self) -> None:
        try:
            self.portal = await GlobalShortcutsPortal.connect(
                self.activated,
                bus_address=self.settings.bus_address,
                app_id=self.settings.app_id,
            )
            # Host registration needs the portal to inspect this process. Apply
            # the no-dump boundary immediately afterward, before a shortcut
            # session exists or an activation can launch the private composer.
            disable_core_dumps()
            await self.portal.create_session()
            self.bound_shortcuts = await self.portal.bind_shortcuts(
                (
                    ShortcutSpec(
                        self.SHORTCUT_ID,
                        "Compose private Sealtext",
                        self.settings.preferred_trigger,
                    ),
                ),
                parent_window=self.settings.parent_window,
            )
            if not any(
                item.get("id") == self.SHORTCUT_ID
                for item in self.bound_shortcuts
            ):
                raise PortalError("the Shielded Compose shortcut was not bound")
        except BaseException:
            await self.close()
            raise

    async def run(self) -> None:
        if self.stop_event.is_set():
            await self.close()
            return
        startup = asyncio.create_task(self.start())
        stop_requested = asyncio.create_task(self.stop_event.wait())
        portal_closed: asyncio.Task[bool] | None = None
        try:
            done, _ = await asyncio.wait(
                {startup, stop_requested},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if startup not in done:
                startup.cancel()
                await asyncio.gather(startup, return_exceptions=True)
                return
            await startup  # Propagate startup errors after its own partial cleanup.
            assert self.portal is not None
            if stop_requested.done() and stop_requested.result():
                return
            portal_closed = asyncio.create_task(self.portal.closed.wait())
            await asyncio.wait(
                {portal_closed, stop_requested},
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            if not startup.done():
                startup.cancel()
            stop_requested.cancel()
            if portal_closed is not None:
                portal_closed.cancel()
            await asyncio.gather(
                startup,
                stop_requested,
                *(() if portal_closed is None else (portal_closed,)),
                return_exceptions=True,
            )
            await self.close()

    async def close(self) -> None:
        await self.supervisor.stop()
        portal, self.portal = self.portal, None
        if portal is not None:
            await portal.close()

    def request_stop(self) -> None:
        self.stop_event.set()


def _default_composer() -> str | None:
    launcher = Path(sys.argv[0])
    if not launcher.is_absolute():
        located = shutil.which(str(launcher))
        if located is None:
            return None
        launcher = Path(located)
    candidate = launcher.absolute().parent / "sealtext-compose"
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def parse_args(
    argv: Sequence[str] | None = None,
) -> tuple[MediatorSettings | None, str, str | None]:
    parser = argparse.ArgumentParser(
        prog="sealtext-mediator",
        description="Register Shielded Compose through the XDG GlobalShortcuts portal.",
    )
    parser.add_argument(
        "--composer",
        default=_default_composer(),
        help="absolute sealtext-compose executable",
    )
    parser.add_argument("--gpg-home", help="absolute GnuPG home inherited by the shield")
    parser.add_argument(
        "--preferred-trigger",
        default="CTRL+E",
        help="XDG shortcut trigger; use 'none' to omit a preference",
    )
    parser.add_argument(
        "--app-id",
        default=APPLICATION_ID,
        help="registered host application ID; use 'none' for sandbox-native identity (default: %(default)s)",
    )
    parser.add_argument("--parent-window", default="", help=argparse.SUPPRESS)
    parser.add_argument("--bus-address", help=argparse.SUPPRESS)
    parser.add_argument(
        "--fcitx-broker",
        help="optional private Fcitx return socket; otherwise copy ciphertext explicitly",
    )
    parser.add_argument(
        "--xdg-data-home",
        help="alternate absolute XDG data home for desktop-entry management",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--probe",
        action="store_true",
        help="report portal support without registering an app or creating a session",
    )
    action.add_argument(
        "--install-desktop-entry",
        action="store_true",
        help="explicitly install the managed host desktop identity",
    )
    action.add_argument(
        "--replace-desktop-entry",
        action="store_true",
        help="replace an existing Sealtext-managed desktop identity",
    )
    action.add_argument(
        "--remove-desktop-entry",
        action="store_true",
        help="remove only the Sealtext-managed desktop identity",
    )
    args = parser.parse_args(argv)
    if args.probe:
        return None, "probe", args.bus_address
    if args.install_desktop_entry:
        return None, "install", args.xdg_data_home
    if args.replace_desktop_entry:
        return None, "replace", args.xdg_data_home
    if args.remove_desktop_entry:
        return None, "remove", args.xdg_data_home
    if not args.composer:
        parser.error("--composer is required when sealtext-compose is not beside Python")
    trigger = None if args.preferred_trigger.lower() == "none" else args.preferred_trigger
    app_id = None if args.app_id.lower() == "none" else args.app_id
    try:
        settings = MediatorSettings(
            composer=args.composer,
            gpg_home=args.gpg_home,
            preferred_trigger=trigger,
            parent_window=args.parent_window,
            bus_address=args.bus_address,
            app_id=app_id,
            fcitx_broker=args.fcitx_broker,
        )
        ShortcutSpec(DesktopMediator.SHORTCUT_ID, "Compose private Sealtext", trigger)
    except ValueError as exc:
        parser.error(str(exc))
    return settings, "run", None


async def _probe(bus_address: str | None) -> int:
    portal = await GlobalShortcutsPortal.connect(
        lambda _activation: None,
        bus_address=bus_address,
    )
    try:
        print(
            json.dumps(
                {
                    "global_shortcuts": True,
                    "version": portal.version,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    finally:
        await portal.close()
    return 0


async def _run(settings: MediatorSettings) -> int:
    mediator = DesktopMediator(settings)
    loop = asyncio.get_running_loop()
    for number in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(number, mediator.request_stop)
        except NotImplementedError:
            pass
    await mediator.run()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    try:
        settings, action, auxiliary = parse_args(argv)
        if action == "install":
            print(install_desktop_entry(xdg_data_home=auxiliary))
            return 0
        if action == "replace":
            print(install_desktop_entry(xdg_data_home=auxiliary, replace=True))
            return 0
        if action == "remove":
            print(remove_desktop_entry(xdg_data_home=auxiliary))
            return 0

        if action == "probe":
            disable_core_dumps()
            return asyncio.run(_probe(auxiliary))
        assert settings is not None
        return asyncio.run(_run(settings))
    except (PlatformError, PolicyError, PortalError, OSError, ValueError):
        print("sealtext-mediator: desktop shortcut service unavailable", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130



if __name__ == "__main__":
    raise SystemExit(main())
