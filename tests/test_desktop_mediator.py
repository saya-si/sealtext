from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import signal
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import AsyncMock, patch

from sealtext import desktop_mediator
from sealtext.desktop_mediator import (
    ComposerSupervisor,
    DesktopMediator,
    MediatorSettings,
    _default_composer,
    parse_args,
)
from sealtext.mediator import Anchor
from sealtext.portal_shortcuts import ShortcutActivation


def activation(token: str | None = "activation-token") -> ShortcutActivation:
    return ShortcutActivation(
        session_handle="/org/freedesktop/portal/desktop/session/1_2/test",
        shortcut_id=DesktopMediator.SHORTCUT_ID,
        timestamp=123,
        activation_token=token,
        options={} if token is None else {"activation_token": token},
    )

def armored_envelope() -> bytes:
    packets = (
        b"\x84\x0b\x03"
        + bytes.fromhex("0123456789ABCDEF")
        + b"\x12\x00"
        + b"\xd2\x01\x01"
    )
    return (
        b"-----BEGIN PGP MESSAGE-----\n\n"
        + base64.b64encode(packets)
        + b"\n-----END PGP MESSAGE-----\n"
    )


class FakeReturnSession:
    def __init__(self, *, commit_result: bool = True) -> None:
        self.anchor = Anchor(11, 22, 3, 24)
        self.maximum_ciphertext = 128 * 1024
        self.commit_result = commit_result
        self.commits: list[bytes] = []
        self.closed: list[bool] = []

    async def commit(self, ciphertext: bytes) -> bool:
        self.commits.append(ciphertext)
        return self.commit_result

    def close(self, *, send_cancel: bool = True) -> None:
        self.closed.append(send_cancel)



class SettingsTests(unittest.TestCase):
    def test_explicit_absolute_paths_and_trigger_validation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            composer = root / "sealtext-compose"
            composer.write_text("#!/bin/sh\nexit 0\n")
            composer.chmod(0o700)
            home = root / "gnupg"
            home.mkdir()
            broker = root / "return.sock"
            settings, action, auxiliary = parse_args(
                [
                    "--composer",
                    str(composer),
                    "--gpg-home",
                    str(home),
                    "--preferred-trigger",
                    "CTRL+E",
                    "--fcitx-broker",
                    str(broker),
                ]
            )
            self.assertEqual(action, "run")
            self.assertIsNone(auxiliary)
            self.assertEqual(settings.composer, str(composer))
            self.assertEqual(settings.preferred_trigger, "CTRL+E")
            self.assertEqual(settings.fcitx_broker, str(broker))

            settings2, action2, auxiliary2 = parse_args(
                ["--composer", str(composer), "--preferred-trigger", "none"]
            )
            self.assertEqual(action2, "run")
            self.assertIsNone(auxiliary2)
            self.assertIsNone(settings2.preferred_trigger)

            settings3, action3, _ = parse_args(
                ["--composer", str(composer), "--app-id", "none"]
            )
            self.assertEqual(action3, "run")
            self.assertIsNone(settings3.app_id)

            with self.assertRaises(SystemExit):
                parse_args(["--composer", "relative"])
            with self.assertRaises(SystemExit):
                parse_args(
                    ["--composer", str(composer), "--preferred-trigger", "ctrl+e"]
                )
            with self.assertRaises(SystemExit):
                parse_args(
                    ["--composer", str(composer), "--app-id", "not-an-app-id"]
                )
            with self.assertRaises(SystemExit):
                parse_args(
                    ["--composer", str(composer), "--fcitx-broker", "relative.sock"]
                )

    def test_probe_needs_no_composer(self) -> None:
        settings, action, auxiliary = parse_args(["--probe"])
        self.assertIsNone(settings)
        self.assertEqual(action, "probe")
        self.assertIsNone(auxiliary)

    def test_default_composer_uses_invoked_script_directory_not_resolved_python(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mediator = root / "sealtext-mediator"
            composer = root / "sealtext-compose"
            mediator.write_text("#!/usr/bin/python3\n")
            composer.write_text("#!/usr/bin/python3\n")
            mediator.chmod(0o700)
            composer.chmod(0o700)
            with patch.object(desktop_mediator.sys, "argv", [str(mediator)]):
                self.assertEqual(_default_composer(), str(composer))



class ComposerSupervisorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addAsyncCleanup(self._cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "gnupg"
        self.home.mkdir()

    async def _cleanup(self) -> None:
        self.temp.cleanup()

    def script(self, source: str) -> Path:
        path = self.root / "sealtext-compose"
        path.write_text("#!/usr/bin/python3\n" + source)
        path.chmod(0o700)
        return path

    async def wait_for(self, path: Path, timeout: float = 2.0) -> None:
        for _ in range(int(timeout / 0.01)):
            if path.exists():
                return
            await asyncio.sleep(0.01)
        self.fail(f"timed out waiting for {path}")

    async def test_activation_environment_single_instance_and_stop(self) -> None:
        marker = self.root / "marker.json"
        composer = self.script(
            "import json,os,pathlib,signal,sys,time\n"
            "state={'activation':os.environ.get('XDG_ACTIVATION_TOKEN'),"
            "'gnupg':os.environ.get('GNUPGHOME'),'args':sys.argv[1:]}\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(state))\n"
            "signal.signal(signal.SIGTERM,lambda *_:None)\n"
            "time.sleep(30)\n"
        )
        settings = MediatorSettings(
            str(composer), str(self.home), "CTRL+E", "", None
        )
        supervisor = ComposerSupervisor(settings)
        supervisor.GRACE_SECONDS = 0.05
        self.assertTrue(await supervisor.activate(activation()))
        self.assertFalse(await supervisor.activate(activation("second")))
        await self.wait_for(marker)
        state = json.loads(marker.read_text())
        self.assertEqual(state["activation"], "activation-token")
        self.assertEqual(state["gnupg"], str(self.home))
        self.assertEqual(state["args"], ["--copy", "--focus-loss", "mask"])
        process = supervisor.process
        self.assertIsNotNone(process)
        group = process.pid
        await supervisor.stop()
        self.assertFalse(supervisor.active)
        with self.assertRaises(ProcessLookupError):
            os.killpg(group, 0)

    async def test_fcitx_session_uses_stdout_anchor_and_commits_exact_ciphertext(self) -> None:
        marker = self.root / "direct.json"
        armor = armored_envelope()
        composer = self.script(
            "import json,pathlib,sys\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]))\n"
            f"sys.stdout.buffer.write({armor!r})\n"
        )
        broker = self.root / "return.sock"
        session = FakeReturnSession()
        session.anchor = Anchor(-1920, 22, 3, 24)
        supervisor = ComposerSupervisor(
            MediatorSettings(
                str(composer), str(self.home), "CTRL+E", "", None,
                fcitx_broker=str(broker),
            )
        )
        with patch.object(
            desktop_mediator.FcitxReturnSession,
            "try_begin",
            new=AsyncMock(return_value=session),
        ) as begin:
            self.assertTrue(await supervisor.activate(activation()))
            await self.wait_for(marker)
            for _ in range(200):
                if not supervisor.active:
                    break
                await asyncio.sleep(0.01)
        begin.assert_awaited_once_with(str(broker))
        self.assertEqual(
            json.loads(marker.read_text()),
            ["--stdout", "--anchor=-1920,22,3,24", "--focus-loss", "mask"],
        )
        self.assertEqual(session.commits, [armor])
        self.assertEqual(session.closed, [False])
        self.assertFalse(supervisor.active)

    async def test_stale_commit_reports_failure_without_retry(self):
        composer = self.script(f"import sys; sys.stdout.buffer.write({armored_envelope()!r})\n")
        session = FakeReturnSession(commit_result=False)
        supervisor = ComposerSupervisor(MediatorSettings(
            str(composer), None, None, "", None, fcitx_broker=str(self.root / "return.sock")
        ))
        with patch.object(desktop_mediator.FcitxReturnSession, "try_begin",
                          new=AsyncMock(return_value=session)):
            self.assertTrue(await supervisor.activate(activation()))
            self.assertFalse(await supervisor.wait_task)
        self.assertEqual(session.commits, [armored_envelope()])
        self.assertEqual(session.closed, [True])

    async def test_invalid_direct_result_never_commits_and_cancels_capability(self) -> None:
        composer = self.script("import sys; sys.stdout.buffer.write(b'not armor')\n")
        session = FakeReturnSession()
        supervisor = ComposerSupervisor(
            MediatorSettings(
                str(composer), None, None, "", None,
                fcitx_broker=str(self.root / "return.sock"),
            )
        )
        with patch.object(
            desktop_mediator.FcitxReturnSession,
            "try_begin",
            new=AsyncMock(return_value=session),
        ):
            self.assertTrue(await supervisor.activate(activation()))
            for _ in range(200):
                if not supervisor.active:
                    break
                await asyncio.sleep(0.01)
        self.assertEqual(session.commits, [])
        self.assertEqual(session.closed, [True])
        self.assertFalse(supervisor.active)

    async def test_no_context_keeps_ciphertext_clipboard_fallback(self) -> None:
        marker = self.root / "fallback.json"
        composer = self.script(
            "import json,pathlib,sys\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]))\n"
        )
        broker = self.root / "return.sock"
        supervisor = ComposerSupervisor(
            MediatorSettings(
                str(composer), None, None, "", None, fcitx_broker=str(broker)
            )
        )
        with patch.object(
            desktop_mediator.FcitxReturnSession,
            "try_begin",
            new=AsyncMock(return_value=None),
        ):
            self.assertTrue(await supervisor.activate(activation()))
            await self.wait_for(marker)
            for _ in range(100):
                if not supervisor.active:
                    break
                await asyncio.sleep(0.01)
        self.assertEqual(
            json.loads(marker.read_text()),
            ["--copy", "--focus-loss", "mask"],
        )

    async def test_activation_is_rejected_as_soon_as_shutdown_begins(self) -> None:
        marker = self.root / "stopping"
        composer = self.script(
            "import pathlib,signal,time\n"
            f"pathlib.Path({str(marker)!r}).write_text('started')\n"
            "signal.signal(signal.SIGTERM,lambda *_:time.sleep(0.1))\n"
            "time.sleep(30)\n"
        )
        supervisor = ComposerSupervisor(
            MediatorSettings(str(composer), None, None, "", None)
        )
        supervisor.GRACE_SECONDS = 0.02
        self.assertTrue(await supervisor.activate(activation()))
        await self.wait_for(marker)
        stopping = asyncio.create_task(supervisor.stop())
        await asyncio.sleep(0)
        self.assertFalse(await supervisor.activate(activation("during-stop")))
        await stopping
        self.assertFalse(supervisor.active)

    async def test_stop_closes_pending_return_capability_before_process(self) -> None:
        marker = self.root / "pending"
        composer = self.script(
            "import pathlib,signal,time\n"
            f"pathlib.Path({str(marker)!r}).write_text('started')\n"
            "signal.signal(signal.SIGTERM,lambda *_:None)\n"
            "time.sleep(30)\n"
        )
        session = FakeReturnSession()
        supervisor = ComposerSupervisor(
            MediatorSettings(
                str(composer), None, None, "", None,
                fcitx_broker=str(self.root / "return.sock"),
            )
        )
        supervisor.GRACE_SECONDS = 0.02
        with patch.object(
            desktop_mediator.FcitxReturnSession,
            "try_begin",
            new=AsyncMock(return_value=session),
        ):
            self.assertTrue(await supervisor.activate(activation()))
            await self.wait_for(marker)
            await supervisor.stop()
        self.assertTrue(session.closed and session.closed[0])
        self.assertFalse(supervisor.active)

    async def test_no_activation_token_is_removed_and_exit_clears_slot(self) -> None:
        marker = self.root / "token"
        composer = self.script(
            "import os,pathlib\n"
            f"pathlib.Path({str(marker)!r}).write_text(str(os.environ.get('XDG_ACTIVATION_TOKEN')))\n"
        )
        os.environ["XDG_ACTIVATION_TOKEN"] = "ambient-token"
        self.addCleanup(os.environ.pop, "XDG_ACTIVATION_TOKEN", None)
        supervisor = ComposerSupervisor(
            MediatorSettings(str(composer), None, None, "", None)
        )
        self.assertTrue(await supervisor.activate(activation(None)))
        await self.wait_for(marker)
        for _ in range(100):
            if not supervisor.active:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(marker.read_text(), "None")
        self.assertFalse(supervisor.active)


class FakePortal:
    def __init__(self) -> None:
        self.version = 2
        self.session_handle = None
        self.closed = asyncio.Event()
        self.created = 0
        self.bound = ()
        self.closed_calls = 0
        self.fail_bind = False

    async def create_session(self):
        self.created += 1
        self.session_handle = "/session/test"
        return self.session_handle

    async def bind_shortcuts(self, shortcuts, *, parent_window=""):
        self.bound = shortcuts
        if self.fail_bind:
            raise desktop_mediator.PortalError("private backend detail")
        return ({"id": shortcuts[0].shortcut_id, "trigger_description": "Ctrl+E"},)

    async def close(self):
        self.closed_calls += 1


class DesktopMediatorTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_binds_only_shielded_compose_and_activation_routes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            composer = Path(directory) / "composer"
            composer.write_text("#!/bin/sh\nexit 0\n")
            composer.chmod(0o700)
            settings = MediatorSettings(str(composer), None, "CTRL+E", "", None)
            mediator = DesktopMediator(settings)
            portal = FakePortal()
            connect = AsyncMock(return_value=portal)
            with patch.object(
                desktop_mediator.GlobalShortcutsPortal,
                "connect",
                new=connect,
            ):
                await mediator.start()
            self.assertEqual(
                connect.await_args.kwargs["app_id"],
                desktop_mediator.APPLICATION_ID,
            )
            self.assertEqual(portal.created, 1)
            self.assertEqual(portal.bound[0].shortcut_id, DesktopMediator.SHORTCUT_ID)
            self.assertEqual(portal.bound[0].preferred_trigger, "CTRL+E")
            with patch.object(
                mediator.supervisor,
                "activate",
                new=AsyncMock(return_value=True),
            ) as activate:
                await mediator.activated(activation())
                activate.assert_awaited_once()
                await mediator.activated(
                    ShortcutActivation("/session/test", "other", 1, None, {})
                )
                self.assertEqual(activate.await_count, 1)
            await mediator.close()
            self.assertEqual(portal.closed_calls, 1)

    async def test_hardening_follows_host_registration_and_precedes_session(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            composer = Path(directory) / "composer"
            composer.write_text("#!/bin/sh\nexit 0\n")
            composer.chmod(0o700)
            mediator = DesktopMediator(
                MediatorSettings(str(composer), None, "CTRL+E", "", None)
            )
            portal = FakePortal()
            order: list[str] = []

            async def connect(*_args, **_kwargs):
                order.append("registered")
                return portal

            original_create = portal.create_session

            async def create_session():
                order.append("session")
                return await original_create()

            portal.create_session = create_session
            with (
                patch.object(
                    desktop_mediator.GlobalShortcutsPortal,
                    "connect",
                    new=connect,
                ),
                patch.object(
                    desktop_mediator,
                    "disable_core_dumps",
                    side_effect=lambda: order.append("hardened"),
                ),
            ):
                await mediator.start()
            self.assertEqual(order[:3], ["registered", "hardened", "session"])
            await mediator.close()

    async def test_partial_startup_closes_portal_on_binding_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            composer = Path(directory) / "composer"
            composer.write_text("#!/bin/sh\nexit 0\n")
            composer.chmod(0o700)
            mediator = DesktopMediator(
                MediatorSettings(str(composer), None, "CTRL+E", "", None)
            )
            portal = FakePortal()
            portal.fail_bind = True
            with patch.object(
                desktop_mediator.GlobalShortcutsPortal,
                "connect",
                new=AsyncMock(return_value=portal),
            ):
                with self.assertRaises(desktop_mediator.PortalError):
                    await mediator.start()
            self.assertIsNone(mediator.portal)
            self.assertEqual(portal.closed_calls, 1)

    async def test_shutdown_cancels_pending_startup_and_closes_partial_portal(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            composer = Path(directory) / "composer"
            composer.write_text("#!/bin/sh\nexit 0\n")
            composer.chmod(0o700)
            mediator = DesktopMediator(
                MediatorSettings(str(composer), None, "CTRL+E", "", None)
            )
            portal = FakePortal()
            entered = asyncio.Event()

            async def pending_bind(_shortcuts, *, parent_window=""):
                entered.set()
                await asyncio.Event().wait()

            portal.bind_shortcuts = pending_bind
            with patch.object(
                desktop_mediator.GlobalShortcutsPortal,
                "connect",
                new=AsyncMock(return_value=portal),
            ):
                running = asyncio.create_task(mediator.run())
                await asyncio.wait_for(entered.wait(), 0.5)
                mediator.request_stop()
                await asyncio.wait_for(running, 0.5)
            self.assertEqual(portal.closed_calls, 1)
            self.assertIsNone(mediator.portal)

    async def test_probe_reports_version_without_creating_session(self) -> None:
        portal = FakePortal()
        output = io.StringIO()
        with (
            patch.object(
                desktop_mediator.GlobalShortcutsPortal,
                "connect",
                new=AsyncMock(return_value=portal),
            ),
            redirect_stdout(output),
        ):
            self.assertEqual(await desktop_mediator._probe(None), 0)
        self.assertEqual(
            json.loads(output.getvalue()),
            {"global_shortcuts": True, "version": 2},
        )
        self.assertEqual(portal.created, 0)
        self.assertEqual(portal.closed_calls, 1)

    def test_main_fails_closed_without_exposing_backend_details(self) -> None:
        error = io.StringIO()
        with (
            patch.object(desktop_mediator, "disable_core_dumps"),
            patch.object(
                desktop_mediator,
                "_probe",
                new=AsyncMock(side_effect=desktop_mediator.PortalError("private path")),
            ),
            redirect_stderr(error),
        ):
            self.assertEqual(desktop_mediator.main(["--probe"]), 3)
        self.assertNotIn("private path", error.getvalue())


if __name__ == "__main__":
    unittest.main()
