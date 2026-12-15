from __future__ import annotations

import asyncio
import unittest
from unittest.mock import patch

try:
    from dbus_fast import Message, MessageType, Variant
except ImportError:  # pragma: no cover - optional dependency
    Message = MessageType = Variant = None

from sealtext.core import PolicyError
from sealtext.portal_shortcuts import (
    DBUS_DESTINATION,
    DBUS_INTERFACE,
    DBUS_PATH,
    GLOBAL_SHORTCUTS_INTERFACE,
    PORTAL_DESTINATION,
    PORTAL_PATH,
    PROPERTIES_INTERFACE,
    REGISTRY_INTERFACE,
    REQUEST_INTERFACE,
    SESSION_INTERFACE,
    GlobalShortcutsPortal,
    PortalError,
    PortalRequestRouter,
    ShortcutActivation,
    ShortcutSpec,
    portal_token,
    request_path,
    sender_segment,
    session_path,
    unwrap,
)


@unittest.skipIf(Message is None, "install the mediator extra to run portal tests")
class PortalHelpersTests(unittest.TestCase):
    def test_tokens_paths_triggers_and_unwrap(self) -> None:
        token = portal_token("sealtext_test")
        self.assertRegex(token, r"^sealtext_test_[0-9a-f]{32}$")
        self.assertEqual(sender_segment(":1.42"), "1_42")
        self.assertEqual(
            request_path(":1.42", "sealtext_request"),
            "/org/freedesktop/portal/desktop/request/1_42/sealtext_request",
        )
        self.assertEqual(
            session_path(":1.42", "sealtext_session"),
            "/org/freedesktop/portal/desktop/session/1_42/sealtext_session",
        )
        shortcut = ShortcutSpec("shielded-compose", "Shielded Compose", "CTRL+E")
        self.assertEqual(shortcut.preferred_trigger, "CTRL+E")
        self.assertEqual(
            unwrap({"a": Variant("s", "value"), "b": Variant("u", 2)}),
            {"a": "value", "b": 2},
        )
        for invalid in ("", ":bad", "1.2", ":one.two"):
            with self.subTest(unique=invalid), self.assertRaises(PortalError):
                sender_segment(invalid)
        for trigger in ("ctrl+e", "CTRL-+E", "CTRL+", "CTRL+é"):
            with self.subTest(trigger=trigger), self.assertRaises(ValueError):
                ShortcutSpec("id", "description", trigger)


def method_return(message, *, signature: str = "", body=None):
    return Message(
        message_type=MessageType.METHOD_RETURN,
        reply_serial=message.serial or 1,
        signature=signature,
        body=[] if body is None else body,
    )


def signal_message(
    path: str,
    interface: str,
    member: str,
    *,
    signature: str = "",
    body=None,
    sender: str = ":1.55",
):
    return Message(
        message_type=MessageType.SIGNAL,
        path=path,
        interface=interface,
        member=member,
        sender=sender,
        signature=signature,
        body=[] if body is None else body,
    )


class FakeBus:
    def __init__(self) -> None:
        self.unique_name = ":1.77"
        self.portal_owner = ":1.55"
        self.handlers = []
        self.calls = []
        self.disconnected = False
        self.emit_responses = True
        self.version = 2
        self.registered_app_id = None
        self.portal_started = False
        self.hang_request_close = False
        self.match_rules: set[str] = set()

    def add_message_handler(self, handler):
        self.handlers.append(handler)

    def remove_message_handler(self, handler):
        self.handlers.remove(handler)

    def emit(self, message) -> None:
        for handler in tuple(self.handlers):
            handler(message)

    async def call(self, message):
        self.calls.append(message)
        if (
            message.interface == DBUS_INTERFACE
            and message.path == DBUS_PATH
            and message.member == "StartServiceByName"
        ):
            self.portal_started = True
            return method_return(message, signature="u", body=[1])
        if (
            message.interface == DBUS_INTERFACE
            and message.path == DBUS_PATH
            and message.member in {"AddMatch", "RemoveMatch"}
        ):
            rule = message.body[0]
            if message.member == "AddMatch":
                self.match_rules.add(rule)
            else:
                self.match_rules.discard(rule)
            return method_return(message)
        if (
            message.interface == DBUS_INTERFACE
            and message.path == DBUS_PATH
            and message.member == "GetNameOwner"
        ):
            if not self.portal_started:
                return Message(
                    message_type=MessageType.ERROR,
                    reply_serial=message.serial or 1,
                    error_name="org.freedesktop.DBus.Error.NameHasNoOwner",
                    signature="s",
                    body=["no owner"],
                )
            return method_return(
                message,
                signature="s",
                body=[self.portal_owner],
            )
        if (
            message.interface == REGISTRY_INTERFACE
            and message.member == "Register"
        ):
            self.registered_app_id = message.body[0]
            return method_return(message)
        if (
            message.interface == PROPERTIES_INTERFACE
            and message.member == "Get"
        ):
            return method_return(
                message,
                signature="v",
                body=[Variant("u", self.version)],
            )
        if (
            message.interface == GLOBAL_SHORTCUTS_INTERFACE
            and message.member == "CreateSession"
        ):
            options = message.body[0]
            handle_token = options["handle_token"].value
            session_token = options.get(
                "session_handle_token", Variant("s", "sealtext_session_test")
            ).value
            handle = request_path(self.unique_name, handle_token)
            session = session_path(self.unique_name, session_token)
            if self.emit_responses:
                # Emit before the method return to exercise the documented race.
                self.emit(
                    signal_message(
                        handle,
                        REQUEST_INTERFACE,
                        "Response",
                        signature="ua{sv}",
                        body=[
                            0,
                            {"session_handle": Variant("s", session)},
                        ],
                        sender=self.portal_owner,
                    )
                )
            return method_return(message, signature="o", body=[handle])
        if (
            message.interface == GLOBAL_SHORTCUTS_INTERFACE
            and message.member == "BindShortcuts"
        ):
            options = message.body[3]
            handle = request_path(self.unique_name, options["handle_token"].value)
            shortcuts = [
                [
                    shortcut_id,
                    {
                        "description": properties["description"],
                        "trigger_description": Variant("s", "Ctrl+E"),
                    },
                ]
                for shortcut_id, properties in message.body[1]
            ]
            if self.emit_responses:
                self.emit(
                    signal_message(
                        handle,
                        REQUEST_INTERFACE,
                        "Response",
                        signature="ua{sv}",
                        body=[0, {"shortcuts": Variant("a(sa{sv})", shortcuts)}],
                        sender=self.portal_owner,
                    )
                )
            return method_return(message, signature="o", body=[handle])
        if message.interface in {REQUEST_INTERFACE, SESSION_INTERFACE} and message.member == "Close":
            if message.interface == REQUEST_INTERFACE and self.hang_request_close:
                await asyncio.Event().wait()
            return method_return(message)
        raise AssertionError(f"unexpected portal call: {message.interface}.{message.member}")

    def disconnect(self) -> None:
        self.disconnected = True


@unittest.skipIf(Message is None, "install the mediator extra to run portal tests")
class PortalRequestTests(unittest.IsolatedAsyncioTestCase):
    async def test_race_free_early_response(self) -> None:
        bus = FakeBus()
        router = PortalRequestRouter(bus, bus.portal_owner)
        token = "sealtext_early"
        path = request_path(bus.unique_name, token)
        message = Message(
            destination=PORTAL_DESTINATION,
            path=PORTAL_PATH,
            interface=GLOBAL_SHORTCUTS_INTERFACE,
            member="CreateSession",
            signature="a{sv}",
            body=[{"handle_token": Variant("s", token)}],
        )
        response = await router.call(
            message,
            expected_path=path,
            operation="test",
            timeout=0.2,
        )
        self.assertTrue(response.accepted)
        router.close()
        self.assertEqual(bus.handlers, [])

    async def test_timeout_aborts_request(self) -> None:
        bus = FakeBus()
        bus.emit_responses = False
        router = PortalRequestRouter(bus, bus.portal_owner)
        token = "sealtext_timeout"
        path = request_path(bus.unique_name, token)
        message = Message(
            destination=PORTAL_DESTINATION,
            path=PORTAL_PATH,
            interface=GLOBAL_SHORTCUTS_INTERFACE,
            member="CreateSession",
            signature="a{sv}",
            body=[{"handle_token": Variant("s", token)}],
        )
        with self.assertRaises(PortalError):
            await router.call(
                message,
                expected_path=path,
                operation="timeout test",
                timeout=0.01,
            )
        self.assertTrue(
            any(
                call.interface == REQUEST_INTERFACE and call.member == "Close"
                for call in bus.calls
            )
        )
        router.close()

    async def test_timeout_does_not_hang_when_request_close_is_unresponsive(self) -> None:
        bus = FakeBus()
        bus.emit_responses = False
        bus.hang_request_close = True
        router = PortalRequestRouter(bus, bus.portal_owner)
        token = "sealtext_abort_timeout"
        path = request_path(bus.unique_name, token)
        message = Message(
            destination=PORTAL_DESTINATION,
            path=PORTAL_PATH,
            interface=GLOBAL_SHORTCUTS_INTERFACE,
            member="CreateSession",
            signature="a{sv}",
            body=[{"handle_token": Variant("s", token)}],
        )
        with patch("sealtext.portal_shortcuts._ABORT_TIMEOUT_SECONDS", 0.01):
            with self.assertRaises(PortalError):
                await asyncio.wait_for(
                    router.call(
                        message,
                        expected_path=path,
                        operation="bounded abort test",
                        timeout=0.01,
                    ),
                    0.2,
                )
        router.close()


@unittest.skipIf(Message is None, "install the mediator extra to run portal tests")
class GlobalShortcutsTests(unittest.IsolatedAsyncioTestCase):
    async def test_host_registration_precedes_portal_use(self) -> None:
        bus = FakeBus()
        await GlobalShortcutsPortal._register_host_app(bus, "si.saya.Sealtext")
        self.assertEqual(bus.registered_app_id, "si.saya.Sealtext")
        with self.assertRaises(PortalError):
            await GlobalShortcutsPortal._register_host_app(bus, "invalid-app-id")

    async def test_connect_activates_then_registers_before_portal_api_use(self) -> None:
        bus = FakeBus()

        class Factory:
            def __init__(self, value):
                self.value = value

            def __call__(self, **_kwargs):
                return self

            async def connect(self):
                return self.value

        with patch("sealtext.portal_shortcuts.MessageBus", new=Factory(bus)):
            portal = await GlobalShortcutsPortal.connect(
                lambda _activation: None,
                app_id="si.saya.Sealtext",
            )
        calls = [(call.interface, call.member) for call in bus.calls]
        self.assertEqual(
            calls[:7],
            [
                (DBUS_INTERFACE, "StartServiceByName"),
                (DBUS_INTERFACE, "GetNameOwner"),
                (REGISTRY_INTERFACE, "Register"),
                (DBUS_INTERFACE, "GetNameOwner"),
                (DBUS_INTERFACE, "AddMatch"),
                (DBUS_INTERFACE, "GetNameOwner"),
                (PROPERTIES_INTERFACE, "Get"),
            ],
        )
        self.assertEqual(bus.registered_app_id, "si.saya.Sealtext")
        await portal.close()

    async def test_create_bind_activate_and_close(self) -> None:
        bus = FakeBus()
        activations: list[ShortcutActivation] = []

        async def activated(value: ShortcutActivation) -> None:
            activations.append(value)

        bus.portal_started = True
        portal = GlobalShortcutsPortal(bus, activated, bus.portal_owner)
        portal.version = await portal._read_version()
        self.assertEqual(portal.version, 2)

        tokens = iter(
            (
                "sealtext_create_fixed",
                "sealtext_session_fixed",
                "sealtext_bind_fixed",
            )
        )
        with patch("sealtext.portal_shortcuts.portal_token", side_effect=lambda _prefix: next(tokens)):
            session = await portal.create_session(timeout=0.2)
            bound = await portal.bind_shortcuts(
                (
                    ShortcutSpec(
                        "shielded-compose",
                        "Compose private text",
                        "CTRL+E",
                    ),
                ),
                timeout=0.2,
            )
        self.assertEqual(
            session,
            session_path(bus.unique_name, "sealtext_session_fixed"),
        )
        self.assertEqual(bound[0]["id"], "shielded-compose")
        self.assertEqual(bound[0]["trigger_description"], "Ctrl+E")

        bus.emit(
            signal_message(
                PORTAL_PATH,
                GLOBAL_SHORTCUTS_INTERFACE,
                "Activated",
                signature="osta{sv}",
                body=[
                    session,
                    "shielded-compose",
                    12345,
                    {"activation_token": Variant("s", "wayland-token")},
                ],
                sender=bus.portal_owner,
            )
        )
        await asyncio.sleep(0)
        self.assertEqual(len(activations), 1)
        self.assertEqual(activations[0].activation_token, "wayland-token")

        # Other sessions/IDs are not authority to invoke this mediator.
        bus.emit(
            signal_message(
                PORTAL_PATH,
                GLOBAL_SHORTCUTS_INTERFACE,
                "Activated",
                signature="osta{sv}",
                body=[session, "other", 1, {}],
                sender=bus.portal_owner,
            )
        )
        await asyncio.sleep(0)
        self.assertEqual(len(activations), 1)

        bus.emit(
            signal_message(
                PORTAL_PATH,
                GLOBAL_SHORTCUTS_INTERFACE,
                "Activated",
                signature="osta{sv}",
                body=[session, "shielded-compose", 2, {}],
                sender=":9.999",
            )
        )
        await asyncio.sleep(0)
        self.assertEqual(len(activations), 1)

        await portal.close()
        self.assertTrue(bus.disconnected)
        self.assertEqual(bus.handlers, [])

    async def test_pinned_portal_owner_loss_closes_the_session_lifecycle(self) -> None:
        bus = FakeBus()
        portal = GlobalShortcutsPortal(bus, lambda _activation: None, bus.portal_owner)
        portal._owner_match_installed = True
        bus.emit(
            signal_message(
                DBUS_PATH,
                DBUS_INTERFACE,
                "NameOwnerChanged",
                signature="sss",
                body=[PORTAL_DESTINATION, bus.portal_owner, ":1.99"],
                sender=DBUS_DESTINATION,
            )
        )
        self.assertTrue(portal.closed.is_set())
        await portal.close()
        self.assertFalse(bus.match_rules)

    async def test_synchronous_callback_failure_does_not_escape_bus_handler(self) -> None:
        bus = FakeBus()

        def fail(_activation):
            raise RuntimeError("private callback detail")

        portal = GlobalShortcutsPortal(bus, fail, bus.portal_owner)
        portal.session_handle = "/org/freedesktop/portal/desktop/session/1_77/test"
        portal.shortcut_ids = frozenset({"shielded-compose"})
        handled = portal._handle_signal(
            signal_message(
                PORTAL_PATH,
                GLOBAL_SHORTCUTS_INTERFACE,
                "Activated",
                signature="osta{sv}",
                body=[portal.session_handle, "shielded-compose", 1, {}],
                sender=bus.portal_owner,
            )
        )
        self.assertFalse(handled)
        await portal.close()

    async def test_order_and_binding_policy_fail_closed(self) -> None:
        bus = FakeBus()
        portal = GlobalShortcutsPortal(bus, lambda _activation: None, bus.portal_owner)
        with self.assertRaises(PolicyError):
            await portal.bind_shortcuts((ShortcutSpec("id", "description"),))
        portal.session_handle = "/org/freedesktop/portal/desktop/session/1_77/existing"
        portal.shortcut_ids = frozenset({"already"})
        with self.assertRaises(PolicyError):
            await portal.bind_shortcuts((ShortcutSpec("id", "description"),))
        await portal.close()


if __name__ == "__main__":
    unittest.main()
