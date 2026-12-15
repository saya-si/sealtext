"""XDG GlobalShortcuts portal provider for the IME-independent mediator.

The portal is only an invocation provider. It does not own private text,
recipient selection, target continuity, or ciphertext return policy.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import secrets
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .core import PlatformError, PolicyError

try:  # Optional `mediator` extra.
    from dbus_fast import BusType, Message, MessageType, Variant
    from dbus_fast.aio import MessageBus
except ImportError:  # pragma: no cover - exercised without the optional extra.
    BusType = Message = MessageType = Variant = MessageBus = None  # type: ignore[assignment]

PORTAL_DESTINATION = "org.freedesktop.portal.Desktop"
PORTAL_PATH = "/org/freedesktop/portal/desktop"
GLOBAL_SHORTCUTS_INTERFACE = "org.freedesktop.portal.GlobalShortcuts"
REQUEST_INTERFACE = "org.freedesktop.portal.Request"
SESSION_INTERFACE = "org.freedesktop.portal.Session"
PROPERTIES_INTERFACE = "org.freedesktop.DBus.Properties"
DBUS_DESTINATION = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"
DBUS_INTERFACE = "org.freedesktop.DBus"
REGISTRY_INTERFACE = "org.freedesktop.host.portal.Registry"

_PORTAL_START_SUCCESS = frozenset({1, 2})
_ABORT_TIMEOUT_SECONDS = 1.0
_CLOSE_TIMEOUT_SECONDS = 1.0
_OWNER_MATCH = (
    "type='signal',sender='org.freedesktop.DBus',"
    "interface='org.freedesktop.DBus',member='NameOwnerChanged',"
    "arg0='org.freedesktop.portal.Desktop'"
)

_OBJECT_ELEMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_SHORTCUT_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_TRIGGER = re.compile(r"(?:(?:CTRL|ALT|SHIFT|NUM|LOGO)\+)*[A-Za-z0-9_]{1,64}\Z")


class PortalError(PlatformError):
    """The portal was unavailable, malformed, refused, or timed out."""


@dataclass(frozen=True)
class ShortcutSpec:
    shortcut_id: str
    description: str
    preferred_trigger: str | None = None

    def __post_init__(self) -> None:
        if not _SHORTCUT_ID.fullmatch(self.shortcut_id):
            raise ValueError("invalid shortcut identifier")
        if not self.description or len(self.description) > 160 or any(
            ord(character) < 0x20 for character in self.description
        ):
            raise ValueError("invalid shortcut description")
        if self.preferred_trigger is not None and not _TRIGGER.fullmatch(
            self.preferred_trigger
        ):
            raise ValueError("invalid preferred shortcut trigger")


@dataclass(frozen=True)
class PortalResponse:
    response: int
    results: dict[str, Any]

    @property
    def accepted(self) -> bool:
        return self.response == 0


@dataclass(frozen=True)
class ShortcutActivation:
    session_handle: str
    shortcut_id: str
    timestamp: int
    activation_token: str | None
    options: dict[str, Any]


def _require_dbus() -> None:
    if MessageBus is None:
        raise PortalError("install the optional mediator dependencies")


def portal_token(prefix: str) -> str:
    token = f"{prefix}_{secrets.token_hex(16)}"
    if not _OBJECT_ELEMENT.fullmatch(token):  # Defensive against future edits.
        raise AssertionError("generated invalid portal token")
    return token


def sender_segment(unique_name: str) -> str:
    if not re.fullmatch(r":[0-9]+(?:\.[0-9]+)+", unique_name):
        raise PortalError("session bus returned an invalid unique name")
    return unique_name[1:].replace(".", "_")


def request_path(unique_name: str, token: str) -> str:
    if not _OBJECT_ELEMENT.fullmatch(token):
        raise ValueError("invalid request token")
    return f"/org/freedesktop/portal/desktop/request/{sender_segment(unique_name)}/{token}"


def session_path(unique_name: str, token: str) -> str:
    if not _OBJECT_ELEMENT.fullmatch(token):
        raise ValueError("invalid session token")
    return f"/org/freedesktop/portal/desktop/session/{sender_segment(unique_name)}/{token}"


def unwrap(value: Any) -> Any:
    if Variant is not None and isinstance(value, Variant):
        return unwrap(value.value)
    if isinstance(value, dict):
        return {str(key): unwrap(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [unwrap(item) for item in value]
    return value


def _message_error(reply: Any, operation: str) -> None:
    if reply is None:
        raise PortalError(f"portal returned no reply for {operation}")
    if reply.message_type == MessageType.ERROR:
        # Do not expose backend-provided text; it may contain private paths or labels.
        raise PortalError(f"portal rejected {operation}")
    if reply.message_type != MessageType.METHOD_RETURN:
        raise PortalError(f"portal returned an invalid reply for {operation}")


class PortalRequestRouter:
    """Race-free Request::Response routing using caller-predicted handles."""

    def __init__(self, bus: Any, portal_owner: str) -> None:
        self.bus = bus
        if not re.fullmatch(r":[0-9]+(?:\.[0-9]+)+", portal_owner):
            raise PortalError("portal has an invalid unique bus owner")
        self.portal_owner = portal_owner
        self.pending: dict[str, asyncio.Future[PortalResponse]] = {}
        self.early: OrderedDict[str, PortalResponse] = OrderedDict()
        self.closed = False
        self.bus.add_message_handler(self._handle)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.bus.remove_message_handler(self._handle)
        for future in self.pending.values():
            if not future.done():
                future.cancel()
        self.pending.clear()
        self.early.clear()

    def _handle(self, message: Any) -> bool:
        if not (
            message.message_type == MessageType.SIGNAL
            and message.sender == self.portal_owner
            and message.interface == REQUEST_INTERFACE
            and message.member == "Response"
            and isinstance(message.path, str)
            and len(message.body) == 2
        ):
            return False
        response, results = message.body
        if type(response) is not int or not isinstance(results, dict):
            return False
        value = PortalResponse(response, unwrap(results))
        future = self.pending.pop(message.path, None)
        if future is not None and not future.done():
            future.set_result(value)
        else:
            self.early[message.path] = value
            while len(self.early) > 16:
                self.early.popitem(last=False)
        return False

    def _future(self, path: str) -> asyncio.Future[PortalResponse]:
        if path in self.pending:
            raise PortalError("duplicate portal request path")
        future = asyncio.get_running_loop().create_future()
        early = self.early.pop(path, None)
        if early is not None:
            future.set_result(early)
        else:
            self.pending[path] = future
        return future

    async def call(
        self,
        message: Any,
        *,
        expected_path: str,
        operation: str,
        timeout: float = 60.0,
    ) -> PortalResponse:
        future = self._future(expected_path)
        returned_path = expected_path
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            remaining = max(0.001, deadline - loop.time())
            reply = await asyncio.wait_for(self.bus.call(message), remaining)
            _message_error(reply, operation)
            if len(reply.body) != 1 or not isinstance(reply.body[0], str):
                raise PortalError(f"portal returned an invalid handle for {operation}")
            returned_path = reply.body[0]
            if returned_path != expected_path and not future.done():
                self.pending.pop(expected_path, None)
                early = self.early.pop(returned_path, None)
                if early is not None:
                    future.set_result(early)
                else:
                    self.pending[returned_path] = future
            remaining = max(0.001, deadline - loop.time())
            return await asyncio.wait_for(future, remaining)
        except asyncio.CancelledError:
            await self.abort(returned_path)
            raise
        except asyncio.TimeoutError as exc:
            await self.abort(returned_path)
            raise PortalError(f"portal timed out during {operation}") from exc
        except PortalError:
            await self.abort(returned_path)
            raise
        except Exception as exc:
            await self.abort(returned_path)
            raise PortalError(f"portal failed during {operation}") from exc
        finally:
            self.pending.pop(expected_path, None)
            self.pending.pop(returned_path, None)
            if not future.done():
                future.cancel()

    async def abort(self, path: str) -> None:
        """Best-effort request cancellation that cannot defeat the caller deadline."""
        task = asyncio.create_task(
            self.bus.call(
                Message(
                    destination=PORTAL_DESTINATION,
                    path=path,
                    interface=REQUEST_INTERFACE,
                    member="Close",
                )
            )
        )
        try:
            await asyncio.wait_for(task, _ABORT_TIMEOUT_SECONDS)
        except BaseException:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


ActivationCallback = Callable[[ShortcutActivation], Awaitable[None] | None]


class GlobalShortcutsPortal:
    """One versioned global-shortcut session on the XDG desktop portal."""

    def __init__(
        self,
        bus: Any,
        callback: ActivationCallback,
        portal_owner: str,
    ) -> None:
        self.bus = bus
        self.callback = callback
        self.portal_owner = portal_owner
        self.router = PortalRequestRouter(bus, portal_owner)
        self.version = 0
        self.session_handle: str | None = None
        self.shortcut_ids: frozenset[str] = frozenset()
        self.closed = asyncio.Event()
        self._closed = False
        self._owner_match_installed = False
        self._callback_tasks: set[asyncio.Task[Any]] = set()
        self.bus.add_message_handler(self._handle_signal)

    @classmethod
    async def connect(
        cls,
        callback: ActivationCallback,
        *,
        bus_address: str | None = None,
        app_id: str | None = None,
    ) -> "GlobalShortcutsPortal":
        _require_dbus()
        bus = await MessageBus(
            bus_address=bus_address,
            bus_type=BusType.SESSION,
        ).connect()
        portal: GlobalShortcutsPortal | None = None
        try:
            await cls._activate_portal_service(bus)
            owner_before = await cls._read_portal_owner(bus)
            if app_id is not None:
                await cls._register_host_app(bus, app_id)
                owner_after = await cls._read_portal_owner(bus)
                if owner_after != owner_before:
                    raise PortalError("desktop portal restarted during host registration")
            portal = cls(bus, callback, owner_before)
            await portal._watch_portal_owner()
            owner_after_watch = await cls._read_portal_owner(bus)
            if owner_after_watch != owner_before or portal.closed.is_set():
                raise PortalError("desktop portal changed while lifecycle watch was installed")
            portal.version = await portal._read_version()
            if portal.version < 1:
                raise PortalError("desktop portal does not provide GlobalShortcuts")
            return portal
        except BaseException:
            if portal is not None:
                await portal.close()
            else:
                try:
                    bus.disconnect()
                except Exception:
                    pass
            raise

    @staticmethod
    async def _activate_portal_service(bus: Any) -> None:
        """Start the D-Bus activatable portal without making a portal API call."""
        reply = await bus.call(
            Message(
                destination=DBUS_DESTINATION,
                path=DBUS_PATH,
                interface=DBUS_INTERFACE,
                member="StartServiceByName",
                signature="su",
                body=[PORTAL_DESTINATION, 0],
            )
        )
        _message_error(reply, "desktop portal activation")
        if (
            len(reply.body) != 1
            or type(reply.body[0]) is not int
            or reply.body[0] not in _PORTAL_START_SUCCESS
        ):
            raise PortalError("session bus could not activate the desktop portal")

    @staticmethod
    async def _read_portal_owner(bus: Any) -> str:
        reply = await bus.call(
            Message(
                destination=DBUS_DESTINATION,
                path=DBUS_PATH,
                interface=DBUS_INTERFACE,
                member="GetNameOwner",
                signature="s",
                body=[PORTAL_DESTINATION],
            )
        )
        _message_error(reply, "desktop portal owner query")
        if (
            len(reply.body) != 1
            or not isinstance(reply.body[0], str)
            or not re.fullmatch(r":[0-9]+(?:\.[0-9]+)+", reply.body[0])
        ):
            raise PortalError("desktop portal returned an invalid owner")
        return reply.body[0]

    @staticmethod
    async def _register_host_app(bus: Any, app_id: str) -> None:
        if not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+",
            app_id,
        ):
            raise PortalError("invalid host application ID")
        reply = await bus.call(
            Message(
                destination=PORTAL_DESTINATION,
                path=PORTAL_PATH,
                interface=REGISTRY_INTERFACE,
                member="Register",
                signature="sa{sv}",
                body=[app_id, {}],
            )
        )
        _message_error(reply, "host application registration")
        if reply.body:
            raise PortalError("portal returned an invalid registration reply")

    async def _watch_portal_owner(self) -> None:
        reply = await self.bus.call(
            Message(
                destination=DBUS_DESTINATION,
                path=DBUS_PATH,
                interface=DBUS_INTERFACE,
                member="AddMatch",
                signature="s",
                body=[_OWNER_MATCH],
            )
        )
        _message_error(reply, "desktop portal lifecycle watch")
        if reply.body:
            raise PortalError("session bus returned an invalid lifecycle-watch reply")
        self._owner_match_installed = True

    async def _unwatch_portal_owner(self) -> None:
        if not self._owner_match_installed:
            return
        self._owner_match_installed = False
        task = asyncio.create_task(
            self.bus.call(
                Message(
                    destination=DBUS_DESTINATION,
                    path=DBUS_PATH,
                    interface=DBUS_INTERFACE,
                    member="RemoveMatch",
                    signature="s",
                    body=[_OWNER_MATCH],
                )
            )
        )
        try:
            await asyncio.wait_for(task, _CLOSE_TIMEOUT_SECONDS)
        except BaseException:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _read_version(self) -> int:
        reply = await self.bus.call(
            Message(
                destination=PORTAL_DESTINATION,
                path=PORTAL_PATH,
                interface=PROPERTIES_INTERFACE,
                member="Get",
                signature="ss",
                body=[GLOBAL_SHORTCUTS_INTERFACE, "version"],
            )
        )
        _message_error(reply, "GlobalShortcuts version query")
        if len(reply.body) != 1:
            raise PortalError("portal returned an invalid version")
        version = unwrap(reply.body[0])
        if type(version) is not int or version < 0:
            raise PortalError("portal returned an invalid version")
        return version

    async def create_session(self, *, timeout: float = 60.0) -> str:
        if self.session_handle is not None:
            raise PolicyError("global-shortcut session already exists")
        unique_name = self.bus.unique_name
        handle_token = portal_token("sealtext_create")
        session_token = portal_token("sealtext_session")
        expected_request = request_path(unique_name, handle_token)
        expected_session = session_path(unique_name, session_token)
        response = await self.router.call(
            Message(
                destination=PORTAL_DESTINATION,
                path=PORTAL_PATH,
                interface=GLOBAL_SHORTCUTS_INTERFACE,
                member="CreateSession",
                signature="a{sv}",
                body=[
                    {
                        "handle_token": Variant("s", handle_token),
                        "session_handle_token": Variant("s", session_token),
                    }
                ],
            ),
            expected_path=expected_request,
            operation="session creation",
            timeout=timeout,
        )
        if not response.accepted:
            raise PortalError("global-shortcut session was not accepted")
        handle = response.results.get("session_handle")
        if not isinstance(handle, str) or not handle.startswith(
            "/org/freedesktop/portal/desktop/session/"
        ):
            raise PortalError("portal omitted the global-shortcut session handle")
        if handle != expected_session:
            raise PortalError("portal returned an unexpected session path")
        self.session_handle = handle
        return handle

    async def bind_shortcuts(
        self,
        shortcuts: tuple[ShortcutSpec, ...],
        *,
        parent_window: str = "",
        timeout: float = 120.0,
    ) -> tuple[dict[str, Any], ...]:
        if self.session_handle is None:
            raise PolicyError("create the global-shortcut session before binding")
        if self.shortcut_ids:
            raise PolicyError("shortcuts may be bound only once per session")
        if not shortcuts:
            raise ValueError("at least one shortcut is required")
        ids = [shortcut.shortcut_id for shortcut in shortcuts]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate shortcut identifier")
        handle_token = portal_token("sealtext_bind")
        expected_request = request_path(self.bus.unique_name, handle_token)
        encoded = []
        for shortcut in shortcuts:
            properties = {"description": Variant("s", shortcut.description)}
            if shortcut.preferred_trigger:
                properties["preferred_trigger"] = Variant(
                    "s", shortcut.preferred_trigger
                )
            encoded.append([shortcut.shortcut_id, properties])
        response = await self.router.call(
            Message(
                destination=PORTAL_DESTINATION,
                path=PORTAL_PATH,
                interface=GLOBAL_SHORTCUTS_INTERFACE,
                member="BindShortcuts",
                signature="oa(sa{sv})sa{sv}",
                body=[
                    self.session_handle,
                    encoded,
                    parent_window,
                    {"handle_token": Variant("s", handle_token)},
                ],
            ),
            expected_path=expected_request,
            operation="shortcut binding",
            timeout=timeout,
        )
        if not response.accepted:
            raise PortalError("global shortcuts were not accepted")
        bound = response.results.get("shortcuts")
        if not isinstance(bound, list):
            raise PortalError("portal omitted the bound shortcut list")
        normalized: list[dict[str, Any]] = []
        accepted_ids: set[str] = set()
        for item in bound:
            if not (
                isinstance(item, list)
                and len(item) == 2
                and isinstance(item[0], str)
                and isinstance(item[1], dict)
                and item[0] in ids
            ):
                raise PortalError("portal returned a malformed shortcut binding")
            if item[0] in accepted_ids:
                raise PortalError("portal returned a duplicate shortcut binding")
            accepted_ids.add(item[0])
            normalized.append({"id": item[0], **item[1]})
        self.shortcut_ids = frozenset(accepted_ids)
        return tuple(normalized)

    def _handle_signal(self, message: Any) -> bool:
        if (
            message.message_type == MessageType.SIGNAL
            and message.sender == DBUS_DESTINATION
            and message.path == DBUS_PATH
            and message.interface == DBUS_INTERFACE
            and message.member == "NameOwnerChanged"
            and len(message.body) == 3
        ):
            name, old_owner, new_owner = message.body
            if (
                name == PORTAL_DESTINATION
                and old_owner == self.portal_owner
                and new_owner != old_owner
            ):
                self.closed.set()
            return False
        if (
            message.message_type != MessageType.SIGNAL
            or message.sender != self.portal_owner
        ):
            return False
        if (
            message.interface == SESSION_INTERFACE
            and message.member == "Closed"
            and message.path == self.session_handle
        ):
            self.closed.set()
            return False
        if not (
            message.path == PORTAL_PATH
            and message.interface == GLOBAL_SHORTCUTS_INTERFACE
            and message.member == "Activated"
            and len(message.body) == 4
        ):
            return False
        session, shortcut_id, timestamp, options = message.body
        if (
            session != self.session_handle
            or shortcut_id not in self.shortcut_ids
            or type(timestamp) is not int
            or timestamp < 0
            or not isinstance(options, dict)
        ):
            return False
        unwrapped = unwrap(options)
        activation_token = unwrapped.get("activation_token")
        if activation_token is not None and not isinstance(activation_token, str):
            activation_token = None
        activation = ShortcutActivation(
            session_handle=session,
            shortcut_id=shortcut_id,
            timestamp=timestamp,
            activation_token=activation_token,
            options=unwrapped,
        )
        try:
            result = self.callback(activation)
        except Exception:
            return False
        if inspect.isawaitable(result):
            task = asyncio.create_task(result)
            self._callback_tasks.add(task)

            def finished(current: asyncio.Task[Any]) -> None:
                self._callback_tasks.discard(current)
                if not current.cancelled():
                    current.exception()  # Retrieve without exposing diagnostics.

            task.add_done_callback(finished)
        return False

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        handle, self.session_handle = self.session_handle, None
        if handle is not None:
            task = asyncio.create_task(
                self.bus.call(
                    Message(
                        destination=PORTAL_DESTINATION,
                        path=handle,
                        interface=SESSION_INTERFACE,
                        member="Close",
                    )
                )
            )
            try:
                await asyncio.wait_for(task, _CLOSE_TIMEOUT_SECONDS)
            except BaseException:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        for task in tuple(self._callback_tasks):
            task.cancel()
        if self._callback_tasks:
            await asyncio.gather(*self._callback_tasks, return_exceptions=True)
        self._callback_tasks.clear()
        await self._unwatch_portal_owner()
        self.router.close()
        self.bus.remove_message_handler(self._handle_signal)
        try:
            self.bus.disconnect()
        except Exception:
            pass
