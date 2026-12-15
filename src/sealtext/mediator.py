"""IME-independent transaction semantics for shielded desktop composition.

This module has no desktop, portal, clipboard, or input-method dependency. It
models what an invocation provider may claim, how a returned ciphertext is
validated, and which context must still match before a direct return backend is
allowed to act.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from io import BytesIO
from typing import Final

from .core import FormatError, PolicyError
from .envelope import encrypted_envelope, read_armor

MAX_CIPHERTEXT: Final = 128 * 1024
_MAX_FIELD: Final = 256
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{15,95}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class TransactionPhase(str, Enum):
    CAPTURING = "capturing"
    ADDRESSING = "addressing"
    RETURN_PENDING = "return-pending"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    EXPIRED = "expired"


class ReturnMode(str, Enum):
    CIPHERTEXT_CLIPBOARD = "ciphertext-clipboard"
    STDOUT = "stdout"
    FCITX_COMMIT = "fcitx-commit"
    ACCESSIBILITY_INSERT = "accessibility-insert"

    @property
    def requires_target_revalidation(self) -> bool:
        return self in {self.FCITX_COMMIT, self.ACCESSIBILITY_INSERT}


@dataclass(frozen=True)
class Anchor:
    """Advisory logical-pixel caret rectangle; never an authority claim."""

    x: int
    y: int
    width: int = 0
    height: int = 0

    def __post_init__(self) -> None:
        for name, value in (("x", self.x), ("y", self.y), ("width", self.width), ("height", self.height)):
            if type(value) is not int or not -(2**31) <= value < 2**31:
                raise ValueError(f"anchor {name} is outside signed 32-bit range")
        if self.width < 0 or self.height < 0:
            raise ValueError("anchor size cannot be negative")

    def cli_value(self) -> str:
        return f"{self.x},{self.y},{self.width},{self.height}"


def _field(name: str, value: str | None) -> str | None:
    if value is None:
        return None
    if not value or len(value) > _MAX_FIELD or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"invalid {name}")
    return value


@dataclass(frozen=True)
class InvocationContext:
    """Bounded evidence about the place from which composition was invoked."""

    nonce: str
    created_monotonic_ns: int
    expires_monotonic_ns: int
    seat: str | None = None
    session: str | None = None
    application: str | None = None
    target: str | None = None
    generation: str | None = None
    surrounding_sha256: str | None = None
    anchor: Anchor | None = None

    def __post_init__(self) -> None:
        if not _TOKEN.fullmatch(self.nonce):
            raise ValueError("invalid transaction nonce")
        if (
            type(self.created_monotonic_ns) is not int
            or type(self.expires_monotonic_ns) is not int
            or self.created_monotonic_ns < 0
            or self.expires_monotonic_ns <= self.created_monotonic_ns
        ):
            raise ValueError("invalid transaction lifetime")
        for name in ("seat", "session", "application", "target", "generation"):
            object.__setattr__(self, name, _field(name, getattr(self, name)))
        if self.surrounding_sha256 is not None and not _DIGEST.fullmatch(self.surrounding_sha256):
            raise ValueError("invalid surrounding-state digest")

    @classmethod
    def create(
        cls,
        *,
        lifetime_seconds: float = 120.0,
        now_ns: int | None = None,
        seat: str | None = None,
        session: str | None = None,
        application: str | None = None,
        target: str | None = None,
        generation: str | None = None,
        surrounding_sha256: str | None = None,
        anchor: Anchor | None = None,
    ) -> "InvocationContext":
        if not 1.0 <= lifetime_seconds <= 900.0:
            raise ValueError("transaction lifetime must be between 1 and 900 seconds")
        created = time.monotonic_ns() if now_ns is None else now_ns
        return cls(
            nonce="sealtext_" + secrets.token_hex(16),
            created_monotonic_ns=created,
            expires_monotonic_ns=created + int(lifetime_seconds * 1_000_000_000),
            seat=seat,
            session=session,
            application=application,
            target=target,
            generation=generation,
            surrounding_sha256=surrounding_sha256,
            anchor=anchor,
        )

    def expired(self, now_ns: int | None = None) -> bool:
        now = time.monotonic_ns() if now_ns is None else now_ns
        return now >= self.expires_monotonic_ns

    def revalidates(self, observed: "InvocationContext", *, now_ns: int | None = None) -> bool:
        """Require every original authority-bearing field to remain identical.

        Anchor is deliberately excluded: it is presentation metadata. The
        observed transaction may use a fresh nonce and lifetime; those do not
        identify the target application context.
        """
        if self.expired(now_ns) or observed.expired(now_ns):
            return False
        for name in (
            "seat",
            "session",
            "application",
            "target",
            "generation",
            "surrounding_sha256",
        ):
            expected = getattr(self, name)
            if expected is not None and getattr(observed, name) != expected:
                return False
        return True


@dataclass(frozen=True)
class ValidatedCiphertext:
    data: bytes = field(repr=False)
    sha256: str
    outer_encryption_profile: str
    visible_recipient_key_ids: tuple[str, ...]


def validate_ciphertext(data: bytes) -> ValidatedCiphertext:
    """Accept exactly one bounded Sealtext/OpenPGP outer envelope."""
    if not data or len(data) > MAX_CIPHERTEXT or b"\x00" in data:
        raise FormatError("ciphertext is empty, oversized, or contains NUL")
    packets = BytesIO()
    digest = read_armor(BytesIO(data), packets)
    envelope = encrypted_envelope(packets)
    return ValidatedCiphertext(
        data=data,
        sha256="sha256:" + digest,
        outer_encryption_profile=envelope.profile,
        visible_recipient_key_ids=envelope.recipient_key_ids,
    )


@dataclass
class MediatedTransaction:
    context: InvocationContext
    return_mode: ReturnMode
    phase: TransactionPhase = TransactionPhase.CAPTURING
    ciphertext: ValidatedCiphertext | None = None
    failure: str | None = None
    return_authorized: bool = field(default=False, repr=False)

    def _active(self) -> None:
        if self.phase in {
            TransactionPhase.COMPLETED,
            TransactionPhase.CANCELLED,
            TransactionPhase.FAILED,
            TransactionPhase.EXPIRED,
        }:
            raise PolicyError(f"transaction is already {self.phase.value}")

    def advance_to_addressing(self, *, now_ns: int | None = None) -> None:
        self._active()
        if self.context.expired(now_ns):
            self.phase = TransactionPhase.EXPIRED
            raise PolicyError("transaction expired")
        if self.phase != TransactionPhase.CAPTURING:
            raise PolicyError("addressing can follow only private capture")
        self.phase = TransactionPhase.ADDRESSING

    def accept_ciphertext(self, data: bytes, *, now_ns: int | None = None) -> ValidatedCiphertext:
        self._active()
        if self.context.expired(now_ns):
            self.phase = TransactionPhase.EXPIRED
            raise PolicyError("transaction expired")
        if self.phase not in {TransactionPhase.CAPTURING, TransactionPhase.ADDRESSING}:
            raise PolicyError("ciphertext result is not expected in this phase")
        self.ciphertext = validate_ciphertext(data)
        self.return_authorized = False
        self.phase = TransactionPhase.RETURN_PENDING
        return self.ciphertext

    def authorize_return(
        self,
        *,
        observed_context: InvocationContext | None = None,
        now_ns: int | None = None,
    ) -> ValidatedCiphertext:
        self._active()
        if self.phase != TransactionPhase.RETURN_PENDING or self.ciphertext is None:
            raise PolicyError("no validated ciphertext is pending return")
        if self.context.expired(now_ns):
            self.phase = TransactionPhase.EXPIRED
            raise PolicyError("transaction expired")
        if self.return_mode.requires_target_revalidation:
            if observed_context is None or not self.context.revalidates(observed_context, now_ns=now_ns):
                raise PolicyError("originating target context did not revalidate")
        self.return_authorized = True
        return self.ciphertext

    def complete(self) -> None:
        self._active()
        if (
            self.phase != TransactionPhase.RETURN_PENDING
            or self.ciphertext is None
            or not self.return_authorized
        ):
            raise PolicyError("transaction cannot complete before an authorized return")
        self.phase = TransactionPhase.COMPLETED

    def cancel(self) -> None:
        self._active()
        self.ciphertext = None
        self.return_authorized = False
        self.phase = TransactionPhase.CANCELLED

    def fail(self, reason: str) -> None:
        self._active()
        self.ciphertext = None
        self.return_authorized = False
        self.failure = _field("failure reason", reason)
        self.phase = TransactionPhase.FAILED
