from __future__ import annotations

import base64
import hashlib
import unittest
from dataclasses import replace

from sealtext.core import FormatError, PolicyError
from sealtext.mediator import (
    MAX_CIPHERTEXT,
    Anchor,
    InvocationContext,
    MediatedTransaction,
    ReturnMode,
    TransactionPhase,
    validate_ciphertext,
)


def armored_envelope(key_id: str = "0123456789ABCDEF") -> bytes:
    packets = (
        b"\x84\x0b\x03"
        + bytes.fromhex(key_id)
        + b"\x12\x00"
        + b"\xd2\x01\x01"
    )
    encoded = base64.b64encode(packets)
    return (
        b"-----BEGIN PGP MESSAGE-----\n\n"
        + encoded
        + b"\n-----END PGP MESSAGE-----\n"
    )


class InvocationContextTests(unittest.TestCase):
    def test_create_bounds_lifetime_and_fields(self) -> None:
        context = InvocationContext.create(
            lifetime_seconds=12.5,
            now_ns=1_000,
            seat="seat0",
            session="wayland-7",
            application="org.example.Editor",
            target="input-context-42",
            generation="17",
            surrounding_sha256="sha256:" + "a" * 64,
            anchor=Anchor(10, -20, 2, 24),
        )
        self.assertTrue(context.nonce.startswith("sealtext_"))
        self.assertEqual(context.expires_monotonic_ns, 12_500_001_000)
        self.assertEqual(context.anchor.cli_value(), "10,-20,2,24")
        self.assertFalse(context.expired(12_500_000_999))
        self.assertTrue(context.expired(12_500_001_000))

        for lifetime in (0, 0.9, 901):
            with self.subTest(lifetime=lifetime), self.assertRaises(ValueError):
                InvocationContext.create(lifetime_seconds=lifetime, now_ns=0)
        with self.assertRaises(ValueError):
            InvocationContext.create(now_ns=0, seat="bad\nseat")
        with self.assertRaises(ValueError):
            InvocationContext.create(now_ns=0, surrounding_sha256="sha256:BAD")
        with self.assertRaises(ValueError):
            Anchor(0, 0, -1, 0)

    def test_revalidation_is_exact_for_authority_but_ignores_anchor(self) -> None:
        original = InvocationContext.create(
            now_ns=100,
            seat="seat0",
            session="world-a",
            application="editor",
            target="context-1",
            generation="9",
            surrounding_sha256="sha256:" + "b" * 64,
            anchor=Anchor(1, 2, 3, 4),
        )
        observed = replace(
            original,
            nonce="sealtext_" + "c" * 32,
            created_monotonic_ns=200,
            expires_monotonic_ns=300_000_000_000,
            anchor=Anchor(900, 800, 1, 1),
        )
        self.assertTrue(original.revalidates(observed, now_ns=1_000))
        for field in ("seat", "session", "application", "target", "generation", "surrounding_sha256"):
            with self.subTest(field=field):
                different = (
                    "sha256:" + "e" * 64
                    if field == "surrounding_sha256"
                    else "different"
                )
                self.assertFalse(
                    original.revalidates(
                        replace(observed, **{field: different}),
                        now_ns=1_000,
                    )
                )
        self.assertFalse(original.revalidates(observed, now_ns=original.expires_monotonic_ns))


class CiphertextTests(unittest.TestCase):
    def test_one_exact_envelope_is_validated_without_plaintext(self) -> None:
        data = armored_envelope()
        validated = validate_ciphertext(data)
        self.assertEqual(validated.data, data)
        self.assertEqual(validated.sha256, "sha256:" + hashlib.sha256(data).hexdigest())
        self.assertEqual(validated.outer_encryption_profile, "seipd-v1-mdc")
        self.assertEqual(validated.visible_recipient_key_ids, ("0123456789ABCDEF",))

    def test_invalid_or_augmented_results_fail_closed(self) -> None:
        data = armored_envelope()
        for invalid in (
            b"",
            data + b"carrier suffix",
            b"carrier prefix" + data,
            data.replace(b"PGP", b"P\x00P", 1),
            b"x" * (MAX_CIPHERTEXT + 1),
        ):
            with self.subTest(size=len(invalid)), self.assertRaises(FormatError):
                validate_ciphertext(invalid)


class TransactionTests(unittest.TestCase):
    def context(self) -> InvocationContext:
        return InvocationContext.create(
            now_ns=1_000,
            lifetime_seconds=100,
            seat="seat0",
            session="world-a",
            application="editor",
            target="context-1",
            generation="9",
            surrounding_sha256="sha256:" + "d" * 64,
        )

    def test_two_stage_state_and_explicit_clipboard_return(self) -> None:
        transaction = MediatedTransaction(
            self.context(), ReturnMode.CIPHERTEXT_CLIPBOARD
        )
        self.assertEqual(transaction.phase, TransactionPhase.CAPTURING)
        transaction.advance_to_addressing(now_ns=2_000)
        self.assertEqual(transaction.phase, TransactionPhase.ADDRESSING)
        result = transaction.accept_ciphertext(armored_envelope(), now_ns=3_000)
        self.assertEqual(transaction.phase, TransactionPhase.RETURN_PENDING)
        with self.assertRaises(PolicyError):
            transaction.complete()
        self.assertIs(transaction.authorize_return(now_ns=4_000), result)
        self.assertTrue(transaction.return_authorized)
        transaction.complete()
        self.assertEqual(transaction.phase, TransactionPhase.COMPLETED)
        with self.assertRaises(PolicyError):
            transaction.cancel()

    def test_direct_return_requires_exact_target_revalidation(self) -> None:
        original = self.context()
        transaction = MediatedTransaction(original, ReturnMode.FCITX_COMMIT)
        transaction.advance_to_addressing(now_ns=2_000)
        transaction.accept_ciphertext(armored_envelope(), now_ns=3_000)
        with self.assertRaises(PolicyError):
            transaction.authorize_return(now_ns=4_000)
        with self.assertRaises(PolicyError):
            transaction.authorize_return(
                observed_context=replace(original, generation="10"),
                now_ns=4_000,
            )
        self.assertIsNotNone(
            transaction.authorize_return(
                observed_context=replace(
                    original,
                    nonce="sealtext_" + "e" * 32,
                    anchor=Anchor(99, 99),
                ),
                now_ns=4_000,
            )
        )

    def test_expiry_cancel_failure_and_out_of_order_operations(self) -> None:
        context = self.context()
        transaction = MediatedTransaction(context, ReturnMode.STDOUT)
        with self.assertRaises(PolicyError):
            transaction.authorize_return(now_ns=2_000)
        transaction.cancel()
        self.assertEqual(transaction.phase, TransactionPhase.CANCELLED)
        with self.assertRaises(PolicyError):
            transaction.accept_ciphertext(armored_envelope(), now_ns=3_000)

        expired = MediatedTransaction(context, ReturnMode.STDOUT)
        with self.assertRaises(PolicyError):
            expired.advance_to_addressing(now_ns=context.expires_monotonic_ns)
        self.assertEqual(expired.phase, TransactionPhase.EXPIRED)

        failed = MediatedTransaction(context, ReturnMode.STDOUT)
        failed.fail("composer exited without ciphertext")
        self.assertEqual(failed.phase, TransactionPhase.FAILED)
        self.assertIsNone(failed.ciphertext)
        self.assertEqual(failed.failure, "composer exited without ciphertext")


if __name__ == "__main__":
    unittest.main()
