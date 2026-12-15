# Changelog

## Unreleased

- Added an IME-independent XDG GlobalShortcuts mediator, a race-safe portal request provider, explicit host-app Registry/desktop-entry lifecycle, and a desktop-neutral transaction/context-revalidation model; the first return backend copies ciphertext only.

- Added one canonical offline OpenPGP certificate/key-material model for recipient selection, signer selection, and copied-ciphertext recipient recognition.
- Added an optional IME-independent Qt 6 shield: a two-stage thin private draft followed by recipient/signing/context choice, bounded focus-loss policies, advisory anchoring, local key selection, and piped context input for `sealtext seal`.
- Bound each shielded sealing transaction to a private POSIX process group, disabled process-memory dumps, and drain all owned descendants on cancellation and success.
- Routed copied-ciphertext recognition and explicit open/inspect actions through the same private-session worker; timeout, replacement, cancellation, failure, and success drain all owned descendants before results are emitted.

- Specified the Sealtext 1 packet profile, canonical fields, extensions and version handling.
- Enforced primary fingerprints when sealing and reported visible recipient discrepancies on inspection and release.
- Tightened verification before release. Earlier experimental objects using compressed data, text signatures or other unsupported envelopes may now be rejected.
- Added canonical payload vectors and a two-way interoperability test with OpenPGP.js.

## 0.1.0a0 — 2026-12-14

- Initial public pre-alpha repository.
- Drafted the `sealtext/1` canonical inner payload.
- Added signed multi-recipient OpenPGP sealing.
- Added verified metadata inspection and explicit plaintext opening.
- Added target/kind/object/issuer guards.
- Added direct child-process delivery through standard input.
- Added Linux anonymous-memory staging and end-to-end tests with disposable keys.
