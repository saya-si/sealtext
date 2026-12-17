# Changelog

## Unreleased

## 0.1.0a2 — 2026-12-17

- Added offline missing-signer recovery without weakening authenticated release: a recipient may supply a local public certificate pinned by full primary fingerprint and, when retained or loaded from a registry, exact SHA-256. Verification occurs in a disposable public-only GnuPG home with automatic discovery and import disabled; UID and email labels never authorize identity.
- Added a first-class desktop missing-signer state that labels issuer and one-pass key ID as unverified/advisory, releases no plaintext, requires a fresh post-verification action, and makes permanent public-certificate import a separate confirmed operation followed by local re-verification.
- Added adversarial coverage for same-UID wrong keys, absent signing bindings, revoked or expired certificates, forged signed data, mixed/secret packets, context mismatch, ownertrust/private-custody drift, and network lookup paths.
- Published the dedicated Saya Sealtext v1 public certificate and its exact primary, signing, encryption and file-digest pins. No Sealtext wire-format or protocol semantics changed.

## 0.1.0a1 — 2026-12-16

- Added explicit one-shot clipboard dispatch for ordinary text or exact Sealtext armor. It reuses the private selection classifier and transport, installs no clipboard monitor, and is suitable for a separate `Ctrl+Alt+E` binding.

- Added explicit Ctrl+E selection dispatch without clipboard monitoring: no live selection opens a blank shield, ordinary selected UTF-8 prefills the private composer, and one selected Sealtext object opens a one-shot recipient/action palette. A focused, visible AT-SPI text range beneath the active window supplies liveness while Wayland primary selection preserves agreeing exact bytes; cancellation uses a non-swallowable runtime boundary, unwinds both dispatcher and witness, drains separately-sessioned selection readers, and preserves one configured GnuPG executable through composition and Edit & reseal.
- Added bounded `--draft-stdin` composition and sealed anonymous-memory handoff between the selection dispatcher and private surfaces; selected text never enters argv, environment variables, a plaintext temporary file or the ordinary clipboard.
- Replaced the clipboard-recognition daemon with an explicit one-ciphertext `sealtext-actions` process, including inspect, timed reveal, warned plaintext copy, and direct edit-into-fresh-composer actions.
- Restricted selection witnessing to active, visible AT-SPI top-level windows before descending into text objects, avoiding full-desktop accessibility scans while preserving fail-closed ambiguity checks.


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
