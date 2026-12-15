# Private composition

The optional Qt 6 composer implements the plaintext-custody surface from
[issue #11](https://github.com/saya-si/sealtext/issues/11). It is deliberately
IME-independent: the shield owns a separate process and receives direct key
events rather than preedit or surrounding-text data from the target
application.

The interaction is deliberately **two-stage**. Recipient and metadata controls
are absent while text is being entered.

### 1. Capture

The initial surface is only an expandable private note strip:

```text
┌──────────────────────────────────────────────────────────┐
│ 🔒  Type privately…   Ctrl+Enter → recipients   Esc cancels │
└──────────────────────────────────────────────────────────┘
```

It begins at roughly one line, grows with multiline input up to a bounded
height, then scrolls. There is no visible recipient, metadata, cancel, or
continue control in this stage. **Enter** inserts a line break. **Ctrl+Enter**
submits the draft to the second stage; it does not seal yet. **Escape** cancels.
A masking preference can be selected in the addressing stage before returning
to edit.

### 2. Address and seal

After submission, the plaintext editor disappears. The surface shows only a
non-secret metric summary and the authority/context controls:

```text
Private draft · 83 characters · 3 lines · 91 bytes     [Edit draft]
Kind: note                 Target: project:example
Recipients: …
Sign as: …
                                               [Cancel] [Seal]
```

The body remains private in the shield process but is not rendered. **Edit
draft** returns to the first stage without losing it. In this stage,
**Ctrl+Enter** seals. **Escape** cancels the entire transaction and emits
nothing.

This ordering keeps the common operation visually close to an IME composition
region while deferring the rarer addressing decisions until they are needed.
The target application receives no draft, selection, preedit or plaintext
clipboard content from either stage.

## Run it standalone

Install from a checkout in a virtual environment. Configure `GNUPGHOME` as
for the CLI. Keep the existing environment if you use the default home.

```sh
python3 -m pip install '.[composer]'
sealtext-compose --stdout > note.seal
```

`--stdout` is the default and returns exactly one complete armored object.
A trusted invocation adapter may preselect one or more exact local primary
fingerprints:

```sh
sealtext-compose \
  --recipient ALICE_PRIMARY_FINGERPRINT \
  --recipient BOB_PRIMARY_FINGERPRINT \
  --stdout
```

Preselection does not occupy or alter the private capture stage. The recipient
set becomes active only after Ctrl+Enter moves the draft into addressing, where
all selected identities and full fingerprints are visible and reversible.
Unknown, malformed, expired, revoked, or unavailable recipients fail before the
shield opens.

For a desktop without a direct return adapter, explicit ciphertext-only
clipboard delivery is available:

```sh
sealtext-compose --copy
```

The shield keeps unrelated clipboard data untouched unless the user chooses
**Seal & copy** and sealing succeeds.

The surface accepts an advisory caret rectangle from an invocation adapter:

```sh
sealtext-compose --anchor 800,420,2,24 --stdout
```

On X11 and some desktop-specific backends this can influence placement. A
normal XDG-shell top-level on Wayland cannot generally place itself relative
to another application's caret, so the compositor may ignore it. The shield
must remain usable under compositor-selected placement. Precise anchoring is
an adapter responsibility, not a cryptographic requirement.

## Focus and multi-seat behavior

Standalone mode defaults to:

```sh
sealtext-compose --focus-loss mask
```

When global window activation leaves the shield, the body is obscured and the
surface is marked paused. Reactivating it restores the user's prior mask
choice. This avoids treating one compositor-wide active window as proof that
the invoking seat abandoned the transaction; Flow has independent primary
and supplementary seats.

Other bounded policies are available to invocation adapters:

```text
mask    obscure and pause, preserving the draft (standalone default)
cancel  destroy the draft and emit nothing
ignore  keep the current presentation unchanged
```

A future desktop mediator must apply cancellation and return policy to the
invoking seat and retained target context rather than relying only on global
`WindowDeactivate`. See
[issue #14](https://github.com/saya-si/sealtext/issues/14).

## Contract for invocation and return adapters

Invoke a fresh `sealtext-compose --stdout` process without a shell for each
request. The adapter owns the originating application context and must keep it
outside the composer. It must not forward shielded keystrokes or preedit to
the original application.

| Channel | Contract |
|---|---|
| stdin | Connect to the null device. The composer reads no request, selection, text or context from the caller. |
| stdout | Capture bytes until EOF. Success supplies exactly one complete ASCII-armored Sealtext message, preserving its line endings. There is no status prefix, JSON wrapper or extra newline. |
| stderr | Diagnostics only. Never insert diagnostics into a target. |
| Exit | 0 means success. 1 means cancellation, 2 means invalid invocation and 3 means unavailable keys, setup failure, sealing failure or timeout. Treat any nonzero or abnormal termination as failure. |

Buffer the complete result. Check successful exit, one valid encrypted
envelope and a still-live, unambiguous original context before committing the
exact bytes once. Discard partial or invalid output, even on a write error.
Cancel or refuse return when the context changes or disappears or the caller's
deadline expires. Never retry by typing text into whichever window happens to
be active.

Fcitx can provide the most precise cursor rectangle and `commitString()`
return path, but it is optional. The IME-independent mediator in issue #14 is
intended to use a configurable global shortcut and select among available
anchor and ciphertext-return backends. Its final fallback may explicitly copy
**ciphertext**; plaintext never enters a return backend.

## Key and plaintext handling

The chooser reads a local GnuPG `--with-colons --with-secret --list-keys`
snapshot with network discovery disabled. It associates each usable primary
or subkey with its complete v4 primary fingerprint. The first usable UID is a
display label only. Verify fingerprints independently, especially when labels
match. Revoked, expired, disabled and unsupported keys are excluded. Signing
requires local secret material on the actual signing key. An absent secret, a
stub or a card serial alone does not establish availability. The CLI checks
the selected primaries again when sealing.

The private composer sets `RLIMIT_CORE=0`, writes and verifies a zero Linux
`coredump_filter`, and verifies `PR_SET_DUMPABLE=0`; it fails closed before
reading keys or creating the shield. Dumpability blocks piped collectors and
ptrace-style access to the plaintext-owning process. The zero memory-map filter
survives `exec`, covering GnuPG descendants even on hosts where exec resets
dumpability. Each seal request starts through `sealtext.worker`, which creates
a private POSIX session/process group and reapplies the same boundary before
replacing itself with the CLI. GnuPG inherits that group and resource limit; the shared GnuPG
agent does not. Cancellation, timeout, context loss, and successful completion
all drain the owned process group before the transaction is considered closed.

The private fields take direct key events. External input methods,
surrounding-text queries, clipboard editing, automatic selection export and
drag-and-drop are deliberately unavailable. Masking still exposes length and
line breaks. The composer passes the body, kind and target only through an
anonymous pipe to `sealtext seal --context-stdin`. Only fixed options and full
primary fingerprints go in the command arguments. No form content goes into
environment variables, logs, plaintext temporary files or clipboard data. The
composer discards child diagnostics, times out sealing after 120 seconds and
checks the returned envelope before delivery.

These precautions depend on a trusted local session. Qt, Python, the OS and
GnuPG can hold copies in memory. Clearing a field does not guarantee
zeroization or protect against screen capture, keyloggers, swap or a
compromised desktop. See the [threat model](threat-model.md).

## Verification

With the composer extra installed, run the full suite from the checkout.

```sh
QT_QPA_PLATFORM=offscreen PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Tests use an offscreen Qt clipboard and disposable GnuPG homes. They cover key
filtering, the two-stage capture/address transition, exact draft preservation,
Unicode, masking, cancellation, focus-loss policies, child failures and
ciphertext-only delivery. Native
Fedora KDE/Wayland behavior still requires a desktop check before merge.
Testing an actual global shortcut, retained target transaction or Grist
insertion belongs to the separate mediator/Fcitx adapters.
