# Explicit Ctrl+E selection dispatch

Sealtext does not need to watch the clipboard. One explicit shortcut invocation
can inspect the **current selected range** once and choose the appropriate
private surface:

```text
Ctrl+E
  ├─ no live selection       → blank private composer
  ├─ ordinary UTF-8 selection → private composer prefilled with that text
  └─ exact Sealtext object    → recipient-aware ciphertext action palette
```

The global-shortcut mediator remains plaintext-blind. It launches
`sealtext-dispatch` as its configured composer command. The dispatcher invokes a
separate selection-witness provider, reads at most one bounded result, classifies
it, and then replaces itself with either `sealtext-compose` or
`sealtext-actions`.

## Why clipboard history is not a selection witness

A normal copy operation is application-owned and can represent many unrelated
intentions. A long-running process that inspects every clipboard change would
observe data without an explicit Sealtext invocation.

Wayland primary-selection bytes are also insufficient by themselves. They may
outlive the highlight, focused field, or even the application that created
them. Sealtext therefore distinguishes:

```text
SelectionCandidate = bytes still offered by a selection transport
SelectionWitness   = one currently focused accessible text range
```

`sealtext-selection-witness` first enumerates only active, visible AT-SPI
top-level windows, then traverses those bounded subtrees for one non-empty
selection on a focused, visible, showing text object. Inactive application
trees are never recursively scanned. This rejects stale focus states retained
by hidden or inactive objects and keeps invocation latency proportional to the
active surface rather than the whole accessible desktop.
Wayland primary selection is read only after that proof and is used only when
its bytes agree exactly. If the primary selection is stale or
disagrees—even only in line endings—the current accessible range is authoritative.
If no unique focused range can be proved, the witness emits no
bytes and Ctrl+E opens a blank composer.

This path is independent of Fcitx. Applications must expose a usable accessible
text selection. A browser extension, native app adapter, or optional input-method
backend may provide a stronger witness for applications that do not.


## Explicit clipboard source

Clipboard bytes are never inspected ambiently. A separate explicit invocation may
use `sealtext-clipboard-read` as the dispatcher source:

```sh
sealtext-dispatch \
  --composer /absolute/path/sealtext-compose \
  --actions /absolute/path/sealtext-actions \
  --sealtext-cli /absolute/path/sealtext \
  --selection-reader /absolute/path/sealtext-clipboard-read \
  --copy
```

This is suitable for a `Ctrl+Alt+E` binding. It reads the current text clipboard
once, applies the same bounded classifier and anonymous sealed-memory transport,
and exits. Ordinary UTF-8 becomes a private draft; exact Sealtext armor opens the
action palette. Empty, binary, oversized or unavailable clipboard content opens a
blank shield. No process remains to observe later clipboard changes.

This path is useful for carriers whose focused object does not expose its value as
a live accessibility selection. In Grist, for example, copy the focused cell and
then invoke the clipboard action. A direct decrypt-and-copy shortcut is
intentionally not provided; plaintext disclosure remains an explicit palette
action.

## Custody and transport

The witness and dispatcher are short-lived. There is no clipboard observer.
SIGINT/SIGTERM become a non-ordinary cancellation exception, so provider-level
`except Exception` handlers cannot swallow shutdown. Both dispatcher and witness
unwind normally; separately-sessioned selection providers, primary readers, and
all descendants are drained before exit. Selected bytes are:

- bounded to 128 KiB;
- never placed in argv or environment variables;
- never written to a plaintext temporary file;
- transferred to the chosen private surface through a sealed anonymous
  `memfd` on standard input;
- discarded when classification or invocation fails.

Ordinary selected text is accepted only up to 64 KiB for private composition.
Malformed OpenPGP-looking text remains ordinary draft text; only one complete,
supported Sealtext/OpenPGP envelope enters the ciphertext action path.

## Ciphertext actions

`sealtext-actions` receives exactly one ciphertext on standard input and exits
when its palette closes. It first recognizes visible recipients without
releasing plaintext. Explicit actions then provide:

- **Inspect** — decrypt, verify, and show signed metadata;
- **Reveal 10 s** — decrypt, verify, and transiently show the body;
- **Edit & reseal…** — decrypt and verify, then transfer the body directly into
  a fresh private composer through an owned pipe; recipients are chosen again
  and the portable result is ciphertext clipboard delivery;
- **Copy plaintext…** — an explicitly degraded operation with a warning and a
  bounded 15-second clear. Dismissing or terminating the palette clears an
  owned plaintext lease immediately; a later unrelated user copy is never
  erased.

The action process never monitors clipboard changes. Copying plaintext is an
action selected from this palette, not a side effect of Ctrl+C. SIGTERM is
relayed into the Qt event loop so recognizer, decryptor and edit-composer process
groups are cancelled and drained before the surface exits.

## What “in place” requires

Importing selected text into the shield does not delete or replace its source.
A real in-place edit needs a retained editable-target capability:

```text
SelectionWitness
  + original range and generation
  + ciphertext result
  + exact target revalidation
  + one replacement operation
```

AT-SPI `EditableText`, Fcitx `InputContext`, and application-specific brokers
can implement that commit backend. **Edit & reseal…** does not claim this
authority: it creates a fresh object and leaves the selected source unchanged.
Until a target is retained and revalidated, the portable result is explicit
ciphertext clipboard delivery. Simulated typing
into whichever window later becomes active is never a fallback.

## Example wiring

```sh
sealtext-mediator \
  --composer /absolute/path/to/world-dispatch-wrapper \
  --gpg-home /absolute/gnupg/home \
  --preferred-trigger CTRL+E
```

The wrapper can bind the generic dispatcher to world-local programs:

```sh
exec sealtext-dispatch \
  --selection-reader /absolute/path/to/sealtext-selection-witness \
  --composer /absolute/path/to/sealtext-compose \
  --actions /absolute/path/to/sealtext-actions \
  --sealtext-cli /absolute/path/to/sealtext \
  --gpg-home /absolute/gnupg/home \
  "$@"
```

- The configured GnuPG home and executable are propagated consistently to every cryptographic surface.
