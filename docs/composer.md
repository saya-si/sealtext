# Private composition

The optional Qt 6 composer implements the standalone part of
[issue #11](https://github.com/saya-si/sealtext/issues/11). It owns a
separate window and process. It never asks the target application to hold
the draft, replace a selection or display preedit text. There is no global
shortcut or direct insertion adapter in this package.

## Run it

Install from a checkout in a virtual environment. Configure `GNUPGHOME`
as for the CLI. Keep the existing environment if you use the default home.

```sh
python3 -m pip install '.[composer]'
sealtext-compose --stdout > note.seal
```

Wait for the shield to appear and check that its message field has focus
before typing. Type multiple lines with Return. Use **Mask text** to obscure
the body on screen. Select one or more recipients and check the signing
identity against the full fingerprints. The signer needs a separate recipient
selection to decrypt. The signed kind defaults to `text` and the target to
`unspecified`. Use Ctrl+A to replace a field.

**Seal and insert** returns ciphertext to the calling process. In the
example, the shell directs it to a file. **Cancel**, Escape, closing the
window or losing window activation discards an unfinished operation. This
includes a focus change caused by an external pinentry window. Unlock the
signing key with the local GnuPG agent first when necessary.

For standalone clipboard delivery, run `sealtext-compose --copy` and choose
**Seal and copy ciphertext**. Only a successful operation replaces the
clipboard. Keep the window open until the paste completes on desktops where
the clipboard owner must remain alive. The composer does not clear unrelated
clipboard data or fall back to copying on an error.

## Contract for a future Fcitx adapter

Invoke a fresh `sealtext-compose --stdout` process without a shell for each
request. The adapter owns the originating input context and must keep it
outside the composer. It must not forward shielded keystrokes or preedit
to the original application.

| Channel | Contract |
|---|---|
| stdin | Connect to the null device. The composer reads no request, selection, text or context from the caller. |
| stdout | Capture bytes until EOF. Success supplies exactly one complete ASCII-armored Sealtext message, preserving its line endings. There is no status prefix, JSON wrapper or extra newline. |
| stderr | Diagnostics only. Never insert diagnostics into a target. |
| Exit | 0 means success. 1 means cancellation, 2 means invalid invocation and 3 means unavailable keys, setup failure, sealing failure or timeout. Treat any nonzero or abnormal termination as failure. |

Buffer the complete result. Check successful exit, one valid encrypted
envelope and a still-live, unambiguous original context before committing
the exact bytes once. Discard partial or invalid output, even on a write
error. Cancel a pending request if the context changes or disappears or
the caller's deadline expires. Never retry by typing text into the current
window or using the clipboard. The standalone `--copy` option is outside this
contract.

## Key and plaintext handling

The chooser reads a local GnuPG `--with-colons --with-secret --list-keys`
snapshot with network discovery disabled. It associates each usable primary
or subkey with its complete v4 primary fingerprint. The first usable UID is
a display label only. Verify fingerprints independently, especially when
labels match. Revoked, expired, disabled and unsupported keys are excluded.
Signing requires local secret material on the actual signing key. An absent
secret, a stub or a card serial alone does not establish availability.
The CLI checks the selected primaries again when sealing.

The private fields take direct key events. External input methods,
surrounding-text queries, clipboard editing, automatic selection export and
drag-and-drop are deliberately unavailable. Masking still exposes length
and line breaks. The composer passes the three fields only through an
anonymous pipe to `sealtext seal --context-stdin`. The first two LF-terminated
UTF-8 lines carry kind and target, in that order. The exact remaining bytes
are the UTF-8 body. Only fixed options and full primary fingerprints go in
the command arguments. No form content goes into environment variables,
logs, plaintext temporary files or clipboard data. The composer discards
child diagnostics, times out sealing after 120 seconds and checks the
returned envelope before delivery.

These precautions depend on a trusted local session. Qt, Python, the OS
and GnuPG can hold copies in memory. Clearing a field does not guarantee
zeroization or protect against screen capture, keyloggers, swap or a
compromised desktop. Once focus leaves the shield, new keystrokes belong
to whichever application has focus. See the [threat model](threat-model.md).

## Verification

With the composer extra installed, run the full suite from the checkout.

```sh
QT_QPA_PLATFORM=offscreen PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Tests use an offscreen Qt clipboard and disposable GnuPG homes. They cover
key filtering, masking, Unicode, cancellation, focus loss, child failures
and ciphertext-only delivery. Native Fedora KDE/Wayland focus and PRIMARY
selection behavior still need a desktop check before merge. Testing an
actual shortcut, stale target contexts or a Grist insertion requires the
separate adapter.
