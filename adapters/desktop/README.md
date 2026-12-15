# Sealtext desktop interaction service

This adapter implements the ciphertext-recognition half of the desktop UX. It
does **not** intercept Ctrl+C. The application performs its normal copy, leaving
ciphertext on the clipboard, and the local service recognizes one exact bounded
Sealtext/OpenPGP object.

The first acceptance target is copying a `Sealed_Objects.Ciphertext` cell in the
Grist UI, but the service has no Grist-specific code.

## Recognition boundary

`sealtext recognize` parses only the outer authenticated-encryption framing and
compares visible recipient key IDs with locally usable secret encryption keys.
It does not decrypt, verify the signer, parse the signed payload, or release
plaintext.

The palette distinguishes:

- a visible local recipient match;
- a hidden recipient, which remains indeterminate;
- a visible envelope with no matching local secret key.

Decryption occurs only after an explicit **Inspect**, **Reveal**, or **Copy
plaintext** action. Plaintext copy is marked with KDE's password-manager hint
and is cleared after a bounded interval when the service still owns that exact
clipboard payload.

## Run from a checkout

```sh
QT_QPA_PLATFORM=wayland \
PYTHONPATH=$PWD/src \
python adapters/desktop/clipboard_recognizer.py \
  --sealtext-cli /absolute/path/to/reviewed/sealtext \
  --gpg-home /absolute/path/to/gnupg-home
```

The executable and GnuPG home must be explicit absolute paths. The service
retains only the last ciphertext digest and timestamp for duplicate suppression;
it does not persist copied contents.

Every recognition, inspection, or opening request runs through
`sealtext.worker`. The worker creates a private POSIX session/process group,
sets the Sealtext memory-dump boundary, and then `exec`s the pinned absolute CLI.
The Qt service does not emit a result until the entire owned group is gone.
Cancellation, replacement by a newer clipboard generation, output overflow,
timeout, failure, and success therefore all terminate and reap GnuPG/pinentry
descendants. The shared GnuPG agent remains outside the transaction group.

The recognizer process itself establishes the same memory-dump boundary before
it creates the clipboard observer or any transient plaintext surface. If that
cannot be verified, startup fails closed.

Dismissing or replacing a palette hides it immediately but does not destroy its
job owner prematurely. Outstanding action jobs are cancelled, callbacks are
suppressed, and the hidden palette is deleted only after every private process
group reports drained completion. This prevents a closing UI object from
orphaning GnuPG or pinentry descendants.

## Security limits

- A clipboard watcher necessarily observes copied data. This implementation
  rejects non-armored content with a bounded prefix/suffix check and discards it
  immediately without logging.
- Visible OpenPGP recipient key IDs are not signed metadata and do not prove
  recipient exclusivity. Hidden recipients cannot be matched without an
  explicit decryption attempt.
- Endpoint compromise can observe data after the user explicitly reveals or
  copies plaintext.
- This adapter is not the shielded composer from issue #11 and never captures
  plaintext typing.
