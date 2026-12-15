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
