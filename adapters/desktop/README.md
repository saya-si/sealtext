# Sealtext explicit ciphertext actions

This adapter is a compatibility launcher for the packaged `sealtext-actions`
entry point. It does not watch clipboard changes. One exact bounded ciphertext
is supplied on standard input after an explicit selection dispatch:

```sh
QT_QPA_PLATFORM=wayland \
PYTHONPATH=$PWD/src \
python adapters/desktop/ciphertext_actions.py \
  --sealtext-cli /absolute/path/to/reviewed/sealtext \
  --gpg-home /absolute/path/to/gnupg-home \
  < selected-object.seal
```

The palette recognizes visible recipients without decrypting. Plaintext is
released only after an explicit **Inspect**, **Reveal 10 s**, **Edit &
reseal…**, or **Copy plaintext…** action. Edit & reseal transfers the verified
body into a fresh private composer without using a plaintext clipboard. Every
CLI request runs through `sealtext.worker` in a
private process group; cancellation, timeout, failure and success drain all
owned descendants before the transaction closes.

See [explicit Ctrl+E selection dispatch](../../docs/selection-dispatch.md) for
selection liveness, anonymous-memory transfer, and in-place replacement
boundaries.
