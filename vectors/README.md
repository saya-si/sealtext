# Interoperability vectors

`v1-basic.payload` is the exact decrypted-and-verified inner byte stream for the first canonicalization vector. It intentionally uses impossible placeholder fingerprints and is not encrypted.

Verify it with:

```bash
sha256sum -c vectors/v1-basic.sha256
```

OpenPGP ciphertext is probabilistic, so the repository's outer-envelope tests generate disposable keys and verify semantic round trips rather than requiring identical ciphertext bytes.
