# Local OpenPGP certificate model

Sealtext desktop components share one read-only model of the configured GnuPG
keyring. The composer, copied-ciphertext recognizer, and future desktop mediator
must not parse `--with-colons` output independently.

The model contains no secret key bytes. It retains only public certificate
metadata and GnuPG's secret-presence marker.

## Distinct projections

A certificate can participate in three different local roles:

1. **Encryption recipient** — a valid supported public encryption key exists.
   No secret material is required. This is what the shield offers in its
   recipient chooser.
2. **Signing identity** — a valid supported signing key has configured secret
   material. This is what the shield offers in its signer chooser.
3. **Readable local recipient** — a valid supported encryption key has
   configured secret material. This is what copied-ciphertext recognition
   compares with visible OpenPGP recipient key IDs.

These sets are intentionally not equal. Importing someone's public certificate
makes them selectable as a recipient; it does not make the local machine able
to decrypt for them or sign as them.

## Key material

Each primary or subkey records:

- full fingerprint and 64-bit key ID;
- public-key algorithm;
- capabilities;
- validity, creation, and expiration;
- primary/subkey role;
- secret state: `absent`, `local`, `token`, or `stub`.

`local` means GnuPG reports on-disk secret material. `token` means a configured
smartcard/token serial; the device may still need to be inserted and unlocked.
`stub` is an intentionally absent secret such as an offline certification
primary. Only `local` and `token` count as configured operational authority.

Sealtext 1 currently selects only v4 OpenPGP primary fingerprints (40
hexadecimal digits), RSA/ECDH encryption keys, and supported RSA/ECDSA/legacy
EdDSA signing keys. Other parsed certificates remain non-selectable rather than
being silently coerced into the profile.

## Enumeration contract

`list_certificates()` executes one offline GnuPG snapshot using:

- `--no-options`;
- cleared automatic key location and retrieval;
- `--with-colons`;
- primary and subkey fingerprints;
- `--with-secret`;
- unusable-subkey visibility;
- `--list-keys`.

Diagnostics are not surfaced to desktop UI because they can contain paths and
private labels. Malformed, ambiguous, orphaned, duplicate, or inconsistent key
records fail closed; partial results are never returned.

UIDs are display labels only. They are C-unescaped, reduced to one printable
line, bounded in length, and never used to select authority. Full primary
fingerprints are the selection values.

## API

```python
from sealtext.keyring import (
    list_certificates,
    recipient_identities,
    signer_identities,
)

certificates = list_certificates(homedir="/absolute/gnupg/home")
recipients = recipient_identities(certificates)
signers = signer_identities(certificates)

for certificate in certificates:
    decryptors = certificate.usable_secret_encryption_keys()
```

The clipboard recognizer should match outer recipient key IDs against
`usable_secret_encryption_keys()`. The composer should use
`recipient_identities()` and `signer_identities()`.
