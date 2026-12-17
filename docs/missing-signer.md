# Verify a missing signer offline

A recipient can have the private key for decryption and still lack the
issuer's public signing certificate. After an explicit attempt to inspect
or open a message, Sealtext checks the outer encryption integrity and the
signed packet framing. A matching GnuPG missing-key result reports the
**unverified** issuer claim and the **advisory** one-pass key ID. The CLI
exits with status 7. Neither value establishes identity. An invalid signature,
an unreadable message or malformed context cannot authorize a recovery import.

## Desktop

1. Choose **Inspect**. For a missing signer, **Inspect envelope** displays
   the public recognition result. **Cancel** closes the palette.
2. Choose **Locate pinned certificate…** and select a local public certificate.
   Enter a full primary fingerprint obtained independently. A name, email,
   account URL, short ID or value copied from the claim is insufficient.
3. Check the displayed file path and exact SHA-256 against your source.
   Choose **Verify this object only**. Sealtext checks the certificate in
   an empty, temporary GnuPG home, then verifies the signature and context.
   The palette shows the verified primary and actual signing fingerprint.
4. Choose an action again to reveal, edit or copy. No failed action is
   replayed. Keep the same file available for this palette. Each action
   checks the same byte digest and primary again.
5. Optionally select **Import public certificate…** and confirm the exact
   certificate. Sealtext verifies again before importing, preserves ownertrust
   and repeats signature verification with the local public keyring.

## CLI

For the dedicated [Saya Sealtext v1 public certificate](../certificates/saya-sealtext-v1.asc)
the published pins are

| Field | Value |
| --- | --- |
| Primary | `E66CD08EA61F73208C8AE264C4627D0D75B55539` |
| Signing subkey | `105CFA4064902D13095BAFF2DD5BB558B4F03A34` |
| Encryption subkey | `A69A5B4A5C832A1BF923BCE4F0FBFDA9A95BCA5F` |
| File SHA-256 | `fe0306684e9a6f38c4bc4836bd9b92ade1fcd9f55f8bd2ffa43f3f1a273b89bf` |

Authenticate the pins independently before using this example from a reviewed
checkout or extracted test bundle. No certificate is installed by packaging.

```bash
primary=E66CD08EA61F73208C8AE264C4627D0D75B55539
digest=fe0306684e9a6f38c4bc4836bd9b92ade1fcd9f55f8bd2ffa43f3f1a273b89bf
pin=(--expect-issuer "$primary" --certificate-sha256 "$digest"
     --signer-certificate certificates/saya-sealtext-v1.asc)

sealtext inspect "${pin[@]}" < message.seal
```

Check the verified metadata, including the actual signing key. To authorize a
single release to a local command, provide your expected signed context.

```bash
sealtext use "${pin[@]}" --expect-kind note --expect-target project:example \
  -- your-local-consumer < message.seal
```

Only this separate command requests a permanent public import.

```bash
sealtext inspect "${pin[@]}" --import-signer < message.seal
```

For a local principal cache, substitute `--signer-registry DIRECTORY` for
`--signer-certificate FILE`. The caller's full uppercase primary selects
`DIRECTORY/PRIMARY.asc`. Supply the exact file SHA-256 for a registry entry,
repository or release asset, and for every permanent import. A manually
selected local file for one-time verification requires the primary pin and
can omit the digest. The CLI prints provenance and digest on standard error.

## Boundaries

The input must be one regular local file, at most 1 MiB, containing one
binary or ASCII-armored transferable public certificate. Packet filtering
precedes any import. Only public certificate packets are accepted. GnuPG
checks bindings and signatures. Secret keys stay in the recipient's home.
Only the signed packet stream is verified in the disposable home. Plaintext
staging uses the existing anonymous memory files.

Verification requires a usable key on the pinned primary, a valid OpenPGP
signature by that exact key, agreement with the one-pass ID, canonical
Sealtext context, and matching signed issuer. Caller expectations still
apply before release. Verification never assigns ownertrust. A GnuPG trust
level of unknown is compatible with a separately authenticated pin.

There is no network discovery or embedded-key import. Offline verification
can only see revocations available locally or in the supplied certificate.
Obtain updated certificates and pins through an authenticated channel.
