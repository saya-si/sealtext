# Sealtext

**Portable signed, recipient-encrypted text for arbitrary storage and UI contexts.**

[Platform and acceptance matrix](docs/platforms.md) · [Debian/XFCE bundle and checks](docs/debian-xfce.md)

Sealtext treats ciphertext as a composable text type rather than as content trapped inside a particular vault application. A sealed object can live in a Grist cell, file, email, issue, note, database field, clipboard, QR code, or any other carrier that preserves text.

```text
seal here   ·   inspect here   ·   read here   ·   use here   ·   carry anywhere
```

Sealtext is **not primarily a password manager**. Passwords, tokens, recovery codes, private notes, form values, inter-agent messages, and other small text values are applications of the same primitive.

> **Status: alpha research implementation.** Use low-consequence, revocable values first. The protocol and release paths have automated interoperability, lifecycle, code-review and security-review evidence, but have not received an independent professional security audit. Do not yet entrust high-consequence administrative roots or irreplaceable recovery material to Sealtext.

## Why

Conventional encrypted applications bind confidentiality to a maintained place: a password manager, chat service, note system, or database. Sealtext binds confidentiality and authenticated context to the object itself:

```text
untrusted storage or transport
        +
signed multi-recipient ciphertext
        +
local keys and release policy
```

The storage layer remains responsible for availability and synchronization. It need not be trusted with plaintext or authorship.

## Interaction primitives

The command-line core establishes the cryptographic semantics. Desktop adapters can expose them as ordinary computer-use operations:

- **type-ciphertext** — import selected plaintext into a private shield and produce portable ciphertext; exact source replacement additionally requires a retained target backend;
- **read-ciphertext** — verify selected ciphertext and reveal it transiently;
- **copy-ciphertext-as-plaintext** — explicit degraded mode for applications that cannot accept direct insertion;
- **use-ciphertext** — pass verified plaintext directly to a local sink, input field, process, or constrained broker;
- **carry / forward** — move the exact ciphertext without decrypting it;
- **grant / rekey** — decrypt locally and create a new signed object for a changed recipient set.

The optional [explicit Ctrl+E dispatcher](docs/selection-dispatch.md) reads one live selection only after invocation and does not monitor clipboard history. A separate one-shot clipboard source can be bound to `Ctrl+Alt+E`: ordinary clipboard text becomes a private draft, while one exact Sealtext object opens explicit actions. Neither path installs a clipboard monitor. This alpha returns ciphertext through an explicit clipboard action; direct input-context return is withheld pending an authenticated capability boundary. The portable core deliberately has no web application, server, database, network listener, or custom cryptographic algorithm.

## Two different authority classes

Sealtext distinguishes two structures that user interfaces often blur:

1. **Readable sealed text.** A person or agent is an OpenPGP recipient and can decrypt, reveal, copy, or use the body.
2. **Capability-only sealed text.** Only a constrained broker or hardware-backed service holds the decryption key. A caller may request a permitted operation such as “insert this value into that authenticated field” without receiving the plaintext.

The second property cannot be created by hiding a button from someone who already owns a decryption key. It requires a separately constrained recipient and operation surface.

## Current implementation

The reference CLI uses:

- GnuPG/OpenPGP for signing and multi-recipient encryption;
- exact full key fingerprints rather than names or short key IDs;
- a canonical signed `sealtext/1` inner payload;
- Linux `memfd_create` for verified plaintext staging, with no silent disk-temporary fallback;
- no third-party Python runtime dependencies.

Requirements:

- Linux;
- Python 3.11 or newer;
- GnuPG 2.2 or newer.

## Quick start

Install from a local checkout:

```bash
python -m pip install --user .
```

Find complete primary-key fingerprints:

```bash
gpg --with-colons --fingerprint | awk -F: '$1 == "pub" { primary=1 } $1 == "fpr" && primary { print $10; primary=0 }'
```

Seal UTF-8 text for two recipients and sign it as the issuer:

```bash
printf '%s' 'a private value' |
  sealtext seal \
    --signer ALICE_PRIMARY_FINGERPRINT \
    --recipient ALICE_PRIMARY_FINGERPRINT \
    --recipient BOB_PRIMARY_FINGERPRINT \
    --kind note \
    --target 'project:example' \
  > value.seal
```

Recognize the visible outer recipients without decrypting or learning the signer:

```bash
sealtext recognize --homedir "$GNUPGHOME" < value.seal
```

This reports visible recipient key IDs and locally usable secret-key matches.
Hidden recipients remain indeterminate. The result is envelope metadata, not
an authenticated claim about the signed payload.

Inspect authenticated metadata without releasing the body:

```bash
sealtext inspect < value.seal
```

Release plaintext explicitly into a pipe:

```bash
sealtext open --stdout \
  --expect-issuer ALICE_PRIMARY_FINGERPRINT \
  --expect-kind note \
  --expect-target 'project:example' \
  < value.seal |
  some-local-consumer
```

Deliver plaintext only to a child process's standard input, without a shell or plaintext stdout:

```bash
sealtext use \
  --expect-target 'project:example' \
  -- some-local-consumer --mode ingest \
  < value.seal
```

`open` refuses interactive terminal disclosure unless `--allow-terminal` is also present. `seal` refuses echoed terminal input unless `--prompt` is requested.

## Private composer

The optional [Qt 6 shield](docs/composer.md) is IME-independent and two-stage.
It first opens as an almost bare, frameless private note strip that expands
with multiline input. Ctrl+Enter then hides the editor and presents recipient,
signing, kind and target controls. Choose keys by full primary fingerprint
from the configured `GNUPGHOME`; **Edit draft** can return without loss. The
target application receives none of the draft—only the resulting encrypted
message goes to stdout.

```sh
python3 -m pip install '.[composer]'
sealtext-compose --stdout > note.seal
```

Enter inserts a line break. In the capture stage Ctrl+Enter advances to
recipient choice; in the addressing stage it seals. Escape cancels. Use `sealtext-compose --copy` for explicit ciphertext-only
clipboard delivery. An invocation adapter may supply an advisory caret
rectangle with `--anchor X,Y,W,H`. On ordinary native Wayland, the compositor
may ignore top-level positioning, so precise anchoring and ciphertext return
are separate adapter responsibilities. The
[stdin/stdout contract](docs/composer.md#contract-for-invocation-and-return-adapters)
keeps Fcitx optional; issue #14 tracks an IME-independent global-shortcut and
return mediator.

## Local keyring model

Desktop interaction components share one [canonical OpenPGP certificate
model](docs/keyring.md). It distinguishes public encryption recipients,
configured secret signing identities, and configured secret decryption keys;
UIDs remain labels while full primary fingerprints select authority.

## IME-independent global invocation

The optional [desktop mediator](docs/mediator.md) registers **Shielded Compose**
through the XDG GlobalShortcuts portal. Its configured command may be either the
composer directly or the [explicit selection dispatcher](docs/selection-dispatch.md):
no live selection opens a blank shield, ordinary selected text prefills the
private shield, and one selected Sealtext object opens explicit ciphertext
actions, including verified reveal, explicit plaintext copy, and edit into a
fresh private composer. Neither path requires Fcitx or a clipboard watcher. Ciphertext clipboard
delivery remains the portable return mode until an originating editable target
is retained and revalidated.

```sh
python3 -m pip install '.[mediator]'
sealtext-mediator --probe
sealtext-mediator --install-desktop-entry
sealtext-mediator \
  --composer /absolute/venv/bin/sealtext-compose \
  --gpg-home /absolute/gnupg/home \
  --preferred-trigger CTRL+E
```

## Offline Grist exports

The [Grist row adapter](docs/grist.md) extracts six portable fields from
JSON or CSV exports of a richer table. It supports configurable column IDs,
checks the exact ciphertext digest, and plans upserts by object ID and version.
The table remains untrusted. Verify the signed object locally before use.

## Object shape

The outer object is one ASCII-armored OpenPGP message. Sealtext signs the
exact UTF-8 bytes in binary mode, without compression, then encrypts with
integrity protection for one or more recipients. The inner payload looks
like this.

```text
sealtext/1
content-type: text/plain; charset=utf-8
created-at: 1800000000
issuer-fingerprint: <PRIMARY_FINGERPRINT>
kind: note
object-id: urn:uuid:...
recipient-fingerprints: <FINGERPRINT>,<FINGERPRINT>
target: project:example
version: 1

<body bytes begin here>
```

Headers are sorted, unique, and signed together with the exact body. The
magic line chooses the protocol. The `version` header is the object's revision.
See the [protocol specification](docs/sealtext-1.md) and [byte-for-byte vectors](vectors/).

## What the recipient declaration means

Pass full primary fingerprints to `--signer`, `--recipient` and `--expect-issuer`.
GnuPG can use bound signing and encryption subkeys. In `inspect`, compare
`verified_signer_fingerprint` with the expected primary. The separate
`verified_signing_key_fingerprint` identifies the key that actually signed.

The signed `recipient-fingerprints` field records the issuer's intent.
`inspect` compares visible outer key IDs with locally known encryption keys
for those primaries. Its `recipient_comparison.status` is `consistent`,
`mismatch` or `indeterminate`. The latter two produce a warning on stderr
before `open` or `use`. These diagnostics are advisory. Even a consistent
result cannot prove exclusivity. Key IDs may be hidden or ambiguous, and
any readable recipient can share the plaintext.

## Recover a missing signer offline

After successful local decryption, exit code 7 means the signer certificate
is missing. Only the **unverified** issuer claim and advisory one-pass key ID
are reported. Use `sealtext recognize < value.seal` to inspect the envelope.
Obtain the full primary fingerprint independently. A name, email, key ID,
profile URL or the object's own issuer claim cannot authorize a signer.

Select one local binary or armored public export (up to 4 MiB), including
a file from an explicitly configured principal cache. Use `--signer-cache DIR`
in place of `--signer-certificate FILE` to select `DIR/FINGERPRINT.asc` by
the caller’s full uppercase primary pin. For a repository or
release asset, supply its independently pinned SHA-256 over the exact file,
including line endings. Sealtext never downloads certificates.

```sh
sealtext inspect --expect-issuer "$primary" --signer-certificate "$file" \
  --certificate-sha256 "$sha256" < value.seal
```

For a hand-selected local file you can omit the digest on first inspection.
Review the source path, SHA-256, verified primary, signing key and signed
context. To release just this object, repeat the pins with an explicit action.

```sh
sealtext open --stdout --expect-target "$target" --expect-issuer "$primary" \
  --signer-certificate "$file" --certificate-sha256 "$sha256" < value.seal > body
```

To add the verified public certificate permanently, repeat the inspection
with the reviewed digest and `--import-public-certificate`. This separate
action checks the signature and context in a disposable home first, then
re-verifies locally. It assigns no ownertrust and releases no body. Subsequent
commands can omit the certificate file and digest. Keep the issuer pin.

In the desktop palette choose **Locate pinned certificate…**, supply the file
and independent fingerprint, then review the verified details. **Verify this
object only** keeps the pins for that palette. **Import public certificate…**
requires confirmation. Neither choice resumes an earlier plaintext action.
Offline verification can only account for revocations available locally.

### Dedicated Saya Sealtext certificate

The [public export](certificates/saya-sealtext-v1.asc) is available in this
repository and test bundles. Confirm the primary independently before use.
The GitHub profile and certificate UIDs supply no authority.

| Field | Pin |
| --- | --- |
| Primary | `E66CD08EA61F73208C8AE264C4627D0D75B55539` |
| Signing subkey | `105CFA4064902D13095BAFF2DD5BB558B4F03A34` |
| Encryption subkey | `A69A5B4A5C832A1BF923BCE4F0FBFDA9A95BCA5F` |
| File SHA-256 | `fe0306684e9a6f38c4bc4836bd9b92ade1fcd9f55f8bd2ffa43f3f1a273b89bf` |

## Revocation and history

Deleting a recipient from a new version does not make old ciphertext undecryptable. Storage systems may retain old versions indefinitely. When semantic revocation matters, rotate or invalidate the underlying value as well as producing a newly sealed object.

## Security boundaries

Sealtext protects text before an authorized release boundary. It does not protect against:

- a compromised endpoint, input method, broker, target application, or recipient account;
- intentional disclosure by a readable recipient;
- storage deletion or denial of service;
- rollback to an older still-valid object unless an external monotonic witness is maintained;
- plaintext persistence introduced by a downstream consumer;
- memory capture or swapping on the local endpoint.

Read [`docs/threat-model.md`](docs/threat-model.md) and [`SECURITY.md`](SECURITY.md) before experimenting with sensitive material.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The end-to-end tests generate disposable OpenPGP identities and verify:

- two-recipient decryption;
- issuer-signature binding;
- canonical payload parsing;
- target guards before plaintext release;
- direct child-process delivery;
- rejection of modified ciphertext and out-of-profile messages.

The independent [OpenPGP.js peer](tests/interop/interop.test.mjs) generates
its own keys and exchanges signed objects with the CLI in both directions.
Run it from the checkout using Node.js 22 or newer and npm. These are test
dependencies only.

```bash
(cd tests/interop && npm ci --ignore-scripts && npm test)
```

## Roadmap

- add rekey/grant with explicit provenance and supersession;
- add retained AT-SPI/Fcitx editable-target brokers for revalidated in-place replacement;
- define a capability-only local broker protocol;
- extend storage adapters without making storage cryptographically trusted;
- perform clean-machine key recovery and independent security review.

Licensed under Apache-2.0.

## Desktop interaction adapters

See [`adapters/desktop/README.md`](adapters/desktop/README.md).
