# Sealtext 1 protocol

**Pre-alpha specification, 2026-12-14.** The capitalized requirements use
[BCP 14](https://www.rfc-editor.org/rfc/rfc8174).

## 1. Scope

Sealtext carries a UTF-8 body, authenticated context and an issuer's intended
recipient set in one portable ASCII string. To produce an object, serialize
sections 3–5, sign those exact bytes, then encrypt and armor as in section 2.
To consume one, follow section 6 before exposing any body bytes.

## 2. OpenPGP profile

Sealtext 1 uses v4 OpenPGP certificates and an RFC-4880-style signed message.
The interoperable baseline is Ed25519Legacy signing, Curve25519Legacy ECDH
encryption, SHA-256 or SHA-512 and AES-256. The
[independent peer](../tests/interop/interop.test.mjs) uses this combination.
Implementations MUST reject unsupported algorithms and packet structures.

### Keys and identities

Both sides MUST use local keys without network discovery. Producers MUST
resolve each requested full **primary** fingerprint to that exact certificate
before signing or encrypting. A subkey fingerprint, short ID, name or address
cannot select a primary. Use a valid signing key and a valid encryption key
for each recipient, checking the relevant OpenPGP bindings and key usage.
Either operation may use the primary itself or a suitable bound subkey.

The signed fields always identify primaries, including after subkey rotation.
Include the signer as a recipient only if requested. Producers MUST encrypt
to every declared recipient and MUST NOT add undeclared recipients. The CLI
emits visible IDs. Consumers also handle hidden IDs as described in section 7.

### Outer encryption profiles

After one or more Public-Key Encrypted Session Key packets (tag 1, version 3),
Sealtext 1 permits exactly one of these authenticated-encryption packets:

1. **`seipd-v1-mdc`** — Symmetrically Encrypted Integrity Protected Data
   (tag 18, version 1) using AES-128, AES-192 or AES-256 (7, 8, 9) and the
   RFC 4880 Modification Detection Code.
2. **`aead-v1-ocb`** — the pre-RFC-9580 AEAD Encrypted Data packet
   (tag 20, version 1), using AES-128, AES-192 or AES-256 and OCB (2).
   This transitional profile is included because GnuPG 2.4.4 can emit it for
   v4 certificates advertising AEAD even when invoked with `--rfc4880`.
   OpenPGP.js 6 retains read support for this legacy packet.

The second profile is **not** the final RFC 9580 SEIPD version 2 construction.
A future Sealtext profile may add the final form explicitly. Producers MAY emit
either profile above. Consumers MUST finish the corresponding cryptographic
integrity verification before parsing or exposing the signed payload, and
SHOULD report the observed profile as verified envelope metadata. It is not
a signed property: a readable recipient can re-encrypt the same signed payload
under another supported profile.

Each session-key recipient ID identifies the actual encryption key, or is all
zero for a hidden recipient. Session keys use RSA (1) or ECDH (18).

### Signed packet sequence

The decrypted and integrity-verified content MUST contain exactly these packets,
in order:

```text
one One-Pass Signature packet (tag 4, version 3)
one Literal Data packet (tag 11)
one Signature packet (tag 2, version 4)
```

For `seipd-v1-mdc`, the encrypted packet also carries the required MDC trailer,
which the OpenPGP implementation verifies and removes before the sequence above
is parsed. `aead-v1-ocb` authenticates its chunks and final summary tag instead.

- The one-pass packet has final flag 1. Its signing key ID MUST match the
  actual signing key. Its signature type, public-key algorithm and hash MUST
  agree with the trailing signature.
- Literal mode MUST be binary (`b`, 0x62). Use an empty filename. Consumers
  ignore filename and literal timestamp, including for filesystem operations.
- Sign the literal contents as a binary document (0x00) using RSA (1),
  ECDSA (19) or EdDSALegacy (22) and SHA-256, SHA-384 or SHA-512 (8, 9, 10).
  Use a digest appropriate for the key. Text-mode signatures can canonicalize
  newlines and MUST be rejected.
- Old and new packet headers with definite lengths are allowed. Every
  RFC-4880-valid new-format partial body length is allowed on tags 11, 18 and
  20, including a one-byte first chunk. Fixed-size packets such as tag 1 do not
  permit partial lengths in this profile.
- Reject other packet sequences, including compression, passphrase session
  keys (even alongside public-key recipients), nesting, extra signatures,
  unauthenticated encryption and trailing packets.

### Armor

The object MUST start with `-----BEGIN PGP MESSAGE-----` and finish with
`-----END PGP MESSAGE-----`, each on its own line. Use LF or CRLF. The last
line ending is optional. Reject binary input, surrounding text, blank lines
outside the block, multipart armor and concatenated messages.

After the opening line, allow zero or more ASCII armor headers matching
`[A-Za-z0-9-]+: [ -~]*` (maximum 1,024 bytes each excluding line endings),
then one empty line. Ignore their contents. Encode the packets using standard
padded Base64 in lines of 4–76 characters, each a multiple of four. Padding
appears only at the end if needed. An optional line of `=` followed by the
four Base64 characters of the RFC 4880 CRC-24 precedes the closing line.
Check it if present. The checksum has no authentication value.

## 3. Inner payload

Quoted strings are case-sensitive ASCII. LF is one byte (0x0A). All regular
expressions here match whole fields, with ASCII ranges as written.

```text
payload     = "sealtext/1" LF 1*header-line LF body
header-line = name ": " value LF
name        = [a-z][a-z0-9-]{0,62}
```

The first byte starts the magic line. There is no leading BOM. The prefix,
from that first byte through the empty line's LF inclusive, MUST fit in
65,536 bytes. Use strict UTF-8 throughout. Reject malformed sequences.

## 4. Canonical headers

Emit each name exactly once in ascending bytewise order. Split each line at
the first literal colon and space (0x3A 0x20). Every subsequent byte before
LF belongs to the value, including any further spaces or colons. A value
MUST contain 1–16,384 UTF-8 bytes and MUST NOT contain NUL, CR or LF. Never
trim, fold, escape or normalize values. Reject any noncanonical input.

| Required name | Exact value or rule |
|---|---|
| `content-type` | `text/plain; charset=utf-8` |
| `created-at` | Unix seconds in decimal, `0\|[1-9][0-9]*` |
| `issuer-fingerprint` | Signer's full primary fingerprint |
| `kind` | `[a-z0-9][a-z0-9._/-]{0,63}` |
| `object-id` | Stable identifier with a scheme, as defined below |
| `recipient-fingerprints` | One or more full primary fingerprints, unique and sorted by ASCII bytes, joined by a single comma without spaces |
| `target` | Exact use or storage context, including the permitted literal `unspecified` |
| `version` | Positive decimal logical object revision, `[1-9][0-9]*` |

Both decimal fields are bounded by the value byte limit alone. They can be
validated as strings. Fingerprint syntax is exactly 40 or 64 uppercase ASCII
hex digits without separators or prefix. The v4 keys in this profile have
40 digits. The inner grammar also preserves 64-digit identifiers losslessly.
Their syntax alone conveys no support for other OpenPGP key versions. Never
truncate or pad a fingerprint.

An `object-id` starts with `[A-Za-z][A-Za-z0-9+.-]*:` followed by at least
one character. The suffix excludes U+0000–001F, U+007F and Unicode
`White_Space`. This is the entire syntax check. Compare the original value
exactly, without URI decoding or case folding. UUID URNs are recommended.

The optional `supersedes` value matches `sha256:[0-9a-f]{64}`. Hash every
byte of the previous **armored object** as stored, including any final line
ending. Re-armoring can change this digest.

Other names MUST start with `x-` and have a nonempty suffix within the name
grammar. Apply the same ordering, uniqueness and size checks. Consumers MUST
accept well-formed unknown extensions, include them in verification and
ignore their semantics. Expose them unchanged on inspection. An extension
MUST NOT change required processing or weaken a policy check. Reject unknown
unprefixed names. New mandatory semantics require a new protocol version.

## 5. Body

The body is the entire remaining byte string. It MAY be empty. Preserve
every UTF-8 byte, including NUL, a body BOM, decomposed characters, CR, LF
and any trailing newline. Never add a newline or apply text normalization.

The [vectors](../vectors/README.md) give exact payloads, corresponding
header and body strings, digests and rejection cases. The fingerprint
placeholders must be replaced with real test key fingerprints before signing.

## 6. Verification and release

1. Require one object in the section 2 profile. Decrypt with a recipient
   private key and complete integrity verification. Stage plaintext privately.
2. Require exactly one cryptographically good signature covering the entire
   payload. Reject missing, unknown, bad, expired, revoked or ambiguous
   signatures and invalid signing-key bindings. Derive the full primary
   fingerprint from the verified certificate. Fail if that identity is unavailable.
3. Parse and validate sections 3–5, including the entire body. Require
   `issuer-fingerprint` to equal the verified primary fingerprint exactly.
   An issuer field cannot supply the evidence for its own verification.
4. Compare visible recipients as in section 7 and enforce local policy.
   Match caller-supplied kind, target, object identifier and issuer exactly.
   Applications requiring a specific issuer SHOULD pin its primary fingerprint
   independently. A valid signature alone does not establish authorization.
5. Only after these checks may a consumer report verified metadata, release
   body bytes or start a downstream consumer. On failure release nothing.

In CLI inspection, `verified_signer_fingerprint` identifies the primary.
`verified_signing_key_fingerprint` identifies the actual signing key.
They are equal when the primary signs directly.

## 7. Recipient declaration and visible discrepancies

The signature authenticates the issuer's **intent**. The outer session-key
packets are outside the signature. A readable recipient can re-encrypt an
intact signed payload, and key IDs can be hidden, copied or collide.
**No comparison establishes recipient exclusivity or proves access.**

Report observed IDs separately from signed fields. The CLI returns
`outer_recipient_key_ids` in packet order (16 uppercase hex digits each)
and a `recipient_comparison` object. Compute the comparison as follows.

1. Count all-zero IDs as `hidden_recipient_count`. Compare the set of
   remaining IDs against the locally known encryption-capable primary and
   subkey IDs for each declared primary. Use the actual key IDs, never
   just a suffix of the declared primary.
2. List primaries with no local encryption IDs in
   `unresolved_recipient_fingerprints`. List resolved primaries with no
   visible match in `missing_recipient_fingerprints`. List visible IDs
   matching zero or multiple declared primaries in `unmatched_visible_key_ids`
   or `ambiguous_key_ids`, respectively. Sort and deduplicate each list.
3. Set `status` to `mismatch` for an unmatched visible ID when all declarations
   resolve, or for a missing primary when no IDs are hidden. Otherwise use
   `indeterminate` if any ID is hidden or ambiguous or a declaration is
   unresolved. Use `consistent` in all other cases.

Clients MUST surface discrepancies and incomplete comparisons. Reports are
advisory and relative to local certificate data, which may be stale.
The CLI includes the report in `inspect` and warns on stderr before `open`
or `use` for either non-consistent result. Local policy MAY refuse release.
Exclusive non-revealing use requires constrained key custody and operations.

## 8. Operations and history

`seal` creates a signed encrypted object. `inspect` verifies it without
releasing the body. `open` or `read` releases it explicitly. `use` delivers
it to a local sink. Forwarding preserves the exact ciphertext. Granting or
removing access requires a newly sealed object and SHOULD advance the logical
revision with a `supersedes` link.

An old ciphertext stays readable with its old keys. Rotate or invalidate
the underlying value when needed. A signature and a revision number alone
cannot prevent rollback. Applications requiring freshness MUST maintain an
independent latest revision or digest witness.

## 9. Local plaintext handling

Consumers SHOULD stage plaintext in anonymous memory and avoid persistent
temporary files, command-line or environment disclosure, and shell-mediated
delivery. Terminal and clipboard release SHOULD require explicit consent.
See the [threat model](threat-model.md) for endpoint limitations.

## 10. Upgrades and negotiation

The signed magic line selects the **protocol**. The `version` header tracks
revisions of one **object**. Neither an armor header nor an extension can
override the magic. Consumers MUST reject unsupported magic and incompatible
profiles without falling back to plain text, generic OpenPGP or another
parser after a verification error.

There is no in-band negotiation. When capabilities are unknown, use the
version 1 baseline only if local policy permits. With authenticated
out-of-band capabilities, choose a mutually supported version acceptable
to the issuer and every recipient, preferring the highest allowed version.
Fail if none exists. Never downgrade automatically in response to a failure
or an unauthenticated hint. Incompatible changes require a distinct magic.
Migration requires verifying the old object under its own rules, then
explicitly reserializing, signing and encrypting the new one.
