# Sealtext 1 — protocol draft

Status: **pre-alpha draft**, 2026-12-14.

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as normative requirements.

## 1. Scope

Sealtext 1 represents a UTF-8 text body together with authenticated context and an intended recipient declaration inside a signed, multi-recipient encrypted OpenPGP message. The result is suitable for storage or transport anywhere that preserves ASCII text.

The format is independent of password-management, storage, synchronization, user-interface, and broker implementations.

## 2. Outer envelope

A Sealtext 1 object MUST be an ASCII-armored OpenPGP message containing exactly one signed inner payload and encrypted to one or more recipients.

A conforming producer MUST:

1. identify signing and recipient keys by complete primary-key fingerprint;
2. sign the exact canonical inner payload;
3. encrypt the signed payload to every declared recipient;
4. avoid network key discovery during the operation;
5. produce standard ASCII armor beginning with `-----BEGIN PGP MESSAGE-----`.

A conforming consumer MUST complete authenticated decryption before releasing any body bytes. It MUST reject missing, bad, unknown, or ambiguous signatures.

## 3. Inner payload

The decrypted byte stream has this grammar:

```text
magic       = "sealtext/1" LF
header-line = name ": " value LF
payload     = magic 1*(header-line) LF body
```

`LF` is byte `0x0A`. Carriage returns are forbidden in the header block. The body is the complete remainder of the byte stream and MAY be empty.

The entire inner payload, including headers, blank separator, and body, is signed.

## 4. Canonical headers

Header names:

- contain only lowercase ASCII letters, digits, and hyphens;
- begin with a lowercase ASCII letter;
- are unique;
- appear in ascending bytewise lexicographic order.

Header values are UTF-8, non-empty, and MUST NOT contain NUL, CR, or LF. The complete header block, including magic and terminating blank line, MUST NOT exceed 65,536 bytes.

Unknown extension headers MUST begin with `x-`. A version-1 consumer MUST reject unknown unprefixed headers.

### Required headers

| Header | Meaning |
|---|---|
| `content-type` | Exactly `text/plain; charset=utf-8`. |
| `created-at` | Canonical non-negative Unix timestamp in decimal seconds. |
| `issuer-fingerprint` | Uppercase complete OpenPGP primary-key fingerprint of the signer. |
| `kind` | Lowercase semantic token of at most 64 characters. |
| `object-id` | Stable absolute URI identifying the logical object. UUID URNs are recommended. |
| `recipient-fingerprints` | Sorted, unique, comma-separated uppercase complete primary-key fingerprints. |
| `target` | Authenticated use or storage context; `unspecified` is permitted. |
| `version` | Canonical positive decimal version of the logical object. |

### Optional headers

| Header | Meaning |
|---|---|
| `supersedes` | `sha256:<lowercase-hex-digest>` of the prior outer ciphertext. |

## 5. Body

The body MUST be valid UTF-8. Its bytes are not newline-normalized. A producer MUST NOT append a terminal newline that was absent from the source.

Sealtext 1 is intentionally text-specific. Binary payloads require a later content-type extension or an external textual encoding.

## 6. Verification algorithm

Before releasing the body, a consumer MUST:

1. decrypt the OpenPGP message successfully;
2. observe exactly one cryptographically valid signature;
3. identify the signer's primary-key fingerprint;
4. parse the inner payload under the canonical rules above;
5. require the verified primary fingerprint to equal `issuer-fingerprint`;
6. enforce any caller-supplied expectations such as `target`, `kind`, `object-id`, or issuer;
7. only then release or use body bytes.

A consumer SHOULD stage unverified plaintext in volatile anonymous storage. It MUST NOT stream unverified plaintext into the final target.

## 7. Recipient declaration

`recipient-fingerprints` is an authenticated statement of issuer intent. It is not cryptographic proof that the outer OpenPGP envelope contains no additional or hidden recipient, nor can it prevent disclosure after an authorized recipient obtains plaintext.

A consumer MAY compare visible outer recipient key IDs against locally resolved declared keys and warn on discrepancies. Such comparison does not establish exclusivity in the presence of hidden recipients.

Exclusive non-revealing use requires a capability-only recipient whose private key is held by a constrained broker or hardware service rather than by a readable recipient.

## 8. Operation vocabulary

The format defines these semantic operations independently of any interface:

- **seal**: plaintext → newly signed and encrypted Sealtext object;
- **inspect**: verified object → authenticated metadata without body release;
- **read/open**: verified object → explicit plaintext release;
- **use**: verified object → direct local sink without ordinary reveal/copy;
- **carry/forward**: move exact ciphertext without decryption;
- **grant/rekey**: decrypt locally and create a new object for a changed recipient set.

Forwarding exact ciphertext cannot add a recipient. Adding or removing a recipient is a new cryptographic act and SHOULD produce a new object version and provenance edge.

## 9. Revocation and rollback

Changing a recipient set does not revoke already-distributed ciphertext. If the body is a revocable credential or token, the underlying value MUST be rotated or invalidated when old recipients must lose effective access.

A valid signature does not establish freshness. Applications requiring anti-rollback properties MUST maintain an external monotonic version witness, latest-ciphertext digest, transparency log, or equivalent storage-level invariant.

## 10. Local plaintext handling

A conforming implementation SHOULD:

- avoid plaintext command-line arguments and environment variables;
- avoid persistent plaintext temporary files;
- avoid clipboard release by default;
- use direct file descriptors, anonymous memory files, input-method commitment, or constrained local broker calls;
- make terminal or clipboard disclosure explicit;
- never invoke a shell merely to deliver plaintext to a child process.

These measures reduce incidental exposure but do not protect a compromised endpoint.

## 11. Cryptographic agility

Sealtext 1 specifies OpenPGP as its outer envelope but does not define a custom cipher. A future format version may define another standard envelope while retaining the same operation model. Such an object MUST use a different magic/version identifier.
