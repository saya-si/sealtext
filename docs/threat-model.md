# Threat model

## Assets

Sealtext protects the confidentiality and authenticated context of small UTF-8 text values while they are stored or transported through carriers that may be readable or writable by third parties.

The protected object may be a note, form value, token, recovery code, message, or credential. Password management is one application, not the defining use case.

## Trusted components

For readable sealed text, the trusted computing base includes:

- the producer and consumer operating systems;
- GnuPG and its cryptographic libraries;
- the relevant private-key agents and pinentry path;
- the Sealtext implementation;
- the local display/input path used to reveal or insert plaintext;
- the final consumer application after release;
- every recipient who possesses a decryption key.

For capability-only sealed text, readable users are removed from the decryption-key trust set, but the constrained broker or hardware service is added.

## In-scope adversaries

Sealtext is intended to resist:

- a storage provider or database administrator reading stored values;
- passive or active transport observation;
- a storage editor replacing ciphertext with unauthenticated material;
- confusion between issuers when signatures and primary fingerprints are checked;
- accidental release to the wrong local operation when signed target/kind guards are enforced;
- clipboard-history or shell-history exposure when direct use paths are selected.

## Out-of-scope adversaries and limits

Sealtext does not by itself resist:

- endpoint compromise, keyloggers, malicious input methods, screen capture, or compromised target applications;
- an authorized readable recipient intentionally copying or re-encrypting plaintext;
- denial of service, deletion, or storage unavailability;
- rollback to an older valid object without an external freshness witness;
- recovery of old ciphertext after recipient removal;
- plaintext retained by downstream applications, crash dumps, swap, hibernation, or memory inspection;
- traffic analysis, object size leakage, storage-location metadata, or visible OpenPGP recipient key IDs;
- coercion or compromise of key custodians.

## Recipient-set caveat

The signed declared recipient set records intent. A current readable recipient can decrypt a valid signed payload and re-encrypt that same signed payload to an additional person. The original signature remains valid because the outer recipient packets are not part of the signed inner payload. Hidden recipients also prevent complete inspection of the outer recipient set.

Therefore, recipient exclusivity is not a property Sealtext can promise when readable recipients exist. Strong non-revealing policy requires a broker-held key and a restricted operation API.

## Plaintext staging

The reference implementation decrypts into Linux anonymous `memfd` storage and verifies the OpenPGP signature before copying body bytes to an authorized sink. This avoids persistent temporary files but does not guarantee mlock, zeroization, swap exclusion, or resistance to privileged local inspection.

Python and GnuPG may create transient plaintext copies in process memory. A hardened broker may later require a smaller native implementation, locked memory, process isolation, seccomp, hardware-backed keys, and an auditable IPC protocol.

## Storage history

Versioned stores may retain old ciphertext. Removing a recipient only affects newly produced objects. For revocable semantics, rotate the body value at its authoritative service and seal the replacement.

Storage is also able to replay old valid ciphertext. `version`, `supersedes`, and digests make rollback detectable only when a consumer has an independent memory or witness of the newest accepted state.

## Key recovery

A cryptographic object is useful only if authorized principals can reconstitute their private keys and trust bindings. Production readiness therefore requires clean-machine recovery tests, not merely successful initial key creation.
