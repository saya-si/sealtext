# Sealtext 1 interoperability vectors

Each `.payload` contains the exact signed bytes **before** OpenPGP processing.
Fingerprints and the prior ciphertext digest are synthetic. These fixtures test
[the inner format](../docs/sealtext-1.md), independent of available key types.

| Payload | Total bytes | Body bytes | Cases |
| --- | ---: | ---: | --- |
| `v1-basic.payload` | 369 | 16 | Two recipients, final LF |
| `v1-empty.payload` | 263 | 0 | Epoch zero, one recipient, empty body |
| `v1-extensions.payload` | 559 | 20 | Mixed fingerprint lengths, `supersedes`, extensions, UTF-8, CRLF and LF, no final LF |

To check a producer, serialize each [valid case](v1-valid.json) using the
headers as an unordered string map and the body as UTF-8. Compare the result
byte for byte with the named file. To check a consumer, parse each file and
compare all headers and the complete body with the JSON strings. Preserve
the leading space in `x-2` and the decomposed accent in the body.

Each [invalid case](v1-invalid.json) maps a reason to a pair of strings.
Start afresh with `v1-basic.payload`, replace the unique occurrence of the
first string with the second (both encoded as UTF-8), and require rejection.

Check the SHA-256 digests of the complete payloads from the repository root.

```bash
(cd vectors && sha256sum -c *.sha256)
```

OpenPGP ciphertext is randomized. The [outer-envelope tests](../tests/interop/)
use disposable keys to check both directions of exchange.
