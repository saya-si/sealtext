# Security policy

Sealtext is pre-alpha and has not received an independent security audit. Do not use it for production secrets yet.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Send a concise report to `saya@saya.si`, including:

- affected commit or version;
- reproducible steps or proof of concept;
- expected and observed behavior;
- likely impact;
- whether public disclosure has already occurred.

No bounty is currently promised. Good-faith reports will be acknowledged and investigated.

## Security-sensitive design rules

Changes should preserve these defaults:

- no custom cryptographic algorithm;
- no plaintext in command-line arguments or environment variables;
- no silent persistent plaintext temporary files;
- no release before complete signature verification;
- no shell-mediated plaintext delivery;
- exact full key fingerprints;
- explicit terminal or clipboard disclosure;
- honest separation between readable recipients and capability-only brokers.
