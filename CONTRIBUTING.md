# Contributing

Sealtext is still defining its minimal semantics. Small changes with explicit security reasoning are preferred over feature accumulation.

Before proposing code:

1. read `docs/sealtext-1.md` and `docs/threat-model.md`;
2. state which trust boundary or operation the change affects;
3. add or update an end-to-end test where behavior changes;
4. avoid new runtime dependencies unless their security and maintenance cost is justified;
5. never include real keys, credentials, or production ciphertext in a report or fixture.

Run the test suite with:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Protocol changes should be discussed in an issue before implementation. Security reports belong in the private channel described in `SECURITY.md`.
