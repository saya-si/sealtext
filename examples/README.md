# Examples

Examples intentionally use placeholders rather than reusable key IDs or secrets.

## Seal selected or piped text

```bash
printf '%s' 'private note' |
  sealtext seal \
    --signer "$MY_FULL_FINGERPRINT" \
    --recipient "$MY_FULL_FINGERPRINT" \
    --recipient "$OTHER_FULL_FINGERPRINT" \
    --kind note \
    --target 'project:shared-research' \
  > note.seal
```

## Check without revealing

```bash
sealtext inspect < note.seal
```

## Bind use to a target

```bash
sealtext use \
  --expect-kind note \
  --expect-target 'project:shared-research' \
  -- ./consumer \
  < note.seal
```

The child receives only the body on standard input. No shell is invoked.
