"""Advisory comparison of signed primary fingerprints with visible packet IDs."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Certificate:
    signing_keys: set[str] = field(default_factory=set)
    encryption_ids: set[str] = field(default_factory=set)


def certificates(listing: bytes) -> dict[str, Certificate]:
    """Associate GnuPG's pub/sub records with the following fpr record."""
    result: dict[str, Certificate] = {}
    current = None
    key = None
    for line in listing.decode("ascii", "replace").splitlines():
        fields = line.split(":")
        if fields[0] in ("pub", "sub"):
            key = fields
        elif fields[0] == "fpr" and key is not None:
            fingerprint = fields[9]
            if key[0] == "pub":
                current = result.setdefault(fingerprint, Certificate())
            if current is not None:
                # Uppercase flags on pub describe the entire certificate.
                if "e" in key[11]:
                    current.encryption_ids.add(key[4])
                if "s" in key[11]:
                    current.signing_keys.add(fingerprint)
            key = None
    return result


def compare_recipients(
    declared: list[str], outer_ids: tuple[str, ...], local: dict[str, Certificate]
) -> dict[str, object]:
    hidden = outer_ids.count("0000000000000000")
    visible = set(outer_ids) - {"0000000000000000"}
    owners: dict[str, set[str]] = {}
    unresolved = []
    missing = []
    for primary in declared:
        cert = local.get(primary)
        if not cert or not cert.encryption_ids:
            unresolved.append(primary)
            continue
        matches = visible & cert.encryption_ids
        if not matches:
            missing.append(primary)
        for key_id in matches:
            owners.setdefault(key_id, set()).add(primary)

    unmatched = sorted(visible - owners.keys())
    ambiguous = sorted(key for key, names in owners.items() if len(names) > 1)
    if (unmatched and not unresolved) or (missing and not hidden):
        status = "mismatch"
    elif hidden or unresolved or ambiguous:
        status = "indeterminate"
    else:
        status = "consistent"
    return {
        "status": status,
        "hidden_recipient_count": hidden,
        "unmatched_visible_key_ids": unmatched,
        "missing_recipient_fingerprints": sorted(missing),
        "unresolved_recipient_fingerprints": sorted(unresolved),
        "ambiguous_key_ids": ambiguous,
    }
