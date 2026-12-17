# Platform and acceptance matrix

Sealtext separates the portable object/CLI from desktop invocation and return adapters.
A row marked **live** was exercised by a person on the named system. A row marked
**CI** is reproduced automatically from the release commit.

| Surface | Environment | Evidence in `v0.1.0-alpha.2` | Status |
|---|---|---|---|
| Portable CLI and OpenPGP object | Linux, Python 3.11+, GnuPG 2.2+ | Python 3.11–3.13 matrix; GnuPG 2.2, 2.4.4 and newer; two-way OpenPGP.js exchange; fingerprint-pinned offline missing-signer verification | CI |
| Private shield, selected plaintext and selected ciphertext actions | Fedora 45 KDE Wayland, Flow `self-main`, `mindey-main`, `saya-main` | World-local principals; `Ctrl+E` exact Qt/Firefox AT-SPI selection; `Ctrl+Alt+E` one-shot clipboard draft/ciphertext actions; ciphertext-only return | **Live** |
| Direct input-context return | — | Withheld after security review; alpha uses explicit ciphertext-only clipboard return | **Not shipped** |
| XFCE bundle | Debian 13 XFCE/X11 | Deterministic wheel/archive, install/verify/enable/disable/uninstall, custody checks and explicit clipboard behavior | CI |
| XFCE bundle | Debian 12 XFCE/X11, ThinkPad E14 | Wheel install, GnuPG custody unchanged, manual `compose` and `copied` actions | **Live** |

## Known limits

- Debian 12 live acceptance used the two manual actions. The release includes the
  top-level `./enable` command that binds the bare selection-aware dispatcher; the
  corrected unified binding has not yet been human-retested on that machine.
- Normal Linux desktop placement cannot always be forced to an exact caret on
  native Wayland. This alpha does not ship a direct-return backend.
- Clipboard plaintext is an explicit degraded action. No clipboard-monitor daemon is
  installed.
- Capability-only decryption and password-field use remain a separate future broker.
- Old ciphertext remains readable to old recipients; semantic revocation requires
  rotating the underlying value.
