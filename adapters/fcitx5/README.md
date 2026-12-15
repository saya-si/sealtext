# Sealtext for Fcitx5

The optional Linux adapter signs selected UTF-8 text and encrypts it for an
explicit set of recipients. It can replace ciphertext in place or insert
verified text in another field. The default installation binds no shortcuts
and enables no disclosure UI. Use disposable keys and synthetic data.

## Build in a private prefix

Use the [reference CLI](../../README.md#quick-start) from this revision,
Fcitx5 ≥ 5.1.11, CMake, a C++20 compiler and Python ≥ 3.11 at
`/usr/bin/python3`. Fcitx 5.1.23 public headers require C++20.

| Purpose | Fedora KDE | Debian 13 |
| --- | --- | --- |
| Build and runtime | `gcc-c++ cmake make pkgconf-pkg-config fcitx5 fcitx5-devel gnupg2` | `build-essential cmake pkg-config fcitx5 libfcitx5core-dev gnupg` |
| Qt 6 and GTK 3 input modules | `fcitx5-qt6 fcitx5-gtk3` | `fcitx5-frontend-qt6 fcitx5-frontend-gtk3` |
| Optional AT-SPI fallback | `python3-gobject at-spi2-core` | `python3-gi gir1.2-atspi-2.0` |
| Optional Qt 6 disclosure on Wayland | `python3-pyqt6 qt6-qtwayland` | `python3-pyqt6 qt6-wayland` |

Run these commands from the repository root in an isolated test session. The
prefix keeps the prototype out of the running desktop's addon directories.

```sh
prefix="$PWD/build/fcitx5-stage"
cmake -S adapters/fcitx5 -B build/fcitx5 \
  -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build/fcitx5
cmake --install build/fcitx5
export FCITX_ADDON_DIRS="$prefix/lib/fcitx5:${FCITX_ADDON_DIRS:-$(pkg-config --variable=libdir Fcitx5Core)/fcitx5}"
export FCITX_DATA_DIRS="$prefix/share/fcitx5:${FCITX_DATA_DIRS:-/usr/share/fcitx5}"
```

## Configure

In the test session, create `$XDG_CONFIG_HOME/fcitx5/conf/sealtext.conf`
(default `~/.config/fcitx5/conf/sealtext.conf`). Replace the path and
fingerprint placeholders. The example includes the signer for local round trips.

```ini
SealtextPath=/absolute/path/to/sealtext
Signer=SIGNER_PRIMARY_FINGERPRINT
Recipients=SIGNER_PRIMARY_FINGERPRINT,SECOND_PRIMARY_FINGERPRINT
Target=desktop:test
UseAtspi=True
Disclosure=PyQt6
SealKey=Control+Alt+Shift+S
CommitKey=Control+Alt+Shift+J
StageKey=Control+Alt+Shift+G
InsertKey=Control+Alt+Shift+I
RevealKey=Control+Alt+Shift+R
CopyKey=Control+Alt+Shift+C
```

- **SealtextPath** must be a trusted absolute executable path. The worker
  invokes it directly with `--gpg /usr/bin/gpg`. Choose an installation with
  a trusted interpreter and libraries. Neither path uses shell expansion.
- **Signer** identifies the signing key for sealing and pins the expected
  issuer for release. **Target** must be a non-secret policy label other than
  `unspecified`. Release also requires signed kind `text`.
- **Recipients** controls sealing only. Use one or more distinct full primary
  fingerprints separated by commas without spaces. The current v4 profile
  requires 40 uppercase hexadecimal digits per fingerprint, including
  `Signer`. The CLI resolves each primary locally and chooses usable bound
  keys. Names, aliases, short IDs, subkey fingerprints, blank entries and
  duplicates fail. A missing list disables sealing. The signer receives a
  copy only when listed. For self-encryption, repeat just the signer's full
  fingerprint in `Recipients`.
- **Disclosure** must be explicitly set to `PyQt6` to bind reveal or copy.
  Missing or unknown values leave both unbound. The separate helper uses
  only PyQt6. Seal, stage and direct insertion work without Qt bindings.
  Check the selected backend with
  `/usr/bin/python3 -c 'from PyQt6 import QtWidgets'`.

Omit individual keys to disable actions. Choose distinct modified keys that
the application and input method leave free. Fcitx's Unicode picker already
uses Control+Alt+Shift+U. The module ignores active composition, key releases
and shortcuts already handled by the input method.

Start a fresh Fcitx instance in the isolated session with the exports above.
For toolkit input module tests, start KWrite with `QT_IM_MODULE=fcitx` and
`QT_IM_MODULES=fcitx`, and Firefox with `GTK_IM_MODULE=fcitx`. Keep these
overrides local to the test applications. If pinentry takes focus, unlock the
test key first and retry.

## Try it in KWrite and Firefox

Use a scratch document and a local page with a multiline `<textarea>`. Set the
clipboard to a harmless marker before testing. With the example bindings, hold
**Ctrl+Alt+Shift** and press the indicated letter.

| Key | Action |
| --- | --- |
| S | Select some text and replace it with a signed, encrypted PGP message. |
| J | Select the complete armor including both delimiter lines and replace it with verified plaintext in place. |
| G | Stage the selected armor for one insertion. Only ciphertext is held, for up to 30 seconds. Wait for the staging message before switching fields. |
| I | In the destination field, consume the staged object, verify it and commit its body at the cursor or over the active selection. |
| R | Reveal the verified selection as plain text in a separate window for 10 seconds. Escape dismisses it. |
| C | Request degraded plaintext copy. Confirm in the warning dialog. Clear now or wait up to 15 seconds. |

Try S, G and I from KWrite to Firefox and back. The source armor and clipboard
marker should survive each transfer. Select the armor again and try J in both
editors. Changing the configured target or corrupting the armor must prevent
release. Continuing to type, changing the selection or moving focus while work
is pending can cancel it. A failed operation never requests a separate deletion
or falls back to copying.

## Trust boundary and limits

- The target is a **local policy label**. It does not authenticate a browser
  origin, program or field. Check the destination yourself. The adapter trusts
  Fcitx, its addons, the display session, the CLI, GnuPG and the application.
  Editors may retain plaintext in undo history, autosaves and synced documents.
- The module uses Fcitx surrounding text first. Firefox and multiline KWrite
  selections can lack an anchor. `UseAtspi=True` allows a fresh accessibility
  query of the active editor when needed. This requires an accessible session
  and a matching executable name. The worker checks the focused field, range
  and bytes again before returning. The fallback rejects Firefox selections
  with U+FEFF immediately after a non-BMP character. Gecko can add that same
  sequence as padding, so deleting it could corrupt real text. Ambiguous,
  inaccessible or oversized trees fail closed. Selection actions skip password
  and sensitive input contexts. Insert needs no selection information from
  the destination.
- The CLI receives text on standard input. The module waits asynchronously for
  success using Linux `memfd` files and pipes. There is no disk fallback.
  Only a successful `sealtext open` with the required issuer, kind and target
  can reach a plaintext sink. The adapter withholds output on a CLI warning,
  including a mismatched or indeterminate visible recipient comparison. Use
  `sealtext inspect` for details. A consistent comparison cannot prove
  recipient exclusivity. See the [protocol](../../docs/sealtext-1.md). A single
  `commitString()` lets the application perform the replacement. The application
  may still ignore, truncate or transform a commit. Use multiline editors for
  armor. The prototype supports nonempty UTF-8 bodies without NUL up to 64 KiB,
  armor up to 128 KiB and native Wayland commits up to 4,000 bytes.
- Direct insertion does not access the clipboard or PRIMARY selection. On X11,
  applications can publish selected text to PRIMARY independently. Disable
  selection history and clipboard synchronization in your desktop if needed.
  Explicit copy advertises `x-kde-passwordManagerHint=secret` and clears only
  while it still owns the copied data. Other applications can ignore hints or
  retain copies. Clearing is best effort.

## Tests

`make test` exercises the worker and real CLI with disposable keys. With the
private prefix and environment above, use PyQt6 for the offscreen dialogs and
PyGObject and D-Bus for the isolated Fcitx smoke test. Supply the actual CLI
path to the latter.

```sh
/usr/bin/python3 -m unittest discover -s adapters/fcitx5 -v
/usr/bin/python3 adapters/fcitx5/smoke.py /absolute/path/to/sealtext
```

The private D-Bus smoke test passed with Fcitx 5.1.12 and 5.1.23 on Debian 13.
KWrite 25.04.3 and Firefox ESR 153.5.1 exercised the Qt and GTK input modules
under isolated X11 (5.1.12) and Sway Wayland (5.1.12 and 5.1.23). Fedora KDE
with KWin's native input-method protocol still needs separate validation
before deployment.
