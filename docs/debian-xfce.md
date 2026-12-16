# Debian 13 XFCE test bundle (#22)

## Build and install

Use a reviewed commit from the public repository. Record the full commit and
tar digest on both ends. The uncompressed source archive includes the optional
addon source. Reproduce it with the same commit, Git version and archive
settings. Debian supplies the interpreter and libraries separately.

```sh
git clone https://github.com/saya-si/sealtext.git
cd sealtext
git switch --detach REVIEWED_COMMIT
git rev-parse HEAD
packaging/bundle > ../sealtext-test.tar
packaging/bundle | cmp ../sealtext-test.tar -
sha256sum ../sealtext-test.tar
```

On an XFCE machine check these Debian dependencies with the administrator.
Keep the existing pinentry, agent, input method and password manager.

```sh
apt install --no-install-recommends gnupg python3-pyside6.qtwidgets python3-pyatspi xfconf libxfconf-0-3 procps xclip
```

Add wl-clipboard for native Wayland. Run the following as the desktop user
in a fresh directory, with the same GNUPGHOME and XDG environment as the
desktop session. Use a simple absolute home path without spaces.

```sh
tar xf sealtext-test.tar
cd sealtext-test
./packaging/xfce.py doctor
./packaging/xfce.py install
export PATH="$HOME/.local/opt/sealtext-test/bin:$PATH"
```

The PATH change lasts for this shell. Menu and shortcut commands use absolute
paths. Doctor reports session and display indicators, XFCE settings daemon and
shortcut properties, GTK input module configuration and available Fcitx
plugins, running Fcitx and common clipboard manager processes. These are
observations. DISPLAY alone cannot distinguish X11 from Xwayland. Check
the actual application and XFCE Clipman panel settings, especially if a
manager runs inside another process. History can persist after clipboard
clearing. Use dummy data throughout.

## Check custody before enabling

Confirm Mindey's full primary **and every subkey** from github.com/mindey.gpg
against independently authenticated records and the existing local listing.
Do the same for Saya. Never use a UID or short key ID. Stop on any difference.
Use shell variables for the verified fingerprints below. Include all subkeys
after each primary, even expired ones. The examples show one per identity.

```sh
gpg --no-options --with-subkey-fingerprint --fingerprint --list-keys
sealtext-xfce verify-local "$MINDEY" "$MINDEY_SUB"
sealtext-xfce import-public saya.gpg "$SAYA" "$SAYA_SUB"
```

Use a binary public export. The importer accepts one public certificate,
checks packet types before GnuPG, verifies pins in a disposable home, then
imports public metadata into the current keyring and checks again. This can
update an existing certificate. Uninstall leaves certificates in place.
No automatic downloads, trust assignments, private key migration or agent
configuration. Local verification requires usable signing and decryption
authority, including configured tokens. Repeat after any key change or
session restart. These checks are a setup gate for the operator. The generic
chooser still offers all eligible local identities.

## Invoke and reverse

```sh
./packaging/xfce.py enable
```

Opt in only if willing to intercept application-local Ctrl+E. The installer
checks XFCE command and window-manager properties, including modifier
aliases, and refuses conflicts. It requires active custom shortcuts. If
unavailable, use the menu or choose a free key in Keyboard → Application
Shortcuts for the printed executable. Manually assigned keys stay yours.

* Ctrl+E invokes [live selection dispatch](selection-dispatch.md). Check blank,
  selected draft and exact ciphertext cases. A stale selection must never
  trigger replacement. No active witness opens a blank shield.
* Copy exactly one armored object and choose **Check copied ciphertext** in
  the desktop actions or run `sealtext-xfce copied`. This explicitly reads
  CLIPBOARD once (128 KiB limit). Recognition examines visible recipients.
  Check that no pinentry or plaintext appears until an action is chosen.
  Try an unrelated copy and confirm it stays unchanged. No clipboard watcher
  starts on login.
* Run `sealtext-xfce compose` for blank Shielded Compose. Keep the surface
  open until paste. Only ciphertext goes to the clipboard during composition.
  Explicit plaintext copy in the actions palette has separate exposure risks.

Log out and back in. Repeat doctor and custody checks, invoke the persisted
shortcut and verify menu actions. No Sealtext daemon needs reconstitution.
Close test surfaces before removal. From the extracted directory run

```sh
./packaging/xfce.py disable
./packaging/xfce.py uninstall
```

Disable removes only the recorded shortcut while its command still matches.
Uninstall removes the matching menu entry and dedicated test tree, including
any optional addon installed there. Keep unrelated files out of that tree.
Reinstall from the same archive and repeat. Check existing shortcuts,
password manager, input and signing still work.

## Two-machine acceptance with dummy text

On Flow verify Saya locally and import Mindey's pinned public certificate
using the same commands with roles reversed. Send only the resulting armor
over an approved channel.

```sh
printf %s 'issue22 inbound' | sealtext seal --signer "$SAYA" --recipient "$MINDEY" \
    --kind note --target issue22 > inbound.seal
```

On Debian use the copied action, choose Inspect, check the signed metadata,
then explicitly verify and open the dummy.

```sh
sealtext open --stdout --expect-issuer "$SAYA" --expect-kind note --expect-target issue22 < inbound.seal
```

Compose `issue22 reply` on Debian, press Ctrl+Enter, select Mindey as
signer, both Mindey and Saya as recipients, kind `note` and target
`issue22`. Seal once. Save the exact clipboard bytes with
`xclip -selection clipboard -out > reply.seal` (Wayland uses
`wl-paste --no-newline`). Transfer the same file to Flow. On each host run

```sh
sha256sum reply.seal
sealtext inspect < reply.seal
sealtext open --stdout --expect-issuer "$MINDEY" --expect-kind note --expect-target issue22 < reply.seal
```

Compare digests, signed recipients, signer and exact reply. A wrong target
must release nothing. Record pass/fail privately. Never post keys, private
labels or live ciphertext as fixtures.

## Optional precision return

Only test in an isolated Fcitx session. Install build-essential, cmake,
fcitx5 and libfcitx5core-dev there. See the [broker](../adapters/fcitx5-return/README.md)
for protocol limits. With no broker the normal shortcut still uses copy.

```sh
prefix="$HOME/.local/opt/sealtext-test/return"
cmake -S adapters/fcitx5-return -B build -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build
cmake --install build
FCITX_ADDON_DIRS="$prefix/lib/fcitx5:/usr/lib/$(gcc -dumpmachine)/fcitx5" \
FCITX_DATA_DIRS="$prefix/share/fcitx5:/usr/share/fcitx5" fcitx5 -D
```

Leave that instance running in the isolated session. Bind a free test key
to the expanded absolute command printed by

```sh
echo "$HOME/.local/opt/sealtext-test/bin/sealtext-xfce direct $XDG_RUNTIME_DIR/sealtext/fcitx-return.sock"
```

Focus an Fcitx-aware GTK or Qt field and invoke that key. Expect one exact
commit to the retained field. Repeat with a changed target or focus and
expect no insertion. Missing context at launch selects ciphertext copy.
After a refused or uncertain commit, inspect the target before explicitly
retrying with compose. Remove the test binding and stop the isolated instance
before uninstalling. No input method is switched by setup.

## Automated checks

The xfce-debian-13 job in .github/workflows/ci.yml lists the packages and
commands for a clean Debian 13 container. Run only inside a disposable
container with a private D-Bus session and Xvfb. It compares two builds,
exercises XFConf and installed launchers, exchanges dummy messages between
two temporary GnuPG homes, checks clipboard ownership and runs the Python
suite and optional real Fcitx smoke. The host kernel must expose
/proc/self/coredump_filter. Live GTK/Qt, session restart and the actual
Mindey/Flow exchange remain separate acceptance checks.
