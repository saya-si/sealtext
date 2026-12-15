# Fcitx5 precision return backend

`sealtextreturn` is an optional **ciphertext-only** Fcitx5 addon. It does not
compose private text, enumerate keys, encrypt, decrypt, reveal, stage secrets,
or own a shortcut. Its one purpose is to retain one focused Fcitx input context
while the generic Sealtext shield runs and, after strict revalidation, commit
one complete ciphertext to that same context.

```text
GlobalShortcuts mediator
    │ BEGIN over a private Unix socket
    ▼
Fcitx retains one focused InputContext and returns its caret rectangle
    │
    ├── shield privately captures and seals text
    │
    └── COMMIT one validated ciphertext over the same connection
             │
             ▼
       revalidate exact context
             │
       commitString() once or refuse
```

If the addon or an eligible context is absent, `sealtext-mediator` keeps the
portable, explicit ciphertext clipboard fallback. It never simulates typing
into the currently active window.

## Build

The addon requires Fcitx5 development files version 5.1.12 or newer and a C++20
compiler. This floor matches Debian 13; Fedora and newer distributions provide a
later compatible release.

```sh
cmake -S adapters/fcitx5-return -B build/fcitx5-return \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_INSTALL_PREFIX="$HOME/.local"
cmake --build build/fcitx5-return
cmake --install build/fcitx5-return
```

Start Fcitx with the installed addon discoverable. For an isolated experiment:

```sh
export FCITX_ADDON_DIRS="$HOME/.local/lib64/fcitx5:/usr/lib64/fcitx5"
export FCITX_DATA_DIRS="$HOME/.local/share/fcitx5:/usr/share/fcitx5"
fcitx5 -D --disable=all \
  --enable=keyboard,dbus,dbusfrontend,xcb,wayland,waylandim,sealtextreturn
```

The default broker socket is:

```text
$XDG_RUNTIME_DIR/sealtext/fcitx-return.sock
```

The containing directory and socket are mode `0700` and `0600`. An isolated
instance can select another short absolute path:

```sh
export SEALTEXT_FCITX_RETURN_SOCKET="$XDG_RUNTIME_DIR/my-return.sock"
```

Point the mediator at the same path:

```sh
sealtext-mediator \
  --composer /absolute/venv/bin/sealtext-compose \
  --gpg-home /absolute/gnupg/home \
  --fcitx-broker "$XDG_RUNTIME_DIR/sealtext/fcitx-return.sock"
```

## Protocol and authority

The local protocol uses `AF_UNIX` `SOCK_SEQPACKET`. Each packet has a fixed
versioned header. The client and server verify peer UID with `SO_PEERCRED`.
Only one client transaction may exist at a time.

The connection itself is the transaction capability:

1. `BEGIN` retains the most recently focused eligible Fcitx input context.
2. The addon returns an advisory cursor rectangle and maximum ciphertext size.
3. The target normally loses focus to the private shield and later returns.
4. `COMMIT` carries exactly one ASCII-armored PGP message, never plaintext.
5. The addon revalidates the retained context and either calls `commitString()`
   once or returns a refusal status.
6. Disconnect, `CANCEL`, timeout, context destruction, or addon shutdown drops
   the capability.

The addon does **not** cryptographically authenticate the armor. The mediator
parses the complete returned OpenPGP envelope before sending it to the addon.
The addon independently checks that the payload is one bounded armored message,
which prevents arbitrary protocol data from becoming an insertion.

## Context witness

At `BEGIN`, the addon requires:

- one focused, enabled input context;
- no active preedit or candidate list;
- a trackable context reference and UUID;
- unchanged program, frontend, display, and capability flags;
- the cursor rectangle;
- exact surrounding text, cursor, and anchor when the non-sensitive client
  provides them.

For password or otherwise sensitive contexts, Fcitx applications normally
withhold surrounding text. Such fields still require the same context identity,
one expected focus-out/focus-in cycle, unchanged capabilities, no intervening
target key event, and no competing context focus.

The following invalidate a transaction:

- target destruction, reset outside the bounded departure handshake, or
  capability mutation;
- another input context receiving focus;
- a non-modifier target key event;
- more than one target focus-out;
- missing or changed surrounding state;
- timeout, malformed packet, oversized ciphertext, or peer disconnect.

Qt/Fcitx normally emits one or more `InputContextReset` events immediately
before the first `FocusOut`. The addon accepts only that reset→focus-out
sequence, requiring focus-out within 100 ms and exact final revalidation. A
standalone reset remains stale.

The target has 1.5 s to regain focus after ciphertext arrives. The full
transaction lifetime is 120 s.

## Verification

Build and run the real Fcitx D-Bus smoke test:

```sh
PYTHONPATH=src python3 adapters/fcitx5-return/smoke.py /absolute/install/prefix
```

It creates disposable Fcitx input contexts and checks:

- exact ciphertext commit after the expected focus cycle;
- the normal reset→focus-out departure sequence;
- refusal after surrounding-text mutation;
- refusal after another context receives focus;
- refusal after a target key event;
- no commit on stale transactions.

The Python protocol tests cover socket privacy, same-connection lifecycle,
anchor transfer, exact commit, no-context fallback, cancellation, malformed
paths, and size limits.

## Limits

- Applications must actually use Fcitx for this backend. Other applications
  continue to receive the clipboard fallback.
- Native Wayland, Xwayland, Qt, GTK, and browser frontends differ in cursor and
  surrounding-text support. Each frontend needs a live acceptance test.
- The protocol maximum is 128 KiB. Frontends that cannot commit a particular
  object must fail closed; native Wayland, GTK, and browser limits remain live
  acceptance questions rather than guessed protocol constants.
- The addon protects target identity, not the target application's behavior.
  The application may persist inserted ciphertext.
- A compromised Fcitx process, compositor, application, or endpoint remains
  outside the protection boundary.
