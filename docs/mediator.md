# IME-independent desktop mediator

`sealtext-mediator` makes the two-stage shield available through the
standard XDG GlobalShortcuts portal. It does not require Fcitx or another input
method framework.

The mediator is deliberately content-blind. Its configured command may be the
private composer itself or a short-lived explicit dispatcher:

```text
global shortcut
    → optional one-shot live-selection witness
    → blank compose / selected-text compose / selected-ciphertext actions
    → explicit user action
```

The dispatcher is not a clipboard daemon. It runs only after activation and
passes any witnessed selection directly to a private surface. The portable
sealing return mode remains explicit ciphertext clipboard delivery.

The target application never receives the private draft. Direct insertion into
an originating field is not attempted without a backend that can retain and
revalidate that exact context. Fcitx may later provide the strongest such
backend; accessibility insertion is a separate, weaker backend. Simulated
typing into whichever window happens to be focused is not a fallback.

## Install and run

Install the composer and portal client dependencies:

```sh
python3 -m pip install '.[mediator]'
```

Install the host desktop identity explicitly before the first real service
start. This creates `si.saya.Sealtext.desktop` under the user XDG data home;
it never runs implicitly:

```sh
sealtext-mediator --install-desktop-entry
```

Updates and removal are also explicit and affect only entries carrying the
Sealtext managed marker:

```sh
sealtext-mediator --replace-desktop-entry
sealtext-mediator --remove-desktop-entry
```

Probe the current desktop portal without registering an app, creating a
session, or binding a shortcut:

```sh
sealtext-mediator --probe
```

A successful probe prints only versioned capability metadata:

```json
{"global_shortcuts":true,"version":2}
```

Start the service with explicit custody paths. `--composer` may name
`sealtext-compose` directly or a reviewed `sealtext-dispatch` wrapper. Actual
startup registers the
host app ID `si.saya.Sealtext` through
`org.freedesktop.host.portal.Registry` before calling GlobalShortcuts; the
portal verifies that the matching desktop file exists. Sandboxed launchers,
which already have a portal identity, use `--app-id none` and skip host
registration:

```sh
sealtext-mediator \
  --composer /absolute/venv/bin/sealtext-compose \
  --gpg-home /absolute/gnupg/home \
  --preferred-trigger CTRL+E
```

`CTRL+E` is a preference, not an unconditional key grab. The portal may present
configuration UI and the user or desktop decides the actual binding. Use
`--preferred-trigger none` to make no initial suggestion.

Only one shield may be active. Repeated shortcut activations while it is open
are ignored. The portal-provided activation token is passed to the shield as
`XDG_ACTIVATION_TOKEN`; it is never logged. If the mediator terminates, it owns
and drains the complete shield process group.

## Portal lifecycle

The provider uses `org.freedesktop.portal.GlobalShortcuts`:

1. query the interface version;
2. create one session using caller-predicted request and session handles;
3. bind one `shielded-compose` shortcut;
4. accept `Activated` only for that exact session and ID;
5. close the session on service shutdown.

For unsandboxed host processes, modern portal frontends require the caller to
register an app ID before its first portal API call. The mediator does so only
for actual service startup; sandboxed packaging can instead rely on its native
portal identity in a future launcher profile.

Portal request responses may arrive before the method-call reply. The client
registers the predicted request path before making the call and also buffers a
bounded number of early responses, avoiding that race. Request timeouts attempt
`org.freedesktop.portal.Request.Close`.

The service treats backend diagnostics as private and emits only a generic
startup failure. The mediator establishes the Sealtext process-memory-dump
boundary before connecting to the session bus.

## Transaction semantics

`sealtext.mediator` is a desktop-independent state machine. An invocation may
record:

- random nonce and monotonic lifetime;
- invoking seat and graphical session;
- application, target, generation, and surrounding-state digest;
- advisory caret rectangle;
- selected return mode.

A returned value must be one bounded, exact, supported OpenPGP envelope. For
direct-return modes, every authority-bearing field recorded at invocation must
still match; caret geometry is deliberately advisory and is not authority.
Clipboard and stdout returns do not claim a retained application target.

```python
from sealtext.mediator import (
    InvocationContext,
    MediatedTransaction,
    ReturnMode,
)

context = InvocationContext.create(
    seat="seat0",
    session="world-a",
    target="input-context-42",
    generation="17",
)
transaction = MediatedTransaction(context, ReturnMode.FCITX_COMMIT)
```

The mediator itself never sees selected text, plaintext or ciphertext. A
configured dispatcher may witness one selection after activation, but direct
replacement still requires an independent retained target. The transaction
model exists so an AT-SPI, Fcitx or application-specific commit backend cannot
bypass target revalidation.

## Wayland and Flow Worlds

A GlobalShortcuts backend must be started in the same graphical session as the
mediator. In a multi-world or multi-seat design, do not import one arbitrary
world's `WAYLAND_DISPLAY` into a shared user manager and thereby claim it for
all worlds. Each world needs an explicit portal/session binding.

On Flow, the KDE portal backend exposes GlobalShortcuts version 2 when launched
inside `saya-main`. The ordinary shared Saya user manager was started without a
world-scoped Wayland/KDE environment, so automatic portal activation currently
lacks that interface. This is a Flow Worlds session-plumbing task, not a reason
to replace the standardized portal with a private global-key daemon.

## Boundaries

- The portal and mediator never receive selected text or plaintext.
- A one-shot dispatcher may route selected bytes but never monitors clipboard history.
- The shield and explicit ciphertext-action process are plaintext-custody surfaces.
- The portable sealing return copies only ciphertext.
- Clipboard managers and destination applications may persist ciphertext.
- Portal availability and trigger assignment are desktop policy, not Sealtext
  authority.
- A shortcut activation token permits presentation; it does not identify or
  revalidate an insertion target.
