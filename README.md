# FIDO2 Security Keys — KDE System Settings module

A KDE Plasma 6 System Settings module (KCM) for managing FIDO2 / U2F / WebAuthn
security keys — YubiKey, Nitrokey, OnlyKey, SoloKey, Token2, and any other
CTAP-compliant authenticator — built on `libfido2`.

## ⚠️ Use at your own risk

This module performs **real, and sometimes destructive, operations** on your
security key — setting/changing the PIN, deleting or renaming stored credentials,
and a **factory reset that erases all credentials and the PIN**. These actions
**cannot be undone**, and a key whose PIN is lost or blocked can only be
recovered by resetting it (which wipes it). It is provided **as-is, with no
warranty — use at your own risk**.

Before any destructive action, double-check which key is selected, and keep a
backup or a second enrolled key for any account that matters to you.

## Vendor-neutral by design

Everything is done through the **CTAP / FIDO standard** via `libfido2`. The
module deliberately requires **no vendor-specific tooling** — no `ykman`, no
`nitropy`, no per-brand libraries — so the same features work identically across
every compliant key. The trade-off is that vendor-proprietary functions outside
the FIDO standard (e.g. toggling a YubiKey's USB/NFC applications, or a
YubiKey's OTP/PIV/OATH/OpenPGP applets) are intentionally **out of scope** — use
the vendor's own tool for those.

## Features

- **Device info & capabilities** — model, protocol, AAGUID, firmware, PIN state,
  versions, extensions, transports, algorithms, CTAP options.
- **Set / change PIN**.
- **Manage credentials** — list resident (discoverable) credentials, **delete**,
  and **rename** (edit the stored user name / display name).
- **Test key** — a throwaway sign-in that confirms touch (and PIN) work; stores
  nothing on the key.
- **Security policy (CTAP 2.1)** — minimum PIN length, force PIN change,
  always-require-UV, enterprise attestation.
- **Factory reset** — wipes all credentials and the PIN (guarded).
- **Hotplug** — the key list refreshes automatically when a key is inserted or
  removed.

Buttons that a given key doesn't support disable themselves with a tooltip
explaining why (e.g. credential management needs a CTAP 2.1 / newer key).

## Optional: authenticator model names

By default the app shows each key's raw **AAGUID**. It can instead show a
friendly **model name** ("YubiKey 5 Series with NFC") — but **this data is not
shipped with the app**.

The name list is community-maintained. To avoid redistributing that data, the
app only reads it if **you** download it yourself. (Vendor logos/icons are
deliberately **not** used — only the plain-text model name.)

### How to enable it

1. Download the combined list from the community project:

   <https://github.com/passkeydeveloper/passkey-authenticator-aaguids>

   Grab **`combined_aaguid.json`**.

2. Rename it to **`aaguids.json`** and place it in one of:

   - Per-user: `~/.local/share/kcm_fido_keys/aaguids.json`
   - System-wide: `/usr/share/kcm_fido_keys/aaguids.json`
   - Or point at any path with the `KCM_FIDO_KEYS_AAGUIDS` environment variable.

3. Restart the module (or press Rescan). Keys found in the list show their model
   name as a **Model:** row; anything not in the list falls back to the raw
   AAGUID. Only the `name` field is read — the lookup is entirely local and
   nothing is sent anywhere.

## Authorship & status

The code was **largely written by Claude** (Anthropic's Claude Code). It has been
**reviewed, verified and tested by a human** against real hardware — but keep the
"use at your own risk" note above in mind.

## Build & install

See [INSTALL.md](INSTALL.md).
