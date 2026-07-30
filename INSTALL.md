# FIDO2 Security Keys — build & install

A KDE Plasma 6 System Settings module (KCM) for FIDO2 / U2F / WebAuthn security
keys (YubiKey, Nitrokey, OnlyKey, SoloKey, Token2, …), built on `libfido2`.

See [README.md](README.md) for the feature overview and the optional model-name
data file.

## Dependencies

Package names below are for **Gentoo**; adjust for your distribution.

- `dev-libs/libfido2` — CTAP1/CTAP2 access (provides `libfido2.so`, headers, and
  the FIDO udev rules)
- `virtual/libudev` (systemd or eudev) — hotplug detection
- `dev-qt/qtbase:6` — Core, Widgets, Concurrent
- `kde-frameworks/kcmutils`, `kde-frameworks/ki18n`, `kde-frameworks/kcoreaddons`
- `dev-util/cmake`, `kde-frameworks/extra-cmake-modules`

No vendor-specific tools (ykman, nitropy, …) are required or used — the module is
vendor-neutral and talks to every key through `libfido2` alone.

## Build

```bash
cmake -B build -S .
cmake --build build
```

## Install (system-wide, needs root)

```bash
sudo cmake --install build
```

Installs `kcm_fido_keys.so` next to the other System Settings modules
(`${KDE_INSTALL_PLUGINDIR}/plasma/kcms/systemsettings`). It then appears in
**System Settings → Hardware → FIDO2 Security Keys**.

## Try it without installing system-wide

```bash
# point Qt at the freshly built plugin, then launch the module standalone
QT_PLUGIN_PATH="$PWD/build/bin:$QT_PLUGIN_PATH" kcmshell6 kcm_fido_keys
```

## Permissions

Access to the HID device relies on the udev rules shipped with `libfido2`
(`/usr/lib/udev/rules.d/70-libfido2-u2f.rules`, `60-fido-id.rules`). These tag
the device for the logged-in seat (`uaccess`), so a normally logged-in desktop
user can read it. If a key shows up in `lsusb` but the module says it lacks
permission, reload the rules and re-plug the key:

```bash
sudo udevadm control --reload && sudo udevadm trigger
```

## Features

- **Device info & capabilities** — model, protocol, AAGUID, firmware, PIN state,
  versions, extensions, transports, algorithms, CTAP options.
- **Set / change PIN** — adaptive dialog; enforces the key's minimum PIN length.
- **Manage credentials** — list resident (discoverable) credentials, **delete**,
  and **rename** (edit the stored user name / display name).
- **Test key** — throwaway sign-in confirming touch (and PIN) work; stores
  nothing on the key.
- **Security policy (CTAP 2.1)** — minimum PIN length, force PIN change,
  always-require-UV, enterprise attestation.
- **Factory reset** — wipes all credentials and the PIN, behind a type-`RESET`
  confirmation.
- **Hotplug** — the list refreshes automatically as keys are inserted / removed.
- **Optional model names** — see [README.md](README.md).

Actions a given key doesn't support disable themselves with an explanatory
tooltip (e.g. credential management / security policy need a CTAP 2.1 key).

Not included: biometric (fingerprint) enrollment and large-blob management —
both require hardware that supports them.
