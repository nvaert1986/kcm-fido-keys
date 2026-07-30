#pragma once

#include <QString>

// Optional AAGUID -> friendly model name lookup (names only; no icons).
//
// The app ships NO data: it reads an `aaguids.json` that the user downloads
// themselves (see README) from the community list at
//   https://github.com/passkeydeveloper/passkey-authenticator-aaguids
// This keeps the app from redistributing unlicensed data. Only the model name
// is used — vendor logos are deliberately ignored.
//
// Search order for the file (first match wins):
//   1. $KCM_FIDO_KEYS_AAGUIDS               (explicit path, for development)
//   2. <XDG data dirs>/kcm_fido_keys/aaguids.json
//
// With no file, name() returns an empty string and callers fall back to the raw
// AAGUID.
namespace Aaguid {
// Was a data file found and parsed?
bool available();

// Path of the loaded data file, or empty if none was found.
QString sourcePath();

// Friendly model name for an AAGUID (e.g. "YubiKey 5 Series with NFC"), or an
// empty string if unknown / no data file.
QString name(const QString &aaguid);
}  // namespace Aaguid
