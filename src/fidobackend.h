#pragma once

#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

// One enumerated FIDO/U2F authenticator, as returned by the device manifest.
// Cheap to obtain (no device open), so it drives the selector.
struct KeyInfo {
    QString path;              // opaque device path (hidraw / io path) — the open handle
    QString manufacturer;      // USB manufacturer string, if any
    QString product;           // USB product string, if any
    quint16 vendorId = 0;
    quint16 productId = 0;

    QString label() const;     // human label for the selector combobox
};

// Full Device Info + Capabilities for one key. Obtained by opening the device
// and issuing an authenticatorGetInfo (CTAP2) — this is real USB I/O, so it is
// always fetched on a worker thread.
struct KeyDetails {
    bool ok = false;
    QString error;             // set when ok == false

    // --- Device Info ---
    QString path;
    QString manufacturer;
    QString product;
    quint16 vendorId = 0;
    quint16 productId = 0;
    bool isFido2 = false;      // false => U2F-only device (no CTAP2 GetInfo)
    QString aaguid;            // formatted UUID, empty if unavailable
    QString firmware;          // decoded major.minor.patch (+ raw), empty if 0

    // --- Capabilities (CTAP2 only) ---
    QStringList versions;      // U2F_V2, FIDO_2_0, FIDO_2_1_PRE, FIDO_2_1, …
    QStringList extensions;    // hmac-secret, credProtect, largeBlobKey, …
    QStringList transports;    // usb, nfc, ble, …
    QStringList algorithms;    // ES256, EdDSA, RS256, …
    QList<int> pinProtocols;   // supported pinUvAuth protocol versions

    QList<QPair<QString, bool>> options;  // rk, up, uv, clientPin, bioEnroll, … -> supported/enabled

    // Numeric limits (-1 when the device does not advertise them)
    int maxMsgSize = -1;
    int maxCredIdLen = -1;
    int maxCredCount = -1;     // max credentials in a credential-list command
    int minPinLen = -1;

    // PIN state
    bool hasPin = false;       // a client PIN is already set
    int pinRetries = -1;       // remaining PIN attempts (-1 if unknown/no PIN)
};

// Outcome of a mutating operation that can fail with a distinguishable reason.
struct OpResult {
    bool ok = false;
    int code = 0;          // FIDO_OK on success, otherwise a FIDO_ERR_* code
    QString error;         // human-friendly message when !ok
    int pinRetries = -1;   // remaining PIN attempts, when the failure exposes it
};

// One resident (discoverable) credential stored on the key.
struct Credential {
    QString rpId;              // relying-party id, e.g. "github.com"
    QString rpName;            // relying-party display name, if any
    QString userName;          // account/user name, if any
    QString userDisplayName;   // account display name, if any
    QByteArray userId;         // opaque user handle
    QByteArray credId;         // credential id — REQUIRED to delete this credential
    int coseType = 0;          // COSE algorithm id
    int prot = -1;             // credProtect level (-1 if unknown)
};

// Result of enumerating resident credentials (requires the PIN).
struct CredentialList {
    bool ok = false;
    int code = 0;
    QString error;
    int existing = -1;         // resident credentials currently stored
    int remaining = -1;        // free resident-credential slots
    QList<Credential> creds;
};

namespace Fido {
// Initialise libfido2 and report whether the library is usable.
bool available();

// Enumerate connected authenticators (fido_dev_info_manifest). Never blocks on
// user presence; safe to call on a worker thread.
QList<KeyInfo> enumerate();

// Open one device and read its Device Info + Capabilities. Worker-thread only.
KeyDetails query(const QString &path);

// Friendly name for a COSE algorithm identifier (ES256, EdDSA, …).
QString coseName(int cose);

// --- Mutating operations (all blocking / worker-thread only) ---

// Set a new PIN (oldPin empty) or change an existing one. Enforced by the key.
OpResult setPin(const QString &path, const QString &oldPin, const QString &newPin);

// List resident credentials. Requires a correct PIN.
CredentialList listCredentials(const QString &path, const QString &pin);

// Delete one resident credential by its credential id. Requires the PIN.
OpResult deleteCredential(const QString &path, const QString &pin, const QByteArray &credId);

// Update the stored user name / display name of a resident credential
// (CTAP 2.1 updateUserInformation). Requires full credMgmt and the PIN. The
// user id must match the existing credential; only the labels change.
OpResult renameCredential(const QString &path, const QString &pin, const QString &rpId,
                          const QByteArray &credId, const QByteArray &userId,
                          const QString &newName, const QString &newDisplayName);

// Factory-reset the FIDO application: wipes ALL credentials and the PIN.
// Most keys only accept this within a few seconds of being plugged in, and it
// requires a touch. Irreversible.
OpResult resetDevice(const QString &path);

// Exercise the key end-to-end: a throwaway, non-resident makeCredential that
// requires a touch (and the PIN, if one is passed). Stores nothing on the key.
// Confirms both the physical button and the PIN work.
OpResult testKey(const QString &path, const QString &pin);

// CTAP 2.1 authenticatorConfig changes to apply in one shot. Every requested
// change needs the PIN; only keys advertising "authnrCfg" support these.
struct PolicyRequest {
    bool setMinPin = false;    int minPinLen = 0;
    bool toggleAlwaysUv = false;
    bool forcePinChange = false;
    bool enableEntAttest = false;
};
OpResult applyPolicy(const QString &path, const QString &pin, const PolicyRequest &req);
}  // namespace Fido
