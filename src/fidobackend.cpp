#include "fidobackend.h"

#include <fido.h>
#include <fido/config.h>
#include <fido/credman.h>

#include <QByteArray>

namespace
{
// Number of devices to ask the manifest for. More than anyone plugs in at once.
constexpr size_t kMaxDevices = 64;

// Translate a libfido2 error code into a message users can act on. Falls back
// to the library's own string for codes we don't special-case.
QString friendlyError(int code)
{
    switch (code) {
    case FIDO_ERR_PIN_INVALID:
        return QStringLiteral("Wrong PIN.");
    case FIDO_ERR_PIN_BLOCKED:
        return QStringLiteral("The PIN is blocked. The key must be reset before it can be used again.");
    case FIDO_ERR_PIN_AUTH_BLOCKED:
        return QStringLiteral("Too many wrong PIN attempts in a row. Unplug the key and plug it "
                              "back in, then try again.");
    case FIDO_ERR_PIN_POLICY_VIOLATION:
        return QStringLiteral("The new PIN does not meet the key's policy (too short, or not allowed).");
    case FIDO_ERR_PIN_NOT_SET:
        return QStringLiteral("No PIN is set on this key.");
    case FIDO_ERR_PIN_REQUIRED:
        return QStringLiteral("This key requires a PIN for that operation.");
    case FIDO_ERR_UP_REQUIRED:
    case FIDO_ERR_ACTION_TIMEOUT:
        return QStringLiteral("Timed out waiting for you to touch the key.");
    case FIDO_ERR_OPERATION_DENIED:
        return QStringLiteral("The operation was denied (touch declined or timed out).");
    case FIDO_ERR_NOT_ALLOWED:
        return QStringLiteral("The key refused the operation. A factory reset usually only works "
                              "within a few seconds of plugging the key in — unplug it, plug it "
                              "back in, and try again immediately.");
    case FIDO_ERR_UNSUPPORTED_OPTION:
        return QStringLiteral("This key does not support that operation.");
    default:
        return QString::fromUtf8(fido_strerr(code));
    }
}

// Format the 16-byte AAGUID as a canonical 8-4-4-4-12 UUID string.
QString formatAaguid(const unsigned char *p, size_t len)
{
    if (!p || len != 16)
        return {};
    const QByteArray hex = QByteArray(reinterpret_cast<const char *>(p), 16).toHex();
    if (hex == QByteArray(32, '0'))
        return {};  // all-zero AAGUID => not provided
    return QStringLiteral("%1-%2-%3-%4-%5")
        .arg(QString::fromLatin1(hex.mid(0, 8)),
             QString::fromLatin1(hex.mid(8, 4)),
             QString::fromLatin1(hex.mid(12, 4)),
             QString::fromLatin1(hex.mid(16, 4)),
             QString::fromLatin1(hex.mid(20, 12)));
}

// Decode a packed firmware version (common vendor layout: major.minor.patch in
// the low three bytes). Returns empty for 0.
QString formatFirmware(uint64_t v)
{
    if (v == 0)
        return {};
    const unsigned major = (v >> 16) & 0xff;
    const unsigned minor = (v >> 8) & 0xff;
    const unsigned patch = v & 0xff;
    return QStringLiteral("%1.%2.%3 (0x%4)")
        .arg(major)
        .arg(minor)
        .arg(patch)
        .arg(v, 0, 16);
}

QStringList strArray(char *const *ptr, size_t len)
{
    QStringList out;
    for (size_t i = 0; i < len && ptr; ++i) {
        if (ptr[i])
            out << QString::fromUtf8(ptr[i]);
    }
    return out;
}
}  // namespace

QString KeyInfo::label() const
{
    QString name = product.trimmed();
    if (name.isEmpty())
        name = manufacturer.trimmed();
    if (name.isEmpty())
        name = QStringLiteral("FIDO device");
    return QStringLiteral("%1  (%2:%3)")
        .arg(name)
        .arg(vendorId, 4, 16, QLatin1Char('0'))
        .arg(productId, 4, 16, QLatin1Char('0'));
}

namespace Fido
{
QString coseName(int cose)
{
    switch (cose) {
    case -7:    return QStringLiteral("ES256");
    case -8:    return QStringLiteral("EdDSA");
    case -35:   return QStringLiteral("ES384");
    case -36:   return QStringLiteral("ES512");
    case -37:   return QStringLiteral("PS256");
    case -257:  return QStringLiteral("RS256");
    default:    return QStringLiteral("COSE %1").arg(cose);
    }
}

// Open a device by path. On success returns the handle (caller closes+frees);
// on failure returns nullptr and fills `err`.
namespace
{
fido_dev_t *openDev(const QString &path, QString &err)
{
    fido_dev_t *dev = fido_dev_new();
    if (!dev) {
        err = QStringLiteral("Could not allocate a device handle.");
        return nullptr;
    }
    const QByteArray p = path.toUtf8();
    if (fido_dev_open(dev, p.constData()) != FIDO_OK) {
        err = QStringLiteral("Could not open the device (is another program using it, or do you "
                             "lack permission?).");
        fido_dev_free(&dev);
        return nullptr;
    }
    return dev;
}
}  // namespace

bool available()
{
    fido_init(0);
    return true;  // fido_init has no failure mode we can surface; lib linked => usable
}

QList<KeyInfo> enumerate()
{
    fido_init(0);
    QList<KeyInfo> out;

    fido_dev_info_t *list = fido_dev_info_new(kMaxDevices);
    if (!list)
        return out;

    size_t found = 0;
    if (fido_dev_info_manifest(list, kMaxDevices, &found) == FIDO_OK) {
        for (size_t i = 0; i < found; ++i) {
            const fido_dev_info_t *di = fido_dev_info_ptr(list, i);
            if (!di)
                continue;
            KeyInfo k;
            if (const char *p = fido_dev_info_path(di))
                k.path = QString::fromUtf8(p);
            if (const char *m = fido_dev_info_manufacturer_string(di))
                k.manufacturer = QString::fromUtf8(m);
            if (const char *pr = fido_dev_info_product_string(di))
                k.product = QString::fromUtf8(pr);
            k.vendorId = static_cast<quint16>(fido_dev_info_vendor(di));
            k.productId = static_cast<quint16>(fido_dev_info_product(di));
            out.append(k);
        }
    }

    fido_dev_info_free(&list, kMaxDevices);
    return out;
}

KeyDetails query(const QString &path)
{
    KeyDetails d;
    d.path = path;
    fido_init(0);

    fido_dev_t *dev = fido_dev_new();
    if (!dev) {
        d.error = QStringLiteral("Could not allocate device handle.");
        return d;
    }

    const QByteArray p = path.toUtf8();
    if (fido_dev_open(dev, p.constData()) != FIDO_OK) {
        d.error = QStringLiteral("Could not open the device (is another program using it, "
                                 "or do you lack permission?).");
        fido_dev_free(&dev);
        return d;
    }

    d.isFido2 = fido_dev_is_fido2(dev);
    d.hasPin = fido_dev_has_pin(dev);

    if (!d.isFido2) {
        // U2F-only key: no authenticatorGetInfo. Report what we know.
        d.ok = true;
        d.versions << QStringLiteral("U2F_V2");
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return d;
    }

    fido_cbor_info_t *ci = fido_cbor_info_new();
    if (!ci) {
        d.error = QStringLiteral("Could not allocate info buffer.");
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return d;
    }

    if (fido_dev_get_cbor_info(dev, ci) != FIDO_OK) {
        d.error = QStringLiteral("The device rejected the info request.");
        fido_cbor_info_free(&ci);
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return d;
    }

    d.aaguid = formatAaguid(fido_cbor_info_aaguid_ptr(ci), fido_cbor_info_aaguid_len(ci));
    d.firmware = formatFirmware(fido_cbor_info_fwversion(ci));

    d.versions = strArray(fido_cbor_info_versions_ptr(ci), fido_cbor_info_versions_len(ci));
    d.extensions = strArray(fido_cbor_info_extensions_ptr(ci), fido_cbor_info_extensions_len(ci));
    d.transports = strArray(fido_cbor_info_transports_ptr(ci), fido_cbor_info_transports_len(ci));

    for (size_t i = 0; i < fido_cbor_info_algorithm_count(ci); ++i)
        d.algorithms << coseName(fido_cbor_info_algorithm_cose(ci, i));

    if (const uint8_t *pp = fido_cbor_info_protocols_ptr(ci)) {
        const size_t n = fido_cbor_info_protocols_len(ci);
        for (size_t i = 0; i < n; ++i)
            d.pinProtocols << static_cast<int>(pp[i]);
    }

    {
        char *const *names = fido_cbor_info_options_name_ptr(ci);
        const bool *values = fido_cbor_info_options_value_ptr(ci);
        const size_t n = fido_cbor_info_options_len(ci);
        for (size_t i = 0; i < n && names && values; ++i) {
            if (names[i])
                d.options.append({QString::fromUtf8(names[i]), values[i]});
        }
    }

    d.maxMsgSize = static_cast<int>(fido_cbor_info_maxmsgsiz(ci));
    d.maxCredIdLen = static_cast<int>(fido_cbor_info_maxcredidlen(ci));
    d.maxCredCount = static_cast<int>(fido_cbor_info_maxcredcntlst(ci));
    d.minPinLen = static_cast<int>(fido_cbor_info_minpinlen(ci));

    // Remaining PIN attempts — only meaningful once a PIN exists.
    if (d.hasPin) {
        int retries = 0;
        if (fido_dev_get_retry_count(dev, &retries) == FIDO_OK)
            d.pinRetries = retries;
    }

    d.ok = true;
    fido_cbor_info_free(&ci);
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return d;
}

OpResult setPin(const QString &path, const QString &oldPin, const QString &newPin)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    QByteArray np = newPin.toUtf8();
    QByteArray op = oldPin.toUtf8();
    const char *oldArg = oldPin.isEmpty() ? nullptr : op.constData();

    const int code = fido_dev_set_pin(dev, np.constData(), oldArg);
    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok) {
        r.error = friendlyError(code);
        if (code == FIDO_ERR_PIN_INVALID) {
            int retries = 0;
            if (fido_dev_get_retry_count(dev, &retries) == FIDO_OK)
                r.pinRetries = retries;
        }
    }

    np.fill('\0');  // best-effort scrub of the copies we made
    op.fill('\0');
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}

CredentialList listCredentials(const QString &path, const QString &pin)
{
    CredentialList out;
    fido_init(0);
    fido_dev_t *dev = openDev(path, out.error);
    if (!dev)
        return out;

    QByteArray p = pin.toUtf8();

    // Metadata (used/remaining) is best-effort — some keys omit it.
    if (fido_credman_metadata_t *md = fido_credman_metadata_new()) {
        if (fido_credman_get_dev_metadata(dev, md, p.constData()) == FIDO_OK) {
            out.existing = static_cast<int>(fido_credman_rk_existing(md));
            out.remaining = static_cast<int>(fido_credman_rk_remaining(md));
        }
        fido_credman_metadata_free(&md);
    }

    fido_credman_rp_t *rp = fido_credman_rp_new();
    if (!rp) {
        out.error = QStringLiteral("Could not allocate a relying-party buffer.");
        p.fill('\0');
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return out;
    }

    const int code = fido_credman_get_dev_rp(dev, rp, p.constData());
    if (code != FIDO_OK) {
        out.code = code;
        out.error = friendlyError(code);
        fido_credman_rp_free(&rp);
        p.fill('\0');
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return out;
    }

    const size_t nrp = fido_credman_rp_count(rp);
    for (size_t i = 0; i < nrp; ++i) {
        const char *rpId = fido_credman_rp_id(rp, i);
        const char *rpName = fido_credman_rp_name(rp, i);
        if (!rpId)
            continue;

        fido_credman_rk_t *rk = fido_credman_rk_new();
        if (rk && fido_credman_get_dev_rk(dev, rpId, rk, p.constData()) == FIDO_OK) {
            const size_t nrk = fido_credman_rk_count(rk);
            for (size_t j = 0; j < nrk; ++j) {
                const fido_cred_t *cred = fido_credman_rk(rk, j);
                if (!cred)
                    continue;
                Credential c;
                c.rpId = QString::fromUtf8(rpId);
                c.rpName = rpName ? QString::fromUtf8(rpName) : QString();
                if (const char *un = fido_cred_user_name(cred))
                    c.userName = QString::fromUtf8(un);
                if (const char *dn = fido_cred_display_name(cred))
                    c.userDisplayName = QString::fromUtf8(dn);
                if (const unsigned char *up = fido_cred_user_id_ptr(cred))
                    c.userId = QByteArray(reinterpret_cast<const char *>(up),
                                          static_cast<int>(fido_cred_user_id_len(cred)));
                if (const unsigned char *ip = fido_cred_id_ptr(cred))
                    c.credId = QByteArray(reinterpret_cast<const char *>(ip),
                                          static_cast<int>(fido_cred_id_len(cred)));
                c.coseType = fido_cred_type(cred);
                c.prot = fido_cred_prot(cred);
                out.creds.append(c);
            }
        }
        fido_credman_rk_free(&rk);
    }

    fido_credman_rp_free(&rp);
    out.ok = true;
    p.fill('\0');
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return out;
}

OpResult deleteCredential(const QString &path, const QString &pin, const QByteArray &credId)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    QByteArray p = pin.toUtf8();
    const int code = fido_credman_del_dev_rk(
        dev, reinterpret_cast<const unsigned char *>(credId.constData()),
        static_cast<size_t>(credId.size()), p.constData());
    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok)
        r.error = friendlyError(code);

    p.fill('\0');
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}

OpResult renameCredential(const QString &path, const QString &pin, const QString &rpId,
                          const QByteArray &credId, const QByteArray &userId,
                          const QString &newName, const QString &newDisplayName)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    fido_cred_t *cred = fido_cred_new();
    if (!cred) {
        r.error = QStringLiteral("Could not allocate a credential buffer.");
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return r;
    }

    const QByteArray rp = rpId.toUtf8();
    const QByteArray nm = newName.toUtf8();
    const QByteArray dn = newDisplayName.toUtf8();
    fido_cred_set_id(cred, reinterpret_cast<const unsigned char *>(credId.constData()),
                     static_cast<size_t>(credId.size()));
    fido_cred_set_rp(cred, rp.constData(), nullptr);
    fido_cred_set_user(cred, reinterpret_cast<const unsigned char *>(userId.constData()),
                       static_cast<size_t>(userId.size()),
                       newName.isEmpty() ? nullptr : nm.constData(),
                       newDisplayName.isEmpty() ? nullptr : dn.constData(), nullptr);

    QByteArray p = pin.toUtf8();
    const int code = fido_credman_set_dev_rk(dev, cred, pin.isEmpty() ? nullptr : p.constData());
    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok)
        r.error = friendlyError(code);

    p.fill('\0');
    fido_cred_free(&cred);
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}

OpResult resetDevice(const QString &path)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    const int code = fido_dev_reset(dev);  // blocks for a touch; wipes the key
    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok)
        r.error = friendlyError(code);

    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}

OpResult testKey(const QString &path, const QString &pin)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    fido_cred_t *cred = fido_cred_new();
    if (!cred) {
        r.error = QStringLiteral("Could not allocate a credential buffer.");
        fido_dev_close(dev);
        fido_dev_free(&dev);
        return r;
    }

    // Throwaway inputs. rk=FALSE means the credential is returned but NOT stored
    // on the key, so the test leaves no trace.
    static const unsigned char cdh[32] = {0};      // client-data hash
    static const unsigned char uid[16] = {0};      // user handle
    fido_cred_set_type(cred, COSE_ES256);
    fido_cred_set_clientdata_hash(cred, cdh, sizeof(cdh));
    fido_cred_set_rp(cred, "kcm-fido-keys.test", "KCM FIDO Keys Self-Test");
    fido_cred_set_user(cred, uid, sizeof(uid), "self-test", "Self Test", nullptr);
    fido_cred_set_rk(cred, FIDO_OPT_FALSE);

    QByteArray p = pin.toUtf8();
    const char *pinArg = pin.isEmpty() ? nullptr : p.constData();
    const int code = fido_dev_make_cred(dev, cred, pinArg);
    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok) {
        r.error = friendlyError(code);
        if (code == FIDO_ERR_PIN_INVALID) {
            int retries = 0;
            if (fido_dev_get_retry_count(dev, &retries) == FIDO_OK)
                r.pinRetries = retries;
        }
    }

    p.fill('\0');
    fido_cred_free(&cred);
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}

OpResult applyPolicy(const QString &path, const QString &pin, const PolicyRequest &req)
{
    OpResult r;
    fido_init(0);
    fido_dev_t *dev = openDev(path, r.error);
    if (!dev)
        return r;

    QByteArray p = pin.toUtf8();
    const char *pinArg = pin.isEmpty() ? nullptr : p.constData();
    int code = FIDO_OK;

    // Apply each requested change in turn; stop at the first failure. Force PIN
    // change goes last so the current PIN authorises the earlier changes.
    if (code == FIDO_OK && req.setMinPin)
        code = fido_dev_set_pin_minlen(dev, static_cast<size_t>(req.minPinLen), pinArg);
    if (code == FIDO_OK && req.toggleAlwaysUv)
        code = fido_dev_toggle_always_uv(dev, pinArg);
    if (code == FIDO_OK && req.enableEntAttest)
        code = fido_dev_enable_entattest(dev, pinArg);
    if (code == FIDO_OK && req.forcePinChange)
        code = fido_dev_force_pin_change(dev, pinArg);

    r.code = code;
    r.ok = (code == FIDO_OK);
    if (!r.ok)
        r.error = friendlyError(code);

    p.fill('\0');
    fido_dev_close(dev);
    fido_dev_free(&dev);
    return r;
}
}  // namespace Fido
