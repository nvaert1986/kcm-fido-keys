#include "aaguid.h"

#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

namespace
{
struct Db {
    bool loaded = false;
    QString path;
    QHash<QString, QString> names;  // lowercase AAGUID (with dashes) -> model name
};

// Locate the user-provided data file (never shipped with the app).
QString findDataFile()
{
    const QString env = qEnvironmentVariable("KCM_FIDO_KEYS_AAGUIDS");
    if (!env.isEmpty() && QFile::exists(env))
        return env;
    return QStandardPaths::locate(QStandardPaths::GenericDataLocation,
                                  QStringLiteral("kcm_fido_keys/aaguids.json"));
}

const Db &db()
{
    static Db cache = [] {
        Db d;
        const QString path = findDataFile();
        if (path.isEmpty())
            return d;
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly))
            return d;
        const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
        if (!doc.isObject())
            return d;
        const QJsonObject obj = doc.object();
        for (auto it = obj.begin(); it != obj.end(); ++it) {
            const QString name = it.value().toObject().value(QStringLiteral("name")).toString();
            if (!name.isEmpty())
                d.names.insert(it.key().toLower(), name);
        }
        d.loaded = !d.names.isEmpty();
        d.path = path;
        return d;
    }();
    return cache;
}
}  // namespace

namespace Aaguid
{
bool available()
{
    return db().loaded;
}

QString sourcePath()
{
    return db().path;
}

QString name(const QString &aaguid)
{
    return db().names.value(aaguid.toLower());
}
}  // namespace Aaguid
