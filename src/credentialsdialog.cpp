#include "credentialsdialog.h"

#include <KLocalizedString>

#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QVBoxLayout>
#include <QtConcurrent>

namespace
{
// A short, readable fingerprint of a credential id (first 8 bytes, hex).
QString shortId(const QByteArray &id)
{
    const QByteArray head = id.left(8).toHex();
    return id.size() > 8 ? QString::fromLatin1(head) + QStringLiteral("…")
                         : QString::fromLatin1(head);
}
}  // namespace

CredentialsDialog::CredentialsDialog(const QString &devPath, const QString &deviceLabel,
                                     bool canRename, QWidget *parent)
    : QDialog(parent)
    , m_path(devPath)
    , m_canRename(canRename)
{
    setWindowTitle(i18n("Manage Credentials — %1", deviceLabel));
    setMinimumWidth(460);
    auto *root = new QVBoxLayout(this);

    m_status = new QLabel;
    m_status->setWordWrap(true);
    root->addWidget(m_status);

    // --- PIN entry (shown first) ---
    m_pinRow = new QWidget;
    auto *pinLayout = new QHBoxLayout(m_pinRow);
    pinLayout->setContentsMargins(0, 0, 0, 0);
    pinLayout->addWidget(new QLabel(i18n("PIN:")));
    m_pinEdit = new QLineEdit;
    m_pinEdit->setEchoMode(QLineEdit::Password);
    m_pinEdit->setPlaceholderText(i18n("Enter the key's PIN"));
    pinLayout->addWidget(m_pinEdit, 1);
    m_unlockBtn = new QPushButton(i18n("Unlock"));
    m_unlockBtn->setDefault(true);
    pinLayout->addWidget(m_unlockBtn);
    root->addWidget(m_pinRow);

    // --- Summary + credential list (shown after unlock) ---
    m_summary = new QLabel;
    m_summary->setVisible(false);
    root->addWidget(m_summary);

    m_scroll = new QScrollArea;
    m_scroll->setWidgetResizable(true);
    m_scroll->setVisible(false);
    m_listContainer = new QWidget;
    m_listLayout = new QVBoxLayout(m_listContainer);
    m_listLayout->setContentsMargins(0, 0, 0, 0);
    m_listLayout->addStretch(1);
    m_scroll->setWidget(m_listContainer);
    root->addWidget(m_scroll, 1);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    m_closeBtn = buttons->button(QDialogButtonBox::Close);
    root->addWidget(buttons);

    connect(m_unlockBtn, &QPushButton::clicked, this, &CredentialsDialog::unlock);
    connect(m_pinEdit, &QLineEdit::returnPressed, this, &CredentialsDialog::unlock);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    m_status->setText(i18n("Enter the PIN to view the credentials stored on this key."));
    m_pinEdit->setFocus();
}

void CredentialsDialog::revealList()
{
    m_summary->setVisible(true);
    m_scroll->setVisible(true);
    m_pinRow->setVisible(false);
}

CredentialsDialog::~CredentialsDialog()
{
    m_pin.fill(QChar(0));  // best-effort scrub
}

void CredentialsDialog::setBusy(bool busy, const QString &message)
{
    m_busy = busy;
    if (!message.isEmpty())
        m_status->setText(message);
    m_pinEdit->setEnabled(!busy);
    m_unlockBtn->setEnabled(!busy);
    m_closeBtn->setEnabled(!busy);
    m_listContainer->setEnabled(!busy);
}

void CredentialsDialog::unlock()
{
    if (m_busy)
        return;
    const QString pin = m_pinEdit->text();
    if (pin.isEmpty()) {
        m_status->setText(i18n("Please enter the PIN."));
        return;
    }

    setBusy(true, i18n("Reading credentials… touch the key if it blinks."));
    const QString path = m_path;
    auto *watcher = new QFutureWatcher<CredentialList>(this);
    connect(watcher, &QFutureWatcher<CredentialList>::finished, this, [this, watcher, pin] {
        watcher->deleteLater();
        const CredentialList list = watcher->result();
        setBusy(false);
        if (!list.ok) {
            m_pinEdit->clear();
            m_pinEdit->setFocus();
            m_status->setText(list.error);
            return;
        }
        m_pin = pin;  // keep for subsequent deletes
        m_pinEdit->clear();
        revealList();
        populate(list);
    });
    watcher->setFuture(QtConcurrent::run([path, pin] { return Fido::listCredentials(path, pin); }));
}

void CredentialsDialog::populate(const CredentialList &list)
{
    // Clear existing rows (keep the trailing stretch).
    while (m_listLayout->count() > 1) {
        QLayoutItem *item = m_listLayout->takeAt(0);
        if (QWidget *w = item->widget())
            w->deleteLater();
        delete item;
    }

    QString summary;
    if (list.existing >= 0 && list.remaining >= 0)
        summary = i18n("%1 credential(s) stored, %2 slot(s) free.", list.existing, list.remaining);
    else
        summary = i18n("%1 credential(s) stored.", list.creds.size());
    m_summary->setText(summary);
    m_status->clear();

    if (list.creds.isEmpty()) {
        auto *empty = new QLabel(i18n("No resident credentials are stored on this key."));
        empty->setWordWrap(true);
        m_listLayout->insertWidget(0, empty);
        return;
    }

    int idx = 0;
    for (const Credential &c : list.creds) {
        auto *row = new QFrame;
        row->setFrameShape(QFrame::StyledPanel);
        auto *h = new QHBoxLayout(row);

        QString who = c.userName;
        if (!c.userDisplayName.isEmpty() && c.userDisplayName != c.userName)
            who += who.isEmpty() ? c.userDisplayName
                                 : QStringLiteral(" (%1)").arg(c.userDisplayName);
        if (who.isEmpty())
            who = i18n("(no user name)");

        const QString rp = c.rpName.isEmpty() ? c.rpId
                                              : QStringLiteral("%1 (%2)").arg(c.rpName, c.rpId);
        auto *text = new QLabel(i18n("<b>%1</b><br>%2<br><small>%3 · id %4</small>",
                                     rp.toHtmlEscaped(), who.toHtmlEscaped(),
                                     Fido::coseName(c.coseType), shortId(c.credId)));
        text->setTextInteractionFlags(Qt::TextSelectableByMouse);
        h->addWidget(text, 1);

        const Credential captured = c;

        auto *rename = new QPushButton(i18n("Rename"));
        rename->setIcon(QIcon::fromTheme(QStringLiteral("edit-rename")));
        rename->setEnabled(m_canRename);
        if (!m_canRename)
            rename->setToolTip(i18n("This key does not support renaming credentials "
                                    "(requires full CTAP 2.1 credential management)."));
        connect(rename, &QPushButton::clicked, this, [this, captured] { requestRename(captured); });
        h->addWidget(rename, 0, Qt::AlignTop);

        auto *del = new QPushButton(i18n("Delete"));
        del->setIcon(QIcon::fromTheme(QStringLiteral("edit-delete")));
        connect(del, &QPushButton::clicked, this, [this, captured] { requestDelete(captured); });
        h->addWidget(del, 0, Qt::AlignTop);

        m_listLayout->insertWidget(idx++, row);
    }
}

void CredentialsDialog::requestDelete(const Credential &cred)
{
    if (m_busy)
        return;

    const QString who = cred.userName.isEmpty() ? cred.rpId
                                                : QStringLiteral("%1 @ %2").arg(cred.userName, cred.rpId);
    const auto reply = QMessageBox::warning(
        this, i18n("Delete credential"),
        i18n("Permanently delete the credential for <b>%1</b>?<br><br>"
             "Any service relying on it will no longer accept this key until you register again.",
             who.toHtmlEscaped()),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (reply != QMessageBox::Yes)
        return;

    setBusy(true, i18n("Deleting… touch the key if it blinks."));
    const QString path = m_path;
    const QString pin = m_pin;
    const QByteArray credId = cred.credId;
    auto *watcher = new QFutureWatcher<OpResult>(this);
    connect(watcher, &QFutureWatcher<OpResult>::finished, this, [this, watcher] {
        watcher->deleteLater();
        const OpResult r = watcher->result();
        if (!r.ok) {
            setBusy(false);
            m_status->setText(r.error);
            return;
        }
        runList(i18n("Credential deleted."));  // refresh (also updates free slots)
    });
    watcher->setFuture(
        QtConcurrent::run([path, pin, credId] { return Fido::deleteCredential(path, pin, credId); }));
}

void CredentialsDialog::requestRename(const Credential &cred)
{
    if (m_busy || !m_canRename)
        return;

    QDialog dlg(this);
    dlg.setWindowTitle(i18n("Rename credential"));
    dlg.setMinimumWidth(360);
    auto *lay = new QVBoxLayout(&dlg);

    auto *intro = new QLabel(i18n("Change the stored labels for the credential on <b>%1</b>. "
                                  "This does not affect which service the credential is for.",
                                  cred.rpId.toHtmlEscaped()));
    intro->setWordWrap(true);
    lay->addWidget(intro);

    auto *form = new QFormLayout;
    auto *nameEdit = new QLineEdit(cred.userName);
    auto *displayEdit = new QLineEdit(cred.userDisplayName);
    form->addRow(i18n("User name:"), nameEdit);
    form->addRow(i18n("Display name:"), displayEdit);
    lay->addLayout(form);

    auto *status = new QLabel;
    status->setWordWrap(true);
    lay->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(i18n("Rename"));
    lay->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&] {
        const QString name = nameEdit->text();
        const QString display = displayEdit->text();
        if (name == cred.userName && display == cred.userDisplayName) {
            status->setText(i18n("Nothing changed."));
            return;
        }
        buttons->setEnabled(false);
        form->setEnabled(false);
        status->setText(i18n("Applying… touch the key if it blinks."));

        const QString path = m_path;
        const QString pin = m_pin;
        const QString rpId = cred.rpId;
        const QByteArray credId = cred.credId;
        const QByteArray userId = cred.userId;
        auto *watcher = new QFutureWatcher<OpResult>(&dlg);
        connect(watcher, &QFutureWatcher<OpResult>::finished, &dlg, [&dlg, watcher, buttons, form, status] {
            watcher->deleteLater();
            const OpResult r = watcher->result();
            if (r.ok) {
                dlg.accept();
                return;
            }
            buttons->setEnabled(true);
            form->setEnabled(true);
            status->setText(r.error);
        });
        watcher->setFuture(QtConcurrent::run([path, pin, rpId, credId, userId, name, display] {
            return Fido::renameCredential(path, pin, rpId, credId, userId, name, display);
        }));
    });

    if (dlg.exec() == QDialog::Accepted)
        runList(i18n("Credential renamed."));
}

void CredentialsDialog::runList(const QString &okMessage)
{
    setBusy(true, i18n("Refreshing…"));
    const QString path = m_path;
    const QString pin = m_pin;
    auto *watcher = new QFutureWatcher<CredentialList>(this);
    connect(watcher, &QFutureWatcher<CredentialList>::finished, this, [this, watcher, okMessage] {
        watcher->deleteLater();
        const CredentialList list = watcher->result();
        setBusy(false);
        if (!list.ok) {
            m_status->setText(list.error);
            return;
        }
        populate(list);
        m_status->setText(okMessage);
    });
    watcher->setFuture(QtConcurrent::run([path, pin] { return Fido::listCredentials(path, pin); }));
}
