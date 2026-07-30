#include "fidokeyskcm.h"
#include "aaguid.h"
#include "credentialsdialog.h"
#include "usbhotplug.h"

#include <KLocalizedString>
#include <KPluginFactory>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QProgressBar>
#include <QSpinBox>
#include <QVBoxLayout>
#include <QWidget>
#include <QtConcurrent>

#include <utility>  // std::as_const

K_PLUGIN_CLASS_WITH_JSON(FidoKeysKcm, "metadata.json")

namespace
{
// A USB-security-key-looking icon. Breeze has no dedicated FIDO/YubiKey icon,
// so use the USB pendrive glyph (a physical USB stick, like a YubiKey) and fall
// back through other removable-USB icons. No shield/chip icons — they misread.
QIcon securityKeyIcon()
{
    for (const auto *name : {"drive-removable-media-usb-pendrive",
                             "media-flash-memory-stick",
                             "drive-removable-media-usb",
                             "usb-creator-kde"}) {
        if (QIcon::hasThemeIcon(QLatin1String(name)))
            return QIcon::fromTheme(QLatin1String(name));
    }
    return QIcon::fromTheme(QStringLiteral("drive-removable-media-usb"));
}

// A form with a stable two-column layout: right-aligned labels top-aligned to
// their value, values that grow and wrap. Keeps every row lined up even when a
// value spans multiple lines.
QFormLayout *makeForm()
{
    auto *form = new QFormLayout;
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignTop);
    form->setRowWrapPolicy(QFormLayout::DontWrapRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setContentsMargins(0, 0, 0, 0);
    return form;
}

// Friendly names for the CTAP option flags we know about; unknown flags fall
// back to their raw CTAP identifier.
QString optionLabel(const QString &raw)
{
    static const QHash<QString, QString> kNames = {
        {QStringLiteral("plat"), QStringLiteral("Platform device")},
        {QStringLiteral("rk"), QStringLiteral("Resident keys")},
        {QStringLiteral("clientPin"), QStringLiteral("Client PIN")},
        {QStringLiteral("up"), QStringLiteral("User presence")},
        {QStringLiteral("uv"), QStringLiteral("User verification")},
        {QStringLiteral("bioEnroll"), QStringLiteral("Biometric enrollment")},
        {QStringLiteral("credMgmt"), QStringLiteral("Credential management")},
        {QStringLiteral("largeBlobs"), QStringLiteral("Large blobs")},
        {QStringLiteral("pinUvAuthToken"), QStringLiteral("PIN/UV auth token")},
        {QStringLiteral("setMinPINLength"), QStringLiteral("Set minimum PIN length")},
        {QStringLiteral("makeCredUvNotRqd"), QStringLiteral("MakeCredential without UV")},
        {QStringLiteral("alwaysUv"), QStringLiteral("Always require UV")},
        {QStringLiteral("authnrCfg"), QStringLiteral("Authenticator config")},
        {QStringLiteral("ep"), QStringLiteral("Enterprise attestation")},
    };
    return kNames.value(raw, raw);
}

// Is a CTAP option advertised at all (regardless of true/false)?
bool hasOption(const KeyDetails &d, const QString &name)
{
    for (const auto &o : d.options)
        if (o.first == name)
            return true;
    return false;
}

// Value of a CTAP option, or `def` if the key does not advertise it.
bool optionValue(const KeyDetails &d, const QString &name, bool def = false)
{
    for (const auto &o : d.options)
        if (o.first == name)
            return o.second;
    return def;
}
}  // namespace

FidoKeysKcm::FidoKeysKcm(QObject *parent, const KPluginMetaData &data)
    : KCModule(parent, data)
{
    m_ui = widget();
    auto *root = new QVBoxLayout(widget());

    // --- Top: selector + Rescan (mirrors the monitor OSD module) ---
    auto *selRow = new QHBoxLayout;
    selRow->addWidget(new QLabel(i18n("Security key:")));
    m_selector = new QComboBox;
    selRow->addWidget(m_selector, 1);
    m_rescanBtn = new QPushButton(i18n("Rescan"));
    selRow->addWidget(m_rescanBtn);
    root->addLayout(selRow);

    // --- Centered USB security-key icon ---
    m_icon = new QLabel;
    m_icon->setAlignment(Qt::AlignCenter);
    m_icon->setPixmap(securityKeyIcon().pixmap(96, 96));
    root->addWidget(m_icon, 0, Qt::AlignHCenter);

    // --- One details section holding both sub-sections ---
    m_detailsGroup = new QGroupBox;
    auto *details = new QVBoxLayout(m_detailsGroup);

    auto *infoHeader = new QLabel(i18n("Device Info"));
    infoHeader->setStyleSheet(QStringLiteral("font-weight: bold;"));
    details->addWidget(infoHeader);
    m_infoForm = makeForm();
    details->addLayout(m_infoForm);

    details->addSpacing(12);

    auto *capsHeader = new QLabel(i18n("Capabilities"));
    capsHeader->setStyleSheet(QStringLiteral("font-weight: bold;"));
    details->addWidget(capsHeader);
    m_capsForm = makeForm();
    details->addLayout(m_capsForm);

    root->addWidget(m_detailsGroup);

    // --- Action buttons ---
    m_actions = new QWidget;
    auto *actions = new QHBoxLayout(m_actions);
    actions->setContentsMargins(0, 0, 0, 0);
    m_pinBtn = new QPushButton(i18n("Set PIN…"));
    m_credBtn = new QPushButton(i18n("Manage Credentials…"));
    m_policyBtn = new QPushButton(i18n("Security Policy…"));
    m_testBtn = new QPushButton(i18n("Test Key…"));
    m_testBtn->setIcon(QIcon::fromTheme(QStringLiteral("dialog-ok")));
    m_resetBtn = new QPushButton(i18n("Reset…"));
    m_resetBtn->setIcon(QIcon::fromTheme(QStringLiteral("dialog-warning")));
    actions->addWidget(m_pinBtn);
    actions->addWidget(m_credBtn);
    actions->addWidget(m_policyBtn);
    actions->addWidget(m_testBtn);
    actions->addStretch(1);
    actions->addWidget(m_resetBtn);
    m_actions->setVisible(false);
    root->addWidget(m_actions);

    connect(m_pinBtn, &QPushButton::clicked, this, &FidoKeysKcm::openPinDialog);
    connect(m_credBtn, &QPushButton::clicked, this, &FidoKeysKcm::openCredentialsDialog);
    connect(m_policyBtn, &QPushButton::clicked, this, &FidoKeysKcm::openPolicyDialog);
    connect(m_testBtn, &QPushButton::clicked, this, &FidoKeysKcm::openTestDialog);
    connect(m_resetBtn, &QPushButton::clicked, this, &FidoKeysKcm::openResetDialog);

    m_progress = new QProgressBar;
    m_progress->setVisible(false);
    root->addWidget(m_progress);

    m_status = new QLabel;
    m_status->setWordWrap(true);
    root->addWidget(m_status);
    root->addStretch(1);

    connect(m_selector, &QComboBox::currentIndexChanged, this, &FidoKeysKcm::showKey);
    connect(m_rescanBtn, &QPushButton::clicked, this, &FidoKeysKcm::rescan);

    // Auto-refresh the key list when a key is plugged in or removed.
    m_hotplug = new UsbHotplug(this);
    connect(m_hotplug, &UsbHotplug::changed, this, &FidoKeysKcm::onHotplug);

    rescan();
}

void FidoKeysKcm::onHotplug()
{
    // Don't yank the list out from under a modal dialog or an in-flight op.
    if (m_busy || QApplication::activeModalWidget())
        return;
    rescan();  // rescan() preserves the current selection by device path
}

FidoKeysKcm::~FidoKeysKcm() = default;

void FidoKeysKcm::clearForm(QFormLayout *form)
{
    while (form->rowCount() > 0)
        form->removeRow(0);
}

void FidoKeysKcm::setBusy(bool busy, const QString &message)
{
    m_busy = busy;
    m_progress->setVisible(busy);
    if (busy)
        m_progress->setRange(0, 0);  // indeterminate — FIDO I/O has no natural progress
    if (!message.isEmpty())
        m_status->setText(message);
    else if (!busy)
        m_status->clear();

    m_selector->setEnabled(!busy);
    m_rescanBtn->setEnabled(!busy);
}

void FidoKeysKcm::rescan()
{
    setBusy(true, i18n("Scanning for security keys…"));
    auto *watcher = new QFutureWatcher<QList<KeyInfo>>(this);
    connect(watcher, &QFutureWatcher<QList<KeyInfo>>::finished, this, [this, watcher] {
        watcher->deleteLater();
        if (!m_ui)  // our widgets were destroyed while scanning
            return;
        const QString prevPath = currentPath();  // preserve selection across refresh
        const bool hadKeys = !m_keys.isEmpty();
        m_keys = watcher->result();

        int targetIndex = 0;
        bool prevStillPresent = false;
        m_selector->blockSignals(true);
        m_selector->clear();
        for (int i = 0; i < m_keys.size(); ++i) {
            m_selector->addItem(m_keys.at(i).label());
            if (!prevPath.isEmpty() && m_keys.at(i).path == prevPath) {
                targetIndex = i;
                prevStillPresent = true;
            }
        }
        m_selector->setCurrentIndex(m_keys.isEmpty() ? -1 : targetIndex);
        m_selector->blockSignals(false);

        setBusy(false);
        if (m_keys.isEmpty()) {
            clearForm(m_infoForm);
            clearForm(m_capsForm);
            m_current = KeyDetails();
            m_icon->setPixmap(securityKeyIcon().pixmap(96, 96));
            m_detailsGroup->setVisible(false);
            m_actions->setVisible(false);
            m_status->setText(i18n("No security key detected. Plug in a FIDO2/U2F key and press "
                                   "Rescan. (If a key is connected but not listed, you may lack "
                                   "permission to access it — check the libfido2 udev rules.)"));
        } else {
            m_status->clear();
            m_detailsGroup->setVisible(true);
            // Re-query only when we must show a different key: first load, or the
            // previously shown key is gone. If it's still present (e.g. a second
            // key was just plugged in), leave the current details untouched.
            if (!hadKeys || !prevStillPresent)
                showKey(targetIndex);
        }
    });
    watcher->setFuture(QtConcurrent::run([] { return Fido::enumerate(); }));
}

void FidoKeysKcm::showKey(int index)
{
    clearForm(m_infoForm);
    clearForm(m_capsForm);
    if (index < 0 || index >= m_keys.size())
        return;

    // Identity (product / manufacturer / USB id) is only known from the
    // enumeration manifest, not from an opened device — carry it across.
    const KeyInfo info = m_keys.at(index);
    const QString path = info.path;
    const int gen = ++m_queryGen;
    setBusy(true, i18n("Reading device information…"));

    auto *watcher = new QFutureWatcher<KeyDetails>(this);
    connect(watcher, &QFutureWatcher<KeyDetails>::finished, this, [this, watcher, gen, info] {
        watcher->deleteLater();
        if (!m_ui)  // widgets gone
            return;
        if (gen != m_queryGen)  // a newer query superseded this one
            return;
        KeyDetails d = watcher->result();
        d.product = info.product;
        d.manufacturer = info.manufacturer;
        d.vendorId = info.vendorId;
        d.productId = info.productId;
        setBusy(false);
        if (!d.ok) {
            m_status->setText(d.error);
            return;
        }
        populate(d);
    });
    watcher->setFuture(QtConcurrent::run([path] { return Fido::query(path); }));
}

void FidoKeysKcm::populate(const KeyDetails &d)
{
    m_current = d;  // drives the action buttons
    m_actions->setVisible(true);

    auto addRow = [](QFormLayout *form, const QString &label, const QString &value) {
        auto *v = new QLabel(value.isEmpty() ? i18n("—") : value);
        v->setWordWrap(true);
        v->setTextInteractionFlags(Qt::TextSelectableByMouse);
        form->addRow(label, v);
    };
    // Capability rows shown only when the key actually advertises them, so a
    // sparse CTAP 2.0 key does not look broken with rows full of dashes.
    auto addIf = [&addRow](QFormLayout *form, const QString &label, const QString &value) {
        if (!value.isEmpty())
            addRow(form, label, value);
    };

    // --- Device Info ---
    const QString model = Aaguid::name(d.aaguid);  // "" unless the local list is installed
    if (!model.isEmpty())
        addRow(m_infoForm, i18n("Model:"), model);
    addRow(m_infoForm, i18n("Product:"), d.product);
    addRow(m_infoForm, i18n("Manufacturer:"), d.manufacturer);
    addRow(m_infoForm, i18n("USB ID:"),
           QStringLiteral("%1:%2")
               .arg(d.vendorId, 4, 16, QLatin1Char('0'))
               .arg(d.productId, 4, 16, QLatin1Char('0')));
    addRow(m_infoForm, i18n("Protocol:"),
           d.isFido2 ? i18n("FIDO2 / CTAP2") : i18n("U2F only (CTAP1)"));
    addRow(m_infoForm, i18n("AAGUID:"), d.aaguid);
    addIf(m_infoForm, i18n("Firmware:"), d.firmware);

    QString pinState = d.hasPin ? i18n("Set") : i18n("Not set");
    if (d.pinRetries >= 0)
        pinState += i18n(" (%1 attempts remaining)", d.pinRetries);
    addRow(m_infoForm, i18n("PIN:"), pinState);

    addRow(m_infoForm, i18n("Device path:"), d.path);

    // --- Capabilities ---
    if (!d.isFido2) {
        m_capsForm->addRow(new QLabel(
            i18n("This is a U2F-only key; it does not expose CTAP2 capability details.")));
        updateActions();
        return;
    }

    addIf(m_capsForm, i18n("Versions:"), d.versions.join(QStringLiteral(", ")));
    addIf(m_capsForm, i18n("Extensions:"), d.extensions.join(QStringLiteral(", ")));
    addIf(m_capsForm, i18n("Transports:"), d.transports.join(QStringLiteral(", ")));
    addIf(m_capsForm, i18n("Algorithms:"), d.algorithms.join(QStringLiteral(", ")));

    QStringList protos;
    for (int p : d.pinProtocols)
        protos << QString::number(p);
    addIf(m_capsForm, i18n("PIN protocols:"), protos.join(QStringLiteral(", ")));

    if (d.maxMsgSize > 0)
        addRow(m_capsForm, i18n("Max message size:"), i18n("%1 bytes", d.maxMsgSize));
    if (d.maxCredIdLen > 0)
        addRow(m_capsForm, i18n("Max credential ID length:"), i18n("%1 bytes", d.maxCredIdLen));
    if (d.maxCredCount > 0)
        addRow(m_capsForm, i18n("Max credentials per list:"), QString::number(d.maxCredCount));
    if (d.minPinLen > 0)
        addRow(m_capsForm, i18n("Minimum PIN length:"), QString::number(d.minPinLen));

    // Options: one wrapped, inline-flowing line — ✓ advertised-true, ✗ false.
    QStringList opts;
    for (const auto &o : d.options) {
        opts << QStringLiteral("%1 %2")  // NBSP keeps the mark with its name
                    .arg(o.second ? QStringLiteral("✓") : QStringLiteral("✗"), optionLabel(o.first));
    }
    if (!opts.isEmpty())
        addRow(m_capsForm, i18n("Options:"), opts.join(QStringLiteral("   ·   ")));
    updateActions();
}

QString FidoKeysKcm::currentPath() const
{
    const int idx = m_selector->currentIndex();
    if (idx < 0 || idx >= m_keys.size())
        return {};
    return m_keys.at(idx).path;
}

void FidoKeysKcm::updateActions()
{
    const bool fido2 = m_current.isFido2;
    const bool supportsPin = hasOption(m_current, QStringLiteral("clientPin"));
    const bool supportsCredMgmt = optionValue(m_current, QStringLiteral("credMgmt"))
        || optionValue(m_current, QStringLiteral("credentialMgmtPreview"));

    m_pinBtn->setText(m_current.hasPin ? i18n("Change PIN…") : i18n("Set PIN…"));
    m_pinBtn->setEnabled(fido2 && supportsPin);
    m_pinBtn->setToolTip(supportsPin ? QString()
                                     : i18n("This key does not support a client PIN."));

    const bool canManage = fido2 && supportsCredMgmt && m_current.hasPin;
    m_credBtn->setEnabled(canManage);
    if (!fido2 || !supportsCredMgmt)
        m_credBtn->setToolTip(i18n("This key does not support credential management."));
    else if (!m_current.hasPin)
        m_credBtn->setToolTip(i18n("Set a PIN first to manage stored credentials."));
    else
        m_credBtn->setToolTip(QString());

    m_testBtn->setEnabled(fido2);
    m_testBtn->setToolTip(fido2 ? i18n("Perform a throwaway sign-in to confirm touch (and PIN) work.")
                                : i18n("Only FIDO2 keys can be tested here."));

    const bool supportsConfig = optionValue(m_current, QStringLiteral("authnrCfg"));
    m_policyBtn->setEnabled(fido2 && supportsConfig);
    m_policyBtn->setToolTip(supportsConfig
        ? QString()
        : i18n("This key does not support CTAP 2.1 authenticator configuration."));

    m_resetBtn->setEnabled(fido2);
    m_resetBtn->setToolTip(fido2 ? QString()
                                 : i18n("Only FIDO2 keys can be reset from here."));
}

void FidoKeysKcm::openPinDialog()
{
    const QString path = currentPath();
    if (path.isEmpty())
        return;
    const bool changing = m_current.hasPin;
    const int minLen = qMax(4, m_current.minPinLen);

    QDialog dlg(widget());
    dlg.setWindowTitle(changing ? i18n("Change PIN") : i18n("Set PIN"));
    dlg.setMinimumWidth(380);
    auto *lay = new QVBoxLayout(&dlg);

    auto *form = new QFormLayout;
    QLineEdit *curEdit = nullptr;
    if (changing) {
        curEdit = new QLineEdit;
        curEdit->setEchoMode(QLineEdit::Password);
        form->addRow(i18n("Current PIN:"), curEdit);
    }
    auto *newEdit = new QLineEdit;
    newEdit->setEchoMode(QLineEdit::Password);
    auto *confirmEdit = new QLineEdit;
    confirmEdit->setEchoMode(QLineEdit::Password);
    form->addRow(i18n("New PIN:"), newEdit);
    form->addRow(i18n("Confirm new PIN:"), confirmEdit);
    lay->addLayout(form);

    auto *hint = new QLabel(i18n("The PIN must be at least %1 characters.", minLen));
    hint->setWordWrap(true);
    lay->addWidget(hint);

    auto *status = new QLabel;
    status->setWordWrap(true);
    status->setStyleSheet(QStringLiteral("color: palette(link-visited);"));
    lay->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(changing ? i18n("Change PIN") : i18n("Set PIN"));
    lay->addWidget(buttons);

    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dlg, [&] {
        const QString cur = changing ? curEdit->text() : QString();
        const QString np = newEdit->text();
        if (np != confirmEdit->text()) {
            status->setText(i18n("The new PIN entries do not match."));
            return;
        }
        if (np.size() < minLen) {
            status->setText(i18n("The new PIN is too short (minimum %1 characters).", minLen));
            return;
        }

        buttons->setEnabled(false);
        form->setEnabled(false);
        status->setText(i18n("Applying… touch the key if it blinks."));

        auto *watcher = new QFutureWatcher<OpResult>(&dlg);
        QObject::connect(watcher, &QFutureWatcher<OpResult>::finished, &dlg, [&dlg, watcher, buttons, form, status] {
            watcher->deleteLater();
            const OpResult r = watcher->result();
            if (r.ok) {
                dlg.accept();
                return;
            }
            buttons->setEnabled(true);
            form->setEnabled(true);
            QString msg = r.error;
            if (r.pinRetries >= 0)
                msg += i18n(" (%1 attempts remaining)", r.pinRetries);
            status->setText(msg);
        });
        watcher->setFuture(QtConcurrent::run([path, cur, np] { return Fido::setPin(path, cur, np); }));
    });

    if (dlg.exec() == QDialog::Accepted) {
        m_status->setText(changing ? i18n("PIN changed.") : i18n("PIN set."));
        showKey(m_selector->currentIndex());  // refresh (PIN state changed)
    }
}

void FidoKeysKcm::openCredentialsDialog()
{
    const QString path = currentPath();
    if (path.isEmpty())
        return;
    // Renaming (updateUserInformation) needs FULL CTAP 2.1 credMgmt, not the preview.
    const bool canRename = optionValue(m_current, QStringLiteral("credMgmt"));
    CredentialsDialog dlg(path, m_selector->currentText(), canRename, widget());
    dlg.exec();
    showKey(m_selector->currentIndex());  // refresh free-slot counts
}

void FidoKeysKcm::openResetDialog()
{
    const QString path = currentPath();
    if (path.isEmpty())
        return;
    const QString name = m_selector->currentText();

    QDialog dlg(widget());
    dlg.setWindowTitle(i18n("Reset Security Key"));
    dlg.setMinimumWidth(440);
    auto *lay = new QVBoxLayout(&dlg);

    auto *warn = new QLabel(i18n(
        "<b>This erases ALL credentials and the PIN on \"%1\".</b><br><br>"
        "This cannot be undone, and every service registered with this key will "
        "stop accepting it until you register again.<br><br>"
        "A reset usually only works within a few seconds of plugging the key in, "
        "and requires a touch.", name.toHtmlEscaped()));
    warn->setWordWrap(true);
    lay->addWidget(warn);

    auto *confirmForm = new QFormLayout;
    auto *confirmEdit = new QLineEdit;
    confirmEdit->setPlaceholderText(QStringLiteral("RESET"));
    confirmForm->addRow(i18n("Type RESET to confirm:"), confirmEdit);
    lay->addLayout(confirmForm);

    auto *status = new QLabel;
    status->setWordWrap(true);
    lay->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto *resetBtn = buttons->addButton(i18n("Reset"), QDialogButtonBox::DestructiveRole);
    resetBtn->setEnabled(false);
    lay->addWidget(buttons);

    QObject::connect(confirmEdit, &QLineEdit::textChanged, resetBtn,
                     [resetBtn](const QString &t) { resetBtn->setEnabled(t.trimmed() == QStringLiteral("RESET")); });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    QObject::connect(resetBtn, &QPushButton::clicked, &dlg, [&] {
        confirmEdit->setEnabled(false);
        resetBtn->setEnabled(false);
        status->setText(i18n("Touch your security key now to confirm the reset…"));

        auto *watcher = new QFutureWatcher<OpResult>(&dlg);
        QObject::connect(watcher, &QFutureWatcher<OpResult>::finished, &dlg, [&dlg, watcher, resetBtn, confirmEdit, status] {
            watcher->deleteLater();
            const OpResult r = watcher->result();
            if (r.ok) {
                dlg.accept();
                return;
            }
            confirmEdit->setEnabled(true);
            resetBtn->setEnabled(true);
            status->setText(r.error);
        });
        watcher->setFuture(QtConcurrent::run([path] { return Fido::resetDevice(path); }));
    });

    if (dlg.exec() == QDialog::Accepted) {
        m_status->setText(i18n("The key was reset. All credentials and the PIN have been erased."));
        showKey(m_selector->currentIndex());
    }
}

void FidoKeysKcm::openTestDialog()
{
    const QString path = currentPath();
    if (path.isEmpty())
        return;
    const bool needsPin = m_current.hasPin;

    QDialog dlg(widget());
    dlg.setWindowTitle(i18n("Test Security Key"));
    dlg.setMinimumWidth(400);
    auto *lay = new QVBoxLayout(&dlg);

    auto *info = new QLabel(needsPin
        ? i18n("This performs a throwaway sign-in to confirm the key works. You will be asked "
               "to enter its PIN and touch it. Nothing is stored on the key.")
        : i18n("This performs a throwaway sign-in to confirm the key works. You will be asked "
               "to touch it. Nothing is stored on the key."));
    info->setWordWrap(true);
    lay->addWidget(info);

    QLineEdit *pinEdit = nullptr;
    if (needsPin) {
        auto *form = new QFormLayout;
        pinEdit = new QLineEdit;
        pinEdit->setEchoMode(QLineEdit::Password);
        form->addRow(i18n("PIN:"), pinEdit);
        lay->addLayout(form);
    }

    auto *status = new QLabel;
    status->setWordWrap(true);
    lay->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto *startBtn = buttons->addButton(i18n("Start Test"), QDialogButtonBox::ActionRole);
    startBtn->setDefault(true);
    lay->addWidget(buttons);

    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    QObject::connect(startBtn, &QPushButton::clicked, &dlg, [&, path] {
        const QString pin = pinEdit ? pinEdit->text() : QString();
        if (pinEdit && pin.isEmpty()) {
            status->setText(i18n("Please enter the PIN."));
            return;
        }
        startBtn->setEnabled(false);
        if (pinEdit)
            pinEdit->setEnabled(false);
        status->setText(i18n("Touch your security key now…"));

        auto *watcher = new QFutureWatcher<OpResult>(&dlg);
        QObject::connect(watcher, &QFutureWatcher<OpResult>::finished, &dlg,
                         [watcher, startBtn, pinEdit, status] {
            watcher->deleteLater();
            const OpResult r = watcher->result();
            startBtn->setEnabled(true);
            if (pinEdit)
                pinEdit->setEnabled(true);
            if (r.ok) {
                status->setText(pinEdit ? i18n("✓ Success — touch and PIN verified.")
                                        : i18n("✓ Success — touch verified."));
            } else {
                QString msg = r.error;
                if (r.pinRetries >= 0)
                    msg += i18n(" (%1 attempts remaining)", r.pinRetries);
                status->setText(i18n("✗ %1", msg));
            }
        });
        watcher->setFuture(QtConcurrent::run([path, pin] { return Fido::testKey(path, pin); }));
    });

    dlg.exec();
    showKey(m_selector->currentIndex());  // refresh retry count if a wrong PIN was tried
}

void FidoKeysKcm::openPolicyDialog()
{
    const QString path = currentPath();
    if (path.isEmpty())
        return;

    const bool canMinPin = optionValue(m_current, QStringLiteral("setMinPINLength"));
    const bool hasAlwaysUv = hasOption(m_current, QStringLiteral("alwaysUv"));
    const bool curAlwaysUv = optionValue(m_current, QStringLiteral("alwaysUv"));
    const bool hasEp = hasOption(m_current, QStringLiteral("ep"));
    const bool curEp = optionValue(m_current, QStringLiteral("ep"));

    QDialog dlg(widget());
    dlg.setWindowTitle(i18n("Security Policy"));
    dlg.setMinimumWidth(430);
    auto *lay = new QVBoxLayout(&dlg);

    auto *intro = new QLabel(i18n("These CTAP 2.1 settings change how the key enforces "
                                  "verification. All changes require the current PIN."));
    intro->setWordWrap(true);
    lay->addWidget(intro);

    auto *form = new QFormLayout;
    auto *pinEdit = new QLineEdit;
    pinEdit->setEchoMode(QLineEdit::Password);
    form->addRow(i18n("Current PIN:"), pinEdit);
    auto *minPinSpin = new QSpinBox;
    minPinSpin->setRange(4, 63);
    minPinSpin->setValue(qMax(4, m_current.minPinLen));
    minPinSpin->setEnabled(canMinPin);
    form->addRow(i18n("Minimum PIN length:"), minPinSpin);
    lay->addLayout(form);

    auto *setMinChk = new QCheckBox(i18n("Apply the minimum PIN length above"));
    setMinChk->setEnabled(canMinPin);
    lay->addWidget(setMinChk);
    auto *alwaysUvChk = new QCheckBox(i18n("Always require user verification"));
    alwaysUvChk->setChecked(curAlwaysUv);
    alwaysUvChk->setEnabled(hasAlwaysUv);
    lay->addWidget(alwaysUvChk);
    auto *forcePinChk = new QCheckBox(i18n("Force a PIN change the next time the key is used"));
    lay->addWidget(forcePinChk);
    auto *epChk = new QCheckBox(i18n("Enable enterprise attestation (cannot be undone)"));
    epChk->setChecked(curEp);
    epChk->setEnabled(hasEp && !curEp);
    lay->addWidget(epChk);

    auto *status = new QLabel;
    status->setWordWrap(true);
    lay->addWidget(status);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Apply | QDialogButtonBox::Cancel);
    lay->addWidget(buttons);
    auto *applyBtn = buttons->button(QDialogButtonBox::Apply);

    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    QObject::connect(applyBtn, &QPushButton::clicked, &dlg, [&, path, curAlwaysUv, curEp] {
        const QString pin = pinEdit->text();
        if (pin.isEmpty()) {
            status->setText(i18n("Please enter the current PIN."));
            return;
        }
        Fido::PolicyRequest req;
        req.setMinPin = setMinChk->isChecked();
        req.minPinLen = minPinSpin->value();
        req.toggleAlwaysUv = (alwaysUvChk->isChecked() != curAlwaysUv);
        req.forcePinChange = forcePinChk->isChecked();
        req.enableEntAttest = epChk->isChecked() && !curEp;
        if (!req.setMinPin && !req.toggleAlwaysUv && !req.forcePinChange && !req.enableEntAttest) {
            status->setText(i18n("Nothing to change."));
            return;
        }

        buttons->setEnabled(false);
        form->setEnabled(false);
        status->setText(i18n("Applying… touch the key if it blinks."));

        auto *watcher = new QFutureWatcher<OpResult>(&dlg);
        QObject::connect(watcher, &QFutureWatcher<OpResult>::finished, &dlg,
                         [&dlg, watcher, buttons, form, status] {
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
        watcher->setFuture(
            QtConcurrent::run([path, pin, req] { return Fido::applyPolicy(path, pin, req); }));
    });

    if (dlg.exec() == QDialog::Accepted) {
        m_status->setText(i18n("Security policy updated."));
        showKey(m_selector->currentIndex());
    }
}

#include "fidokeyskcm.moc"
