#pragma once

#include <KCModule>
#include <QList>
#include <QPointer>

#include "fidobackend.h"

class QComboBox;
class QFormLayout;
class QGroupBox;
class QLabel;
class QProgressBar;
class QPushButton;
class UsbHotplug;

class FidoKeysKcm : public KCModule
{
    Q_OBJECT
public:
    explicit FidoKeysKcm(QObject *parent, const KPluginMetaData &data);
    ~FidoKeysKcm() override;

private Q_SLOTS:
    void rescan();
    void onHotplug();  // auto-refresh on plug/unplug (selection-preserving)
    void showKey(int index);
    void openPinDialog();
    void openCredentialsDialog();
    void openTestDialog();
    void openPolicyDialog();
    void openResetDialog();

private:
    void setBusy(bool busy, const QString &message = QString());
    void populate(const KeyDetails &d);
    void updateActions();          // enable/label the action buttons for m_current
    QString currentPath() const;   // device path of the selected key, or empty
    static void clearForm(QFormLayout *form);

    QComboBox *m_selector = nullptr;
    QPushButton *m_rescanBtn = nullptr;
    QLabel *m_icon = nullptr;
    QGroupBox *m_detailsGroup = nullptr;  // single frame holding both sub-sections
    QFormLayout *m_infoForm = nullptr;
    QFormLayout *m_capsForm = nullptr;
    QWidget *m_actions = nullptr;  // container for the action buttons
    QPushButton *m_pinBtn = nullptr;
    QPushButton *m_credBtn = nullptr;
    QPushButton *m_testBtn = nullptr;
    QPushButton *m_policyBtn = nullptr;
    QPushButton *m_resetBtn = nullptr;
    QLabel *m_status = nullptr;
    QProgressBar *m_progress = nullptr;
    QPointer<QWidget> m_ui;  // nulls automatically if System Settings deletes our widget

    UsbHotplug *m_hotplug = nullptr;

    QList<KeyInfo> m_keys;
    KeyDetails m_current;  // details of the currently shown key (drives the actions)
    int m_queryGen = 0;    // supersedes stale device queries
    bool m_busy = false;   // an operation/scan is in flight
};
