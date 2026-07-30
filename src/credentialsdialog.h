#pragma once

#include <QDialog>

#include "fidobackend.h"

class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QVBoxLayout;
class QWidget;

// Modal dialog to view and delete a key's resident (discoverable) credentials.
// Opens on a PIN prompt; once unlocked it lists credentials grouped by relying
// party, each with a Delete action. All key I/O runs on a worker thread.
class CredentialsDialog : public QDialog
{
    Q_OBJECT
public:
    CredentialsDialog(const QString &devPath, const QString &deviceLabel, bool canRename,
                      QWidget *parent = nullptr);
    ~CredentialsDialog() override;

private:
    void unlock();                              // read PIN, list credentials
    void revealList();                          // swap PIN prompt for the list view
    void populate(const CredentialList &list);  // (re)build the credential rows
    void requestDelete(const Credential &cred);
    void requestRename(const Credential &cred);
    void runList(const QString &okMessage);     // (re)list with the stored PIN
    void setBusy(bool busy, const QString &message = QString());

    QString m_path;
    QString m_pin;   // held after unlock so deletes/renames need only one PIN entry
    bool m_canRename = false;

    QLabel *m_status = nullptr;
    QWidget *m_pinRow = nullptr;
    QLineEdit *m_pinEdit = nullptr;
    QPushButton *m_unlockBtn = nullptr;
    QLabel *m_summary = nullptr;
    QScrollArea *m_scroll = nullptr;
    QWidget *m_listContainer = nullptr;  // holds one row per credential
    QVBoxLayout *m_listLayout = nullptr;
    QPushButton *m_closeBtn = nullptr;
    bool m_busy = false;
};
