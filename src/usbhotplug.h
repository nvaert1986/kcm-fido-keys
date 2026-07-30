#pragma once

#include <QObject>

class QSocketNotifier;
class QTimer;
struct udev;
struct udev_monitor;

// Watches for USB security keys being plugged in or removed, via a libudev
// monitor on the "hidraw" subsystem (how FIDO/U2F keys appear on Linux).
// Emits changed() once per burst of events (debounced), on the GUI thread.
class UsbHotplug : public QObject
{
    Q_OBJECT
public:
    explicit UsbHotplug(QObject *parent = nullptr);
    ~UsbHotplug() override;

    bool isActive() const { return m_notifier != nullptr; }

Q_SIGNALS:
    void changed();

private:
    void onActivity();  // drain pending udev events and (re)arm the debounce

    udev *m_udev = nullptr;
    udev_monitor *m_monitor = nullptr;
    QSocketNotifier *m_notifier = nullptr;
    QTimer *m_debounce = nullptr;
};
