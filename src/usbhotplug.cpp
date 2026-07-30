#include "usbhotplug.h"

#include <QSocketNotifier>
#include <QTimer>

#include <libudev.h>

namespace
{
// One physical insert/removal emits several udev events (usb device, interface,
// hidraw). Coalesce them into a single changed() this many ms after the last.
constexpr int kDebounceMs = 400;
}  // namespace

UsbHotplug::UsbHotplug(QObject *parent)
    : QObject(parent)
{
    m_udev = udev_new();
    if (!m_udev)
        return;

    m_monitor = udev_monitor_new_from_netlink(m_udev, "udev");
    if (!m_monitor) {
        udev_unref(m_udev);
        m_udev = nullptr;
        return;
    }
    // FIDO/U2F keys surface as hidraw devices; that's the add/remove we care about.
    udev_monitor_filter_add_match_subsystem_devtype(m_monitor, "hidraw", nullptr);
    if (udev_monitor_enable_receiving(m_monitor) < 0)
        return;  // monitor exists but couldn't start; leave notifier null (inactive)

    const int fd = udev_monitor_get_fd(m_monitor);
    if (fd < 0)
        return;

    m_debounce = new QTimer(this);
    m_debounce->setSingleShot(true);
    m_debounce->setInterval(kDebounceMs);
    connect(m_debounce, &QTimer::timeout, this, &UsbHotplug::changed);

    m_notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
    connect(m_notifier, &QSocketNotifier::activated, this, &UsbHotplug::onActivity);
}

UsbHotplug::~UsbHotplug()
{
    // Stop listening before tearing down the udev handles the notifier watches.
    delete m_notifier;
    if (m_monitor)
        udev_monitor_unref(m_monitor);
    if (m_udev)
        udev_unref(m_udev);
}

void UsbHotplug::onActivity()
{
    // Drain every queued event so the fd stops signalling; we only need the fact
    // that something changed, not the details.
    while (udev_device *dev = udev_monitor_receive_device(m_monitor))
        udev_device_unref(dev);

    m_debounce->start();  // (re)arm; changed() fires once the burst settles
}
