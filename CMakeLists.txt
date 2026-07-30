cmake_minimum_required(VERSION 3.16)
project(kcm_fido_keys VERSION 0.1.0)

set(QT_MIN_VERSION 6.5.0)
set(KF6_MIN_VERSION 6.0.0)

find_package(ECM ${KF6_MIN_VERSION} REQUIRED NO_MODULE)
list(APPEND CMAKE_MODULE_PATH ${ECM_MODULE_PATH})

include(KDEInstallDirs)
include(KDECMakeSettings)          # enables AUTOMOC, sane defaults
include(KDECompilerSettings NO_POLICY_SCOPE)

find_package(Qt6 ${QT_MIN_VERSION} REQUIRED COMPONENTS Core Widgets Concurrent)
find_package(KF6 ${KF6_MIN_VERSION} REQUIRED COMPONENTS
    KCMUtils      # KCModule
    CoreAddons    # KPluginFactory / K_PLUGIN_CLASS_WITH_JSON
    I18n          # i18n()
)

# libfido2 (Yubico) — vendor-neutral CTAP1/CTAP2 access for all FIDO keys.
# libudev — hotplug detection (keys plugged in / removed).
find_package(PkgConfig REQUIRED)
pkg_check_modules(FIDO2 REQUIRED IMPORTED_TARGET libfido2)
pkg_check_modules(UDEV REQUIRED IMPORTED_TARGET libudev)

add_library(kcm_fido_keys MODULE
    src/fidokeyskcm.cpp
    src/fidobackend.cpp
    src/credentialsdialog.cpp
    src/aaguid.cpp
    src/usbhotplug.cpp
)

target_link_libraries(kcm_fido_keys PRIVATE
    Qt6::Core
    Qt6::Widgets
    Qt6::Concurrent
    KF6::KCMUtils
    KF6::CoreAddons
    KF6::I18n
    PkgConfig::FIDO2
    PkgConfig::UDEV
)

# Install next to the other System Settings modules (same dir as kcm_kscreen.so).
install(TARGETS kcm_fido_keys
        DESTINATION ${KDE_INSTALL_PLUGINDIR}/plasma/kcms/systemsettings)
