#include <NetworkMonitor.h>
#include <log.h>

extern "C" {
DWORD WINAPI NotifyUnicastIpAddressChange(
    ADDRESS_FAMILY Family,
    VOID(CALLBACK* Callback)(PVOID CallerContext, void* Row, int NotificationType),
    PVOID CallerContext,
    BOOLEAN InitialNotification,
    PHANDLE NotificationHandle);

DWORD WINAPI CancelMibChangeNotify2(
    HANDLE NotificationHandle);
}

namespace {
constexpr int kMibInitialNotification = 3;
}

NetworkMonitor::NetworkMonitor() = default;

NetworkMonitor::~NetworkMonitor() {
    stop();
}

void NetworkMonitor::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }

    const DWORD result = NotifyUnicastIpAddressChange(
        AF_UNSPEC,
        &NetworkMonitor::on_change,
        this,
        FALSE,
        &handle_);

    if (result != NO_ERROR) {
        running_.store(false);
        handle_ = nullptr;
        LogFile::getInstance().write("NotifyUnicastIpAddressChange failed: " + std::to_string(result), "NetworkMonitor::start", LERROR);
#ifndef NDEBUG
        LogFile::getInstance().write("can't start NetworkMonitor", "networkmonitor::start", LDEBUG);
#endif // !NDEBUG
        return;
    }

#ifndef NDEBUG
    LogFile::getInstance().write("NetworkMonitor started", "networkmonitor::start", INFO);
#endif // !NDEBUG
}

void NetworkMonitor::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    if (handle_ != nullptr) {
        CancelMibChangeNotify2(handle_);
        handle_ = nullptr;
    }

#ifndef NDEBUG
    LogFile::getInstance().write("NetworkMonitor stopped", "networkmonitor::stop", INFO);
#endif // !NDEBUG
}

void NetworkMonitor::set_callback(Callback cb) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    callback_ = std::move(cb);
}

VOID CALLBACK NetworkMonitor::on_change(
    PVOID context,
    void*,
    int type) {
    auto* self = static_cast<NetworkMonitor*>(context);
    if (self == nullptr || !self->running_.load()) {
        return;
    }

    if (type == kMibInitialNotification) {
        return;
    }

    self->invoke_callback();
}

void NetworkMonitor::invoke_callback() {
    Callback cb;
    {
        std::lock_guard<std::mutex> lock(callback_mutex_);
        cb = callback_;
    }

    if (cb) {
        cb();
    }
}
