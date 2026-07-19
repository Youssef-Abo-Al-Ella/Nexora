#pragma once

#include <atomic>
#include <functional>
#include <mutex>

#include <winsock2.h>
#include <windows.h>

class NetworkMonitor {
public:
    using Callback = std::function<void()>;

    NetworkMonitor();
    ~NetworkMonitor();

    void start();
    void stop();

    void set_callback(Callback cb);

private:
    static VOID CALLBACK on_change(
        PVOID context,
        void* row,
        int type
    );

    void invoke_callback();

    HANDLE handle_{ nullptr };
    Callback callback_;
    std::mutex callback_mutex_;
    std::atomic<bool> running_{ false };
};
