#pragma once

#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

#include <libtorrent/alert.hpp>
#include <libtorrent/session.hpp>

class AlertDispatcher {
public:
    using AlertHandler = std::function<void(lt::alert*)>;

    explicit AlertDispatcher(lt::session& ses);
    ~AlertDispatcher();

    void start();
    void stop();

    void add_handler(AlertHandler handler);

private:
    void run();

    lt::session& session_;
    std::vector<AlertHandler> handlers_;
    std::mutex handlers_mutex_;
    std::condition_variable cv_;
    std::mutex cv_mutex_;
    bool alert_notified_{ false };
    std::atomic<bool> running_{ false };
    std::thread thread_;
};
