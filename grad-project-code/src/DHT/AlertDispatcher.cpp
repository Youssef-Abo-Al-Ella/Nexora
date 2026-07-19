#include <DHT/AlertDispatcher.h>

#include <exception>
#include <string>
#include <log.h>

AlertDispatcher::AlertDispatcher(lt::session& ses)
    : session_(ses) {
}

AlertDispatcher::~AlertDispatcher() {
    stop();
}

void AlertDispatcher::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }

    session_.set_alert_notify([this]() {
        {
            std::lock_guard<std::mutex> lock(cv_mutex_);
            alert_notified_ = true;
        }
        cv_.notify_one();
    });

    thread_ = std::thread(&AlertDispatcher::run, this);
}

void AlertDispatcher::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(cv_mutex_);
        alert_notified_ = true;
    }
    cv_.notify_all();

    if (thread_.joinable()) {
        thread_.join();
    }

    session_.set_alert_notify({});
}

void AlertDispatcher::add_handler(AlertHandler handler) {
    std::lock_guard<std::mutex> lock(handlers_mutex_);
    handlers_.push_back(std::move(handler));
}

void AlertDispatcher::run() {
    while (running_.load()) {
        std::unique_lock<std::mutex> lock(cv_mutex_);
        cv_.wait(lock, [this]() {
            return !running_.load() || alert_notified_;
        });

        alert_notified_ = false;
        lock.unlock();

        if (!running_.load()) {
            break;
        }

        std::vector<lt::alert*> alerts;
        session_.pop_alerts(&alerts);

        if (alerts.empty()) {
            continue;
        }

        std::vector<AlertHandler> handlers_copy;
        {
            std::lock_guard<std::mutex> handlers_lock(handlers_mutex_);
            handlers_copy = handlers_;
        }

        for (lt::alert* alert : alerts) {
            for (auto& handler : handlers_copy) {
                try {
                    handler(alert);
                }
                catch (const std::exception& ex) {
                    LogFile::getInstance().write(std::string("Alert handler exception: ") + ex.what(), "AlertDispatcher::run", LERROR);
                }
                catch (...) {
                    LogFile::getInstance().write("Alert handler threw unknown exception", "AlertDispatcher::run", LERROR);
                }
            }
        }
    }
}
