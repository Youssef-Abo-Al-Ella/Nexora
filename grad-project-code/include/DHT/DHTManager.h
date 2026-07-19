#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include <DHT/AlertDispatcher.h>
#include <DHT/KeyManager.h>
#include <DHT/LibtorrentSession.h>
#include <NetworkMonitor.h>

class DHTManager {
public:
    struct DHTRecord {
        std::string ip;
        std::uint16_t port;
        std::time_t timestamp;
    };

    using ResultCallback = std::function<void(const DHTRecord&)>;
    using DoneCallback = std::function<void()>;

    struct PendingRequest {
        ResultCallback on_result;
        DoneCallback on_done;
        std::chrono::steady_clock::time_point start;
        std::unordered_set<std::string> seen;
        bool completed = false;
    };

    explicit DHTManager(std::optional<std::array<char, 32>> seed_override = std::nullopt);
    ~DHTManager();

    void start();
    void stop();

    void announce();
    void find(const std::array<char, 32>& id,
              ResultCallback on_result,
              DoneCallback on_done,
              const std::string& salt = std::string());
    bool nat_map(unsigned short port);

    std::array<char, 32> get_id() const;
    bool is_running() const;
    std::string get_public_ip() const;
    int get_announced_port() const;

private:
    void on_network_change();
    std::string fetch_public_ip() const;
    void cleanup_loop();
    void expire_pending_requests();

    std::unique_ptr<LibtorrentSession> session_;
    std::unique_ptr<KeyManager> keys_;
    std::unique_ptr<AlertDispatcher> alerts_;
    std::unique_ptr<NetworkMonitor> netmon_;

    std::atomic<bool> running_{ false };
    mutable std::mutex state_mutex_;
    std::mutex callbacks_mutex_;
    std::unordered_map<std::string, PendingRequest> pending_;
    std::thread cleanup_thread_;
    std::condition_variable cleanup_cv_;
    std::mutex cleanup_cv_mutex_;
    std::string current_public_ip_;
    int announced_port_{ 0 };
};
