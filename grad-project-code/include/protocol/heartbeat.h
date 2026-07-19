#pragma once

#include <protocol/constants.h>

#include <array>
#include <vector>
#include <string>
#include <cstdint>
#include <mutex>
#include <atomic>
#include <unordered_map>

namespace protocol {

// ---------------------------------------------------------------------------
// HeartbeatManager — tracks per-peer liveness and drives epoch transitions.
//
//  • Every HEARTBEAT_INTERVAL_SEC (± jitter) each peer sends a heartbeat
//    containing its epoch, uptime, and bandwidth.
//  • A peer that has not been heard from within LIVENESS_THRESHOLD_SEC
//    is considered dead and excluded from the next head election.
//  • When the epoch boundary is reached (EPOCH_DURATION_SEC) the manager
//    signals that a new head election must occur.
// ---------------------------------------------------------------------------
class HeartbeatManager {
    struct PeerBeat {
        int64_t  last_ms       = 0;
        uint32_t epoch         = 0;
        uint32_t uptime_sec    = 0;
        uint32_t bandwidth_kbps = 0;
        bool     alive         = false;
    };

    std::unordered_map<std::string, PeerBeat> beats;   // key = hex(peer_id)
    uint32_t current_epoch    = 0;
    int64_t  epoch_start_ms   = 0;
    int64_t  last_sent_ms     = 0;
    int64_t  boot_time_ms     = 0;
    std::atomic<bool> running{false};
    mutable std::mutex mtx;

public:
    HeartbeatManager();

    // Process an incoming heartbeat from a peer.
    void process(const std::array<char, NODE_ID_SIZE>& peer_id,
                 uint32_t epoch, uint32_t uptime, uint32_t bandwidth);

    // Should we send our own heartbeat now?
    bool should_send() const;
    void mark_sent();

    // Liveness queries
    std::vector<std::array<char, NODE_ID_SIZE>> get_live_peers() const;
    bool is_alive(const std::array<char, NODE_ID_SIZE>& peer_id) const;

    // Epoch boundary — returns true when a new election is due.
    bool check_epoch_boundary();
    uint32_t get_epoch() const;
    uint32_t get_uptime_sec() const;

    // Start / stop background bookkeeping flag.
    void start();
    void stop();
    bool is_running() const;
};

} // namespace protocol
