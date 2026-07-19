#include <protocol/heartbeat.h>
#include <protocol/timing_guard.h>

#include <algorithm>

namespace protocol {

HeartbeatManager::HeartbeatManager() {
    boot_time_ms  = now_ms();
    epoch_start_ms = boot_time_ms;
}

// ---------------------------------------------------------------------------
// process — update liveness record for a remote peer.
// ---------------------------------------------------------------------------
void HeartbeatManager::process(
    const std::array<char, NODE_ID_SIZE>& peer_id,
    uint32_t epoch, uint32_t uptime, uint32_t bandwidth) {
    std::lock_guard lk(mtx);
    auto key = id_to_hex(peer_id);
    auto& pb      = beats[key];
    pb.last_ms       = now_ms();
    pb.epoch         = epoch;
    pb.uptime_sec    = uptime;
    pb.bandwidth_kbps = bandwidth;
    pb.alive         = true;
}

// ---------------------------------------------------------------------------
// should_send — true if HEARTBEAT_INTERVAL (+ jitter) has elapsed.
// ---------------------------------------------------------------------------
bool HeartbeatManager::should_send() const {
    int64_t elapsed = now_ms() - last_sent_ms;
    // Use a deterministic threshold; jitter is applied by the caller.
    return elapsed >= static_cast<int64_t>(HEARTBEAT_INTERVAL_SEC) * 1000;
}

void HeartbeatManager::mark_sent() {
    last_sent_ms = now_ms();
}

// ---------------------------------------------------------------------------
// Liveness
// ---------------------------------------------------------------------------
std::vector<std::array<char, NODE_ID_SIZE>>
HeartbeatManager::get_live_peers() const {
    std::lock_guard lk(mtx);
    int64_t cutoff = now_ms() -
                     static_cast<int64_t>(LIVENESS_THRESHOLD_SEC) * 1000;
    std::vector<std::array<char, NODE_ID_SIZE>> out;
    for (const auto& [hex, pb] : beats) {
        if (pb.last_ms >= cutoff) {
            std::array<char, NODE_ID_SIZE> id{};
            hex_to_id(hex, id);
            out.push_back(id);
        }
    }
    return out;
}

bool HeartbeatManager::is_alive(
    const std::array<char, NODE_ID_SIZE>& peer_id) const {
    std::lock_guard lk(mtx);
    auto it = beats.find(id_to_hex(peer_id));
    if (it == beats.end()) return false;
    int64_t cutoff = now_ms() -
                     static_cast<int64_t>(LIVENESS_THRESHOLD_SEC) * 1000;
    return it->second.last_ms >= cutoff;
}

// ---------------------------------------------------------------------------
// Epoch — returns true once per epoch boundary.
// ---------------------------------------------------------------------------
bool HeartbeatManager::check_epoch_boundary() {
    std::lock_guard lk(mtx);
    int64_t elapsed = now_ms() - epoch_start_ms;
    if (elapsed >= static_cast<int64_t>(EPOCH_DURATION_SEC) * 1000) {
        current_epoch++;
        epoch_start_ms = now_ms();
        return true;
    }
    return false;
}

uint32_t HeartbeatManager::get_epoch() const {
    std::lock_guard lk(mtx);
    return current_epoch;
}

uint32_t HeartbeatManager::get_uptime_sec() const {
    return static_cast<uint32_t>((now_ms() - boot_time_ms) / 1000);
}

void HeartbeatManager::start()      { running = true;  }
void HeartbeatManager::stop()       { running = false; }
bool HeartbeatManager::is_running() const { return running.load(); }

} // namespace protocol
