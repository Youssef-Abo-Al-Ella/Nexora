#include <protocol/gossip.h>
#include <protocol/timing_guard.h>

#include <algorithm>
#include <random>

namespace protocol {

void GossipManager::prune_walk_cache_locked(int64_t now_ms_value) {
    const int64_t cutoff =
        now_ms_value - static_cast<int64_t>(RANDOM_WALK_REPLAY_WINDOW_SEC) * 1000;
    for (auto it = seen_walk_nonces.begin(); it != seen_walk_nonces.end();) {
        if (it->second < cutoff) {
            it = seen_walk_nonces.erase(it);
        } else {
            ++it;
        }
    }
}

// ---------------------------------------------------------------------------
// process_sync — merge incoming gossip entries.
// ---------------------------------------------------------------------------
void GossipManager::process_sync(const std::vector<GossipEntry>& entries) {
    std::lock_guard lk(mtx);
    for (const auto& e : entries) {
        bool found = false;
        for (auto& k : known) {
            if (k.group_id == e.group_id) {
                // Keep the entry with the highest epoch
                if (e.epoch > k.epoch) k = e;
                found = true;
                break;
            }
        }
        if (!found && known.size() < GOSSIP_MAX_ENTRIES * 4)
            known.push_back(e);
    }
}

// ---------------------------------------------------------------------------
// get_sync_entries — return up to GOSSIP_MAX_ENTRIES for sending.
// ---------------------------------------------------------------------------
std::vector<GossipEntry> GossipManager::get_sync_entries() const {
    std::lock_guard lk(mtx);
    if (known.size() <= GOSSIP_MAX_ENTRIES) return known;

    // Random subset
    std::vector<GossipEntry> copy = known;
    thread_local std::mt19937 rng(std::random_device{}());
    std::shuffle(copy.begin(), copy.end(), rng);
    copy.resize(GOSSIP_MAX_ENTRIES);
    return copy;
}

// ---------------------------------------------------------------------------
// should_gossip / mark_sent
// ---------------------------------------------------------------------------
bool GossipManager::should_gossip() const {
    return (now_ms() - last_gossip_ms) >=
           static_cast<int64_t>(GOSSIP_INTERVAL_SEC) * 1000;
}

void GossipManager::mark_sent() {
    last_gossip_ms = now_ms();
}

// ---------------------------------------------------------------------------
// Rate-limit: max GOSSIP_RATE_LIMIT_PER_MIN messages in a rolling 60-s window.
// ---------------------------------------------------------------------------
bool GossipManager::check_rate_limit() {
    std::lock_guard lk(mtx);
    int64_t now = now_ms();
    int64_t window = 60'000;  // 1 minute

    while (!msg_timestamps.empty() && (now - msg_timestamps.front()) > window)
        msg_timestamps.pop_front();

    if (msg_timestamps.size() >= GOSSIP_RATE_LIMIT_PER_MIN)
        return false;

    msg_timestamps.push_back(now);
    return true;
}

// ---------------------------------------------------------------------------
// Random walk
// ---------------------------------------------------------------------------
bool GossipManager::should_forward_walk(uint8_t ttl) const {
    if (ttl == 0) return false;
    thread_local std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<int> dist(1, 100);
    return dist(rng) <= RANDOM_WALK_FORWARD_PROB_PCT;
}

bool GossipManager::register_walk_nonce(uint64_t nonce) {
    std::lock_guard lk(mtx);
    const int64_t current = now_ms();
    prune_walk_cache_locked(current);
    if (seen_walk_nonces.contains(nonce)) {
        return false;
    }
    seen_walk_nonces[nonce] = current;
    return true;
}

GossipEntry GossipManager::get_random_entry(
    const std::array<char, NODE_ID_SIZE>& avoid_group,
    const std::array<char, NODE_ID_SIZE>& avoid_head) const {
    std::lock_guard lk(mtx);
    if (known.empty()) return {};

    std::vector<GossipEntry> candidates;
    candidates.reserve(known.size());
    for (const auto& entry : known) {
        if (entry.group_id == avoid_group) continue;
        if (entry.head_id == avoid_head) continue;
        candidates.push_back(entry);
    }
    if (candidates.empty()) return {};

    thread_local std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<size_t> dist(0, candidates.size() - 1);
    return candidates[dist(rng)];
}

// ---------------------------------------------------------------------------
// upsert
// ---------------------------------------------------------------------------
void GossipManager::upsert(const GossipEntry& entry) {
    std::lock_guard lk(mtx);
    for (auto& k : known) {
        if (k.group_id == entry.group_id) {
            if (entry.epoch >= k.epoch) k = entry;
            return;
        }
    }
    known.push_back(entry);
}

const std::vector<GossipEntry>& GossipManager::get_known() const {
    return known;
}

const GossipEntry* GossipManager::find_group(
    const std::array<char, NODE_ID_SIZE>& group_id) const {
    std::lock_guard lk(mtx);
    for (const auto& k : known)
        if (k.group_id == group_id) return &k;
    return nullptr;
}

} // namespace protocol
