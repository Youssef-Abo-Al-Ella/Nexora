#pragma once

#include <protocol/constants.h>

#include <array>
#include <vector>
#include <deque>
#include <string>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace protocol {

// ---------------------------------------------------------------------------
// GossipEntry — compact descriptor exchanged between groups.
// ---------------------------------------------------------------------------
struct GossipEntry {
    std::array<char, NODE_ID_SIZE> group_id{};
    std::array<char, NODE_ID_SIZE> head_id{};
    uint32_t head_ip   = 0;
    uint16_t head_port = 0;
    uint32_t epoch     = 0;
    uint8_t  level     = 0;
};

// ---------------------------------------------------------------------------
// GossipManager — cross-group awareness through periodic sync & random walks.
//
//  • Head rotation triggers a gossip sync to parent & children.
//  • Random walk: a request propagates through hops; each hop may forward
//    or respond with its own group info.   note: i will change it to make the node choose it's own random entry
//  • Per-peer rate limiting prevents amplification / DoS.
// ---------------------------------------------------------------------------
class GossipManager {
    std::vector<GossipEntry>  known;
    std::deque<int64_t>       msg_timestamps;   // for rate limiting
    std::unordered_map<uint64_t, int64_t> seen_walk_nonces;
    int64_t                   last_gossip_ms = 0;
    mutable std::mutex        mtx;
    void prune_walk_cache_locked(int64_t now_ms_value);

public:
    // Merge incoming entries (deduplicate, keep newest epoch per group).
    void process_sync(const std::vector<GossipEntry>& entries);

    // Build the set of entries to send.
    std::vector<GossipEntry> get_sync_entries() const;

    // Should we initiate a gossip round now?
    bool should_gossip() const;
    void mark_sent();

    // Rate-limit check (returns true if under limit).
    bool check_rate_limit();

    // Random walk helpers
    bool should_forward_walk(uint8_t ttl) const;
    bool register_walk_nonce(uint64_t nonce);
    GossipEntry get_random_entry(
        const std::array<char, NODE_ID_SIZE>& avoid_group = {},
        const std::array<char, NODE_ID_SIZE>& avoid_head = {}) const;

    // Mutation
    void upsert(const GossipEntry& entry);
    const std::vector<GossipEntry>& get_known() const;
    const GossipEntry* find_group(
        const std::array<char, NODE_ID_SIZE>& group_id) const;
};

} // namespace protocol
