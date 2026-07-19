#pragma once

#include <protocol/constants.h>
#include <node.h>

#include <array>
#include <vector>
#include <string>
#include <ctime>
#include <mutex>
#include <unordered_map>

namespace protocol {

enum class PeerStatus : uint8_t {
    UNKNOWN = 0,
    ONLINE,
    SUSPECT,
    OFFLINE,
    ISOLATED,
};

enum class NeighborStatus : uint8_t {
    UNKNOWN = 0,
    ACTIVE,
    INACTIVE,
};


// ---------------------------------------------------------------------------
// GroupMember — a node enriched with group-level metadata.
// ---------------------------------------------------------------------------s
struct GroupMember {
    node peer;
    std::time_t join_time         = 0;
    std::time_t last_heartbeat    = 0;
    uint32_t    invitations_sent  = 0;     // invites issued to *this* group
    uint32_t    bandwidth_kbps    = 0;
    bool        is_alive          = false;
    bool        epoch_active      = false; // was alive during previous epoch
};

// ---------------------------------------------------------------------------
// GroupNeighbor — lightweight descriptor of a neighbouring group.
// ---------------------------------------------------------------------------
struct GroupNeighbor {
    std::array<char, NODE_ID_SIZE> group_id{};
    std::array<char, NODE_ID_SIZE> head_id{};
	std::array<char, NODE_ID_SIZE> manager{}; //the node in this group that connected to the head of the other group
    uint32_t head_ip   = 0;
    uint16_t head_port = 0;
    uint32_t epoch     = 0;
    uint8_t  level     = 0;
};

// ---------------------------------------------------------------------------
// GroupInfo — full state of the local group.
// ---------------------------------------------------------------------------
struct GroupInfo {
    std::array<char, NODE_ID_SIZE> group_id{};
    std::vector<GroupMember>       members;
    std::array<char, NODE_ID_SIZE> head_id{};
    uint32_t    epoch       = 0;
    uint8_t     level       = 0;
    std::time_t epoch_start = 0;

    // Tree connectivity
    GroupNeighbor              parent;
    std::vector<GroupNeighbor> children;
    std::vector<GroupNeighbor> known_above;   // up to GROUP_LEVELS_KNOWN levels
    std::vector<GroupNeighbor> known_below;   // up to GROUP_LEVELS_KNOWN levels

    // Reconnection status metadata.
    std::unordered_map<std::string, PeerStatus> peer_status_map;
    std::vector<std::array<char, NODE_ID_SIZE>> expected_peers;
    NeighborStatus parent_status      = NeighborStatus::UNKNOWN;
    NeighborStatus grandparent_status = NeighborStatus::UNKNOWN;
};

// ---------------------------------------------------------------------------
// GroupManager
// ---------------------------------------------------------------------------
class GroupManager {
    GroupInfo my_group;
    std::array<char, NODE_ID_SIZE> my_id{};
    mutable std::mutex mtx;

public:
    explicit GroupManager(const std::array<char, NODE_ID_SIZE>& my_node_id);

    // ---- Membership -------------------------------------------------------
    bool   add_member(const node& peer);
    bool   remove_member(const std::array<char, NODE_ID_SIZE>& id);
    bool   is_full() const;
    bool   is_member(const std::array<char, NODE_ID_SIZE>& id) const;
    size_t member_count() const;

    // ---- Head Election (PQ-safe lottery) ----------------------------------
    std::string compute_election_seed(uint32_t epoch) const;
    std::array<char, NODE_ID_SIZE>
        elect_head(uint32_t epoch,
                   const std::vector<std::array<char, NODE_ID_SIZE>>& eligible) const;
    bool am_i_head() const;

    // ---- Group Info -------------------------------------------------------
    const GroupInfo& get_info() const;
    GroupInfo snapshot_info() const;
    void  set_group_id(const std::array<char, NODE_ID_SIZE>& id);
    void  set_head(const std::array<char, NODE_ID_SIZE>& id);
    void  set_parent(const GroupNeighbor& parent);
    void  add_child(const GroupNeighbor& child);
    void  update_known_groups(const std::vector<GroupNeighbor>& above,
                              const std::vector<GroupNeighbor>& below);

    // ---- Member state updates ---------------------------------------------
    void update_heartbeat(const std::array<char, NODE_ID_SIZE>& id,
                          uint32_t bandwidth_kbps);
    void mark_epoch_activity();     // snapshot alive→epoch_active
    std::vector<std::array<char, NODE_ID_SIZE>> get_live_member_ids() const;

    // ---- Epoch ------------------------------------------------------------
    void     advance_epoch();
    uint32_t get_epoch() const;
};

} // namespace protocol
