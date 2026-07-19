#include <protocol/group.h>
#include <crypto.h>
#include <protocol/timing_guard.h>

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

#ifndef NDEBUG
#include <log.h>
#endif

namespace protocol {

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------
GroupManager::GroupManager(const std::array<char, NODE_ID_SIZE>& my_node_id)
    : my_id(my_node_id) {
    my_group.epoch       = 0;
    my_group.epoch_start = std::time(nullptr);
}

// ---------------------------------------------------------------------------
// Membership
// ---------------------------------------------------------------------------
bool GroupManager::add_member(const node& peer) {
    std::lock_guard lk(mtx);
    if (my_group.members.size() >= MAX_GROUP_SIZE) return false;

    // No duplicates
    for (const auto& m : my_group.members)
        if (m.peer.get_id() == peer.get_id()) return false;

    GroupMember gm;
    gm.peer           = peer;
    gm.join_time      = std::time(nullptr);
    gm.last_heartbeat = std::time(nullptr);
    gm.is_alive       = true;
    gm.epoch_active   = false;
    my_group.members.push_back(gm);

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Added member " + id_to_hex(peer.get_id()),
        "GroupManager::add_member", INFO);
#endif
    return true;
}

bool GroupManager::remove_member(const std::array<char, NODE_ID_SIZE>& id) {
    std::lock_guard lk(mtx);
    auto it = std::remove_if(my_group.members.begin(), my_group.members.end(),
                             [&](const GroupMember& m) { return m.peer.get_id() == id; });
    if (it == my_group.members.end()) return false;
    my_group.members.erase(it, my_group.members.end());
    return true;
}

bool GroupManager::is_full() const {
    std::lock_guard lk(mtx);
    return my_group.members.size() >= MAX_GROUP_SIZE;
}

bool GroupManager::is_member(const std::array<char, NODE_ID_SIZE>& id) const {
    std::lock_guard lk(mtx);
    for (const auto& m : my_group.members)
        if (m.peer.get_id() == id) return true;
    return false;
}

size_t GroupManager::member_count() const {
    std::lock_guard lk(mtx);
    return my_group.members.size();
}

// ---------------------------------------------------------------------------
// Head Election — deterministic PQ-safe signed lottery.
//
// The score is derived from the epoch seed plus each member's advertised
// public identity bundle. This preserves public verifiability without relying
// on a classical VRF primitive.
// ---------------------------------------------------------------------------
std::string GroupManager::compute_election_seed(uint32_t epoch) const {
    std::vector<std::string> advertised_bundles;
    {
        std::lock_guard lk(mtx);
        for (const auto& m : my_group.members) {
            advertised_bundles.push_back(m.peer.get_public_key());
        }
    }
    std::sort(advertised_bundles.begin(), advertised_bundles.end());

    std::string blob;
    for (const auto& bundle : advertised_bundles) {
        blob += bundle;
        blob.push_back('\n');
    }
    blob += std::to_string(epoch);

    return sha256::hash(blob);
}

std::array<char, NODE_ID_SIZE>
GroupManager::elect_head(
    uint32_t epoch,
    const std::vector<std::array<char, NODE_ID_SIZE>>& eligible) const {
    if (eligible.empty()) return {};

    std::string seed = compute_election_seed(epoch);
    std::string best_score;
    std::array<char, NODE_ID_SIZE> winner{};

    for (const auto& id : eligible) {
        std::string advertised_bundle;
        bool found = false;
        
        {
            std::lock_guard lk(mtx);
            for (const auto& m : my_group.members) {
                if (m.peer.get_id() == id) {
                    advertised_bundle = m.peer.get_public_key();
                    found = true;
                    break;
                }
            }
        }
        
        if (!found) continue;

        const std::string score = sha256::hash(seed + "|" + id_to_hex(id) + "|" + advertised_bundle);
        if (best_score.empty() || score < best_score) {
            best_score = score;
            winner = id;
        }
    }

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Epoch " + std::to_string(epoch) + " winner (PQ lottery): " + id_to_hex(winner),
        "GroupManager::elect_head", INFO);
#endif
    return winner;
}

bool GroupManager::am_i_head() const {
    std::lock_guard lk(mtx);
    return my_group.head_id == my_id;
}

// ---------------------------------------------------------------------------
// Group Info accessors
// ---------------------------------------------------------------------------
const GroupInfo& GroupManager::get_info() const { return my_group; }

GroupInfo GroupManager::snapshot_info() const {
    std::lock_guard lk(mtx);
    return my_group;
}

void GroupManager::set_group_id(const std::array<char, NODE_ID_SIZE>& id) {
    std::lock_guard lk(mtx);
    my_group.group_id = id;
}

void GroupManager::set_head(const std::array<char, NODE_ID_SIZE>& id) {
    std::lock_guard lk(mtx);
    my_group.head_id = id;
}

void GroupManager::set_parent(const GroupNeighbor& parent) {
    std::lock_guard lk(mtx);
    my_group.parent = parent;
}

void GroupManager::add_child(const GroupNeighbor& child) {
    std::lock_guard lk(mtx);
    // Replace existing entry with same group_id, or append
    for (auto& c : my_group.children) {
        if (c.group_id == child.group_id) { c = child; return; }
    }
    my_group.children.push_back(child);
}

void GroupManager::update_known_groups(
    const std::vector<GroupNeighbor>& above,
    const std::vector<GroupNeighbor>& below) {
    std::lock_guard lk(mtx);
    my_group.known_above = above;
    my_group.known_below = below;
}

// ---------------------------------------------------------------------------
// Member state
// ---------------------------------------------------------------------------
void GroupManager::update_heartbeat(const std::array<char, NODE_ID_SIZE>& id,
                                    uint32_t bandwidth_kbps) {
    std::lock_guard lk(mtx);
    for (auto& m : my_group.members) {
        if (m.peer.get_id() == id) {
            m.last_heartbeat  = std::time(nullptr);
            m.is_alive        = true;
            m.bandwidth_kbps  = bandwidth_kbps;
            m.peer.set_last_seen();
            return;
        }
    }
}

void GroupManager::mark_epoch_activity() {
    std::lock_guard lk(mtx);
    auto now = std::time(nullptr);
    for (auto& m : my_group.members) {
        m.epoch_active = (now - m.last_heartbeat) <=
                         static_cast<std::time_t>(LIVENESS_THRESHOLD_SEC);
        m.is_alive     = m.epoch_active;
    }
}

std::vector<std::array<char, NODE_ID_SIZE>>
GroupManager::get_live_member_ids() const {
    std::lock_guard lk(mtx);
    std::vector<std::array<char, NODE_ID_SIZE>> ids;
    auto now = std::time(nullptr);
    for (const auto& m : my_group.members) {
        if ((now - m.last_heartbeat) <=
            static_cast<std::time_t>(LIVENESS_THRESHOLD_SEC))
            ids.push_back(m.peer.get_id());
    }
    return ids;
}

// ---------------------------------------------------------------------------
// Epoch
// ---------------------------------------------------------------------------
void GroupManager::advance_epoch() {
    std::lock_guard lk(mtx);
    auto now = std::time(nullptr);
    for (auto& m : my_group.members) {
        m.epoch_active = (now - m.last_heartbeat) <=
                         static_cast<std::time_t>(LIVENESS_THRESHOLD_SEC);
        m.is_alive     = m.epoch_active;
    }
    my_group.epoch++;
    my_group.epoch_start = now;
}

uint32_t GroupManager::get_epoch() const {
    std::lock_guard lk(mtx);
    return my_group.epoch;
}

} // namespace protocol
