#pragma once

#include <protocol/constants.h>
#include <node.h>
#include <array>
#include <vector>
#include <string>
#include <cstdint>
#include <mutex>
#include <unordered_map>

class PQIdentity;

namespace protocol {

struct InvitationToken {
    std::array<uint8_t, 32> token{};
    std::array<char, NODE_ID_SIZE> inviter_id{};
    std::string inviter_signature;
    int64_t created_at_ms  = 0;
    int64_t expires_at_ms  = 0;
    bool    used           = false;
};

class InvitationManager {
    struct InviterRecord {
        uint32_t count            = 0;
        int64_t  last_invite_ms   = 0;
        int64_t  join_time_ms     = 0;
    };

    std::vector<InvitationToken>                    pending;
    std::unordered_map<std::string, InviterRecord>  records;
    mutable std::recursive_mutex mtx;

public:
    void register_peer(const std::array<char, NODE_ID_SIZE>& id,
                       int64_t join_time_ms);
    bool can_invite(const std::array<char, NODE_ID_SIZE>& inviter_id) const;
    InvitationToken create_token(
        const std::array<char, NODE_ID_SIZE>& inviter_id,
        const std::string& invitee_pubkey_hash,
        PQIdentity& inviter_identity,
        bool bypass_policy = false);
    bool validate_token(const InvitationToken& tok,
                        const std::string& invitee_pubkey_hash,
                        const std::string& inviter_public_bundle) const;
    void mark_used(const std::array<uint8_t, 32>& token_id);
    void cleanup();
};

} // namespace protocol
