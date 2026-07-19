#include <protocol/invitation.h>
#include <protocol/timing_guard.h>
#include <crypto.h>

#include <openssl/rand.h>
#include <algorithm>
#include <cstring>

#ifndef NDEBUG
#include <log.h>
#endif

namespace protocol {

void InvitationManager::register_peer(
    const std::array<char, NODE_ID_SIZE>& id, int64_t join_time_ms) {
    std::lock_guard lk(mtx);
    auto key = id_to_hex(id);
    if (records.find(key) == records.end())
        records[key] = InviterRecord{0, 0, join_time_ms};
}

bool InvitationManager::can_invite(
    const std::array<char, NODE_ID_SIZE>& inviter_id) const {
    std::lock_guard lk(mtx);
    auto key = id_to_hex(inviter_id);
    auto it = records.find(key);
    if (it == records.end()) return false;

    const auto& rec = it->second;
    int64_t cur = now_ms();

    int64_t age_ms = cur - rec.join_time_ms;
    if (age_ms < static_cast<int64_t>(MIN_AGE_FOR_INVITE_SEC) * 1000)
        return false;
    if (rec.count >= MAX_INVITES_PER_PEER)
        return false;
    if (rec.last_invite_ms > 0) {
        int64_t elapsed = cur - rec.last_invite_ms;
        if (elapsed < static_cast<int64_t>(INVITE_COOLDOWN_SEC) * 1000)
            return false;
    }
    return true;
}

InvitationToken InvitationManager::create_token(
    const std::array<char, NODE_ID_SIZE>& inviter_id,
    const std::string& invitee_pubkey_hash,
    PQIdentity& inviter_identity,
    bool bypass_policy) {

    InvitationToken tok;
    std::lock_guard lk(mtx);

    if (!bypass_policy && !can_invite(inviter_id)) return tok;

    RAND_bytes(tok.token.data(), static_cast<int>(tok.token.size()));
    tok.inviter_id    = inviter_id;
    tok.created_at_ms = now_ms();
    tok.expires_at_ms = tok.created_at_ms
                        + static_cast<int64_t>(JOIN_WINDOW_SEC) * 1000;

    std::string sign_data(reinterpret_cast<const char*>(tok.token.data()),
                          tok.token.size());
    sign_data += invitee_pubkey_hash;
    tok.inviter_signature = inviter_identity.sign_message(sign_data);

    auto key = id_to_hex(inviter_id);
    records[key].count++;
    records[key].last_invite_ms = tok.created_at_ms;
    pending.push_back(tok);

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Token created by " + id_to_hex(inviter_id),
        "InvitationManager::create_token", INFO);
#endif
    return tok;
}

bool InvitationManager::validate_token(
    const InvitationToken& tok,
    const std::string& invitee_pubkey_hash,
    const std::string& inviter_public_bundle) const {

    if (inviter_public_bundle.empty()) return false;
    if (now_ms() > tok.expires_at_ms) return false;

    std::string sign_data(reinterpret_cast<const char*>(tok.token.data()),
                          tok.token.size());
    sign_data += invitee_pubkey_hash;
    return PQIdentity::verify_message(sign_data, tok.inviter_signature, inviter_public_bundle);
}

void InvitationManager::mark_used(const std::array<uint8_t, 32>& token_id) {
    std::lock_guard lk(mtx);
    for (auto& t : pending) {
        if (constant_time_compare(t.token.data(), token_id.data(), 32)) {
            t.used = true;
            return;
        }
    }
}

void InvitationManager::cleanup() {
    std::lock_guard lk(mtx);
    int64_t cur = now_ms();
    pending.erase(
        std::remove_if(pending.begin(), pending.end(),
                       [cur](const InvitationToken& t) {
                           return t.used || cur > t.expires_at_ms;
                       }),
        pending.end());
}

} // namespace protocol
