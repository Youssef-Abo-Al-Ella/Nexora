#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <string>

namespace protocol {

// ---------------------------------------------------------------------------
// Group Configuration
// ---------------------------------------------------------------------------
constexpr size_t   MAX_GROUP_SIZE            = 8;     // max peers per group
constexpr size_t   MAX_CHILD_GROUPS_PER_PARENT = 7;   // max child groups under one parent group
constexpr size_t   MIN_GROUP_SIZE            = 3;     // min for meaningful election
constexpr size_t   GROUP_LEVELS_KNOWN        = 2;     // each peer knows 2 levels up/down

// ---------------------------------------------------------------------------
// Epoch & Head Election
// ---------------------------------------------------------------------------
constexpr uint32_t EPOCH_DURATION_SEC        = 300;   // 5 min per epoch
constexpr uint32_t HEAD_ELECTION_TIMEOUT_SEC = 30;    // timeout for election round

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------
constexpr uint32_t HEARTBEAT_INTERVAL_SEC    = 3;     // demo-friendly cadence
constexpr uint32_t LIVENESS_THRESHOLD_SEC    = 10;    // dead after a few missed beats
constexpr uint32_t HEARTBEAT_JITTER_MS       = 600;   // random jitter (anti-timing)

// ---------------------------------------------------------------------------
// Reconnection / NAT hole punching
// ---------------------------------------------------------------------------
constexpr uint32_t RECONNECT_SWEEP_INTERVAL_SEC        = 5;
constexpr uint32_t RECONNECT_SWEEP_JITTER_MS           = 600;
constexpr uint32_t ISOLATION_WINDOW_SEC                = 12;
constexpr uint32_t PUNCH_RETRY_COOLDOWN_MS             = 1500;
constexpr uint32_t HANDSHAKE_RETRY_COOLDOWN_MS         = 2000;
constexpr uint32_t PARENT_RETRY_BEFORE_GRANDPARENT     = 3;
constexpr uint32_t RELATION_ACTIVE_TIMEOUT_SEC         = 20;

// ---------------------------------------------------------------------------
// Invitation / Anti-Sybil
// ---------------------------------------------------------------------------
constexpr uint32_t MAX_INVITES_PER_PEER      = 2;     // max invites to own group
constexpr uint32_t MIN_AGE_FOR_INVITE_SEC    = 600;   // 10 min age before inviting
constexpr uint32_t INVITE_COOLDOWN_SEC       = 120;   // 2 min between invitations
constexpr uint32_t JOIN_WINDOW_SEC           = 60;    // invitee has 60 s to join
constexpr uint32_t SLOT_QUERY_TTL            = 4;     // max hops for slot search

// ---------------------------------------------------------------------------
// Gossip
// ---------------------------------------------------------------------------
constexpr uint32_t GOSSIP_INTERVAL_SEC       = 12;    // sync period
constexpr uint32_t GOSSIP_MAX_ENTRIES        = 16;    // entries per sync message
constexpr uint32_t RANDOM_WALK_MAX_HOPS      = 6;     // max random walk depth
constexpr uint32_t GOSSIP_RATE_LIMIT_PER_MIN = 10;    // per-peer rate limit
constexpr uint32_t RANDOM_WALK_REPLAY_WINDOW_SEC = 180;
constexpr uint32_t RANDOM_WALK_DELAY_JITTER_MS   = 75;
constexpr uint8_t  RANDOM_WALK_FORWARD_PROB_PCT  = 70;

// ---------------------------------------------------------------------------
// Circuit / Onion Routing
// ---------------------------------------------------------------------------
constexpr size_t   CIRCUIT_MIN_HOPS          = 3;
constexpr size_t   CIRCUIT_MAX_HOPS          = 7;
constexpr uint32_t CIRCUIT_TIMEOUT_SEC       = 120;   // create timeout
constexpr uint32_t CIRCUIT_LIFETIME_SEC      = 600;   // rebuild interval
constexpr size_t   CIRCUIT_CELL_SIZE         = 512;   // fixed cell size (anti-analysis)
constexpr uint32_t NORMALIZED_EGRESS_INTERVAL_MS = 50; // constant egress cadence
constexpr uint32_t COVER_TRAFFIC_INTERVAL_MS = 500;   // cover-traffic cadence
constexpr uint32_t COVER_TRAFFIC_JITTER_MS   = 200;

// ---------------------------------------------------------------------------
// Timing Guard
// ---------------------------------------------------------------------------
constexpr uint32_t MIN_RELAY_DELAY_MS        = 10;    // min added latency
constexpr uint32_t MAX_RELAY_DELAY_MS        = 100;   // max added latency
constexpr size_t   PADDING_BLOCK_SIZE        = 128;   // pad to this granularity

// ---------------------------------------------------------------------------
// Protocol Wire Format
// ---------------------------------------------------------------------------
constexpr uint8_t  PROTOCOL_VERSION          = 1;
constexpr size_t   NODE_ID_SIZE              = 32;
constexpr size_t   HMAC_SIZE                 = 32;    // SHA-256 HMAC
constexpr size_t   AES_KEY_SIZE              = 32;    // AES-256
constexpr size_t   AES_IV_SIZE               = 16;
constexpr bool     DEMO_WIRE_ENCRYPT_DEFAULT = true;
constexpr uint32_t BOOTSTRAP_CHALLENGE_WINDOW_SEC = 30;
constexpr uint32_t BOOTSTRAP_REPLAY_WINDOW_SEC = 30;
constexpr uint32_t BOOTSTRAP_REPLAY_SWEEP_INTERVAL_SEC = 5;
constexpr size_t   BOOTSTRAP_KEM_LEN_FIELD_SIZE = 2;
constexpr size_t   BOOTSTRAP_HMAC_SIZE       = HMAC_SIZE;

// Header: ver(1) + type(1) + payload_len(2) + seq(4) + sender_id(32) +
//         timestamp(8) + flags(2) + hmac(32) = 82 bytes
constexpr size_t   MSG_HEADER_SIZE           = 82;

// ---------------------------------------------------------------------------
// Bandwidth
// ---------------------------------------------------------------------------
constexpr uint32_t MIN_RELAY_BANDWIDTH_KBPS  = 256;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
inline std::string id_to_hex(const std::array<char, NODE_ID_SIZE>& a) {
    static const char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(NODE_ID_SIZE * 2);
    for (auto c : a) {
        auto uc = static_cast<unsigned char>(c);
        result += hex[uc >> 4];
        result += hex[uc & 0x0F];
    }
    return result;
}

inline bool hex_to_id(const std::string& hex,
                      std::array<char, NODE_ID_SIZE>& out) {
    if (hex.size() != NODE_ID_SIZE * 2) return false;
    for (size_t i = 0; i < NODE_ID_SIZE; ++i) {
        auto hi = hex[i * 2], lo = hex[i * 2 + 1];
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + c - 'a';
            if (c >= 'A' && c <= 'F') return 10 + c - 'A';
            return -1;
        };
        int h = nib(hi), l = nib(lo);
        if (h < 0 || l < 0) return false;
        out[i] = static_cast<char>((h << 4) | l);
    }
    return true;
}

} // namespace protocol
