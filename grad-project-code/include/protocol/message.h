#pragma once

#include <protocol/constants.h>
#include <cstdint>
#include <array>
#include <string>
#include <vector>

class RSA_wrapper;   // forward declaration

namespace protocol {

// ---------------------------------------------------------------------------
// MessageType — every PDU on the wire is tagged with one of these.
// ---------------------------------------------------------------------------
enum class MessageType : uint8_t {
    // Handshake (mutual PQ auth → shared session secret)
    HANDSHAKE_INIT       = 0x01,
    HANDSHAKE_RESPONSE   = 0x02,
    HANDSHAKE_COMPLETE   = 0x03,

    // Heartbeat
    HEARTBEAT            = 0x10,
    HEARTBEAT_ACK        = 0x11,

    // Group membership
    JOIN_REQUEST         = 0x20,
    JOIN_ACCEPT          = 0x21,
    JOIN_REJECT          = 0x22,
    GROUP_INFO_SYNC      = 0x23,
    MEMBER_ANNOUNCE      = 0x24,
    MEMBER_LEAVE         = 0x25,

    // Invitation
    INVITATION           = 0x30,
    INVITATION_ACK       = 0x31,
    INVITATION_TOKEN     = 0x32,

    // Slot query (group-full propagation)
    SLOT_QUERY           = 0x40,
    SLOT_RESPONSE        = 0x41,

    // Head election (VRF)
    ELECTION_PROPOSE     = 0x50,
    ELECTION_COMMIT      = 0x51,
    ELECTION_RESULT      = 0x52,

    // Gossip
    GOSSIP_SYNC          = 0x60,
    GOSSIP_ACK           = 0x61,
    RANDOM_WALK_REQUEST  = 0x62,
    RANDOM_WALK_RESPONSE = 0x63,

    // Circuit (onion routing)
    CIRCUIT_CREATE       = 0x70,
    CIRCUIT_CREATED      = 0x71,
    CIRCUIT_EXTEND       = 0x72,
    CIRCUIT_EXTENDED     = 0x73,
    CIRCUIT_RELAY        = 0x74,
    CIRCUIT_DESTROY      = 0x75,

    // Application data
    DATA                 = 0x80,
    DATA_ACK             = 0x81,

    // Hidden-node specific
    HIDDEN_INTRODUCE     = 0x90,
    HIDDEN_RENDEZVOUS    = 0x91,
    HIDDEN_DATA          = 0x92,

    // Bandwidth probe
    BANDWIDTH_PROBE      = 0xA0,
    BANDWIDTH_PROBE_ACK  = 0xA1,

    // Reconnection / status / direct NAT hole punching
    STATUS_BEACON        = 0xB0,
    PUNCH_SYNC           = 0xB1,
    PUNCH_ACK            = 0xB2,
    PUNCH_RESULT         = 0xB3,
};

// ---------------------------------------------------------------------------
// Flags (bitfield in the header)
// ---------------------------------------------------------------------------
constexpr uint16_t FLAG_ENCRYPTED   = 0x0001;
constexpr uint16_t FLAG_SIGNED      = 0x0002;
constexpr uint16_t FLAG_CIRCUIT     = 0x0004;
constexpr uint16_t FLAG_PADDED      = 0x0008;
constexpr uint16_t FLAG_HIDDEN      = 0x0010;
constexpr uint16_t FLAG_RECON_PROBE = 0x0200;
constexpr uint16_t FLAG_NAT_ASSIST  = 0x0400;

// ---------------------------------------------------------------------------
// MessageHeader — fixed 82-byte on-wire header.
//
//  Offset  Size  Field
//  ------  ----  -----
//   0       1    version
//   1       1    msg_type
//   2       2    payload_len   (network order)
//   4       4    sequence      (network order)
//   8      32    sender_id
//  40       8    timestamp_ms  (network order)
//  48       2    flags         (network order)
//  50      32    hmac          (SHA-256 HMAC over header[0..49] + payload)
//
// ---------------------------------------------------------------------------
struct MessageHeader {
    uint8_t  version   = PROTOCOL_VERSION;
    uint8_t  msg_type  = 0;
    uint16_t payload_len = 0;
    uint32_t sequence  = 0;
    std::array<char, NODE_ID_SIZE> sender_id{};
    int64_t  timestamp_ms = 0;
    uint16_t flags     = 0;
    std::array<uint8_t, HMAC_SIZE> hmac{};
};

// ---------------------------------------------------------------------------
// Message — header + variable-length payload.
// Provides serialization into the project's fixed-size transport buffers.
// ---------------------------------------------------------------------------
class Message {
public:
    MessageHeader header{};
    std::vector<uint8_t> payload;

    // Factory
    static Message create(MessageType type,
                          const std::array<char, NODE_ID_SIZE>& sender,
                          uint32_t seq);

    // Serialize into a fixed-size buffer (returns total bytes written, 0 on error)
    size_t serialize(char* buffer, size_t buf_size) const;

    // Deserialize from buffer (len = number of received bytes)
    static bool deserialize(const char* buffer, size_t len, Message& out);

    // Compute & set HMAC using a shared AES key (HMAC-SHA256)
    bool compute_hmac(const std::string& key);

    // Verify the HMAC field
    bool verify_hmac(const std::string& key) const;

    // Append raw bytes to payload
    void append(const void* data, size_t len);
    void append_u8(uint8_t v);
    void append_u16(uint16_t v);
    void append_u32(uint32_t v);
    void append_u64(uint64_t v);
    void append_string(const std::string& s);  // length-prefixed (u16 + data)

    // Read helpers (advance pos, return false on overflow)
    static bool read_u8 (const uint8_t* buf, size_t len, size_t& pos, uint8_t&  out);
    static bool read_u16(const uint8_t* buf, size_t len, size_t& pos, uint16_t& out);
    static bool read_u32(const uint8_t* buf, size_t len, size_t& pos, uint32_t& out);
    static bool read_u64(const uint8_t* buf, size_t len, size_t& pos, uint64_t& out);
    static bool read_id (const uint8_t* buf, size_t len, size_t& pos,
                         std::array<char, NODE_ID_SIZE>& out);
    static bool read_string(const uint8_t* buf, size_t len, size_t& pos,
                            std::string& out);
};

} // namespace protocol
