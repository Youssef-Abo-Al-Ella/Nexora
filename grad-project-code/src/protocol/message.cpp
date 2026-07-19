#include <protocol/message.h>
#include <protocol/timing_guard.h>
#include <crypto.h>

#include <winsock2.h>
#include <cstring>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace protocol {

// ---------------------------------------------------------------------------
// Byte-order helpers (work with char* buffers)
// ---------------------------------------------------------------------------
static void put_u8(char* buf, size_t& off, uint8_t v) {
    buf[off++] = static_cast<char>(v);
}
static void put_u16(char* buf, size_t& off, uint16_t v) {
    uint16_t n = htons(v);
    std::memcpy(buf + off, &n, 2); off += 2;
}
static void put_u32(char* buf, size_t& off, uint32_t v) {
    uint32_t n = htonl(v);
    std::memcpy(buf + off, &n, 4); off += 4;
}
static void put_u64(char* buf, size_t& off, uint64_t v) {
    uint64_t n = htonll(v);
    std::memcpy(buf + off, &n, 8); off += 8;
}
static uint8_t  get_u8 (const char* buf, size_t& off) { return static_cast<uint8_t>(buf[off++]); }
static uint16_t get_u16(const char* buf, size_t& off) {
    uint16_t n; std::memcpy(&n, buf + off, 2); off += 2; return ntohs(n);
}
static uint32_t get_u32(const char* buf, size_t& off) {
    uint32_t n; std::memcpy(&n, buf + off, 4); off += 4; return ntohl(n);
}
static uint64_t get_u64(const char* buf, size_t& off) {
    uint64_t n; std::memcpy(&n, buf + off, 8); off += 8; return ntohll(n);
}

// ---------------------------------------------------------------------------
// Message factory
// ---------------------------------------------------------------------------
Message Message::create(MessageType type,
                        const std::array<char, NODE_ID_SIZE>& sender,
                        uint32_t seq) {
    Message m;
    m.header.version      = PROTOCOL_VERSION;
	m.header.msg_type     = static_cast<uint8_t>(type); //will it's already char, but the compiler doesn't know that
    m.header.sequence     = seq;
    m.header.sender_id    = sender;
    m.header.timestamp_ms = now_ms();
    m.header.flags        = 0;
    m.header.hmac         = {};
    return m;
}

// ---------------------------------------------------------------------------
// Serialize
// ---------------------------------------------------------------------------
size_t Message::serialize(char* buffer, size_t buf_size) const {
    size_t total = MSG_HEADER_SIZE + payload.size();
    if (total > buf_size) return 0;

    size_t off = 0;
    put_u8 (buffer, off, header.version);
    put_u8 (buffer, off, header.msg_type);
    put_u16(buffer, off, static_cast<uint16_t>(payload.size()));
    put_u32(buffer, off, header.sequence);
    std::memcpy(buffer + off, header.sender_id.data(), NODE_ID_SIZE); off += NODE_ID_SIZE;
    put_u64(buffer, off, static_cast<uint64_t>(header.timestamp_ms));
    put_u16(buffer, off, header.flags);
    std::memcpy(buffer + off, header.hmac.data(), HMAC_SIZE); off += HMAC_SIZE;

    if (!payload.empty())
        std::memcpy(buffer + off, payload.data(), payload.size());
    off += payload.size();
    return off;
}

// ---------------------------------------------------------------------------
// Deserialize
// ---------------------------------------------------------------------------
bool Message::deserialize(const char* buffer, size_t len, Message& out) {
    if (len < MSG_HEADER_SIZE) return false;

    size_t off = 0;
    out.header.version      = get_u8 (buffer, off);
    out.header.msg_type     = get_u8 (buffer, off);
    out.header.payload_len  = get_u16(buffer, off);
    out.header.sequence     = get_u32(buffer, off);
    std::memcpy(out.header.sender_id.data(), buffer + off, NODE_ID_SIZE); off += NODE_ID_SIZE;
    out.header.timestamp_ms = static_cast<int64_t>(get_u64(buffer, off));
    out.header.flags        = get_u16(buffer, off);
    std::memcpy(out.header.hmac.data(), buffer + off, HMAC_SIZE); off += HMAC_SIZE;

    if (out.header.version != PROTOCOL_VERSION) return false;

    size_t expected = MSG_HEADER_SIZE + out.header.payload_len;
    if (len < expected) return false;

    out.payload.assign(
        reinterpret_cast<const uint8_t*>(buffer + MSG_HEADER_SIZE),
        reinterpret_cast<const uint8_t*>(buffer + MSG_HEADER_SIZE + out.header.payload_len));
    return true;
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 over header[0..49] + payload  (hmac field itself is zeroed)
// ---------------------------------------------------------------------------
bool Message::compute_hmac(const std::string& key) {
    if (key.empty()) return false;

    // Serialize header bytes without HMAC
    char tmp[MSG_HEADER_SIZE];
    size_t off = 0;
    put_u8 (tmp, off, header.version);
    put_u8 (tmp, off, header.msg_type);
    put_u16(tmp, off, static_cast<uint16_t>(payload.size()));
    put_u32(tmp, off, header.sequence);
    std::memcpy(tmp + off, header.sender_id.data(), NODE_ID_SIZE); off += NODE_ID_SIZE;
    put_u64(tmp, off, static_cast<uint64_t>(header.timestamp_ms));
    put_u16(tmp, off, header.flags);
    // Zero the HMAC region
    std::memset(tmp + off, 0, HMAC_SIZE); off += HMAC_SIZE;

    // Concatenate header + payload for HMAC input
    std::string blob(tmp, MSG_HEADER_SIZE);
    blob.append(reinterpret_cast<const char*>(payload.data()), payload.size());

    unsigned int md_len = 0;
    unsigned char md[EVP_MAX_MD_SIZE];
    HMAC(EVP_sha256(),
         key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(blob.data()),
         blob.size(), md, &md_len);
    if (md_len < HMAC_SIZE) return false;
    std::memcpy(header.hmac.data(), md, HMAC_SIZE);
    return true;
}

bool Message::verify_hmac(const std::string& key) const {
    Message copy = *this;
    auto saved = copy.header.hmac;
    if (!copy.compute_hmac(key)) return false;
	return constant_time_compare(saved.data(), copy.header.hmac.data(), HMAC_SIZE); //prevent timing attacks
}

// ---------------------------------------------------------------------------
// Payload append helpers
// ---------------------------------------------------------------------------
void Message::append(const void* data, size_t len) {
    auto p = static_cast<const uint8_t*>(data);
    payload.insert(payload.end(), p, p + len);
}

void Message::append_u8(uint8_t v) { payload.push_back(v); }

void Message::append_u16(uint16_t v) {
    uint16_t n = htons(v);
    append(&n, 2);
}

void Message::append_u32(uint32_t v) {
    uint32_t n = htonl(v);
    append(&n, 4);
}

void Message::append_u64(uint64_t v) {
    uint64_t n = htonll(v);
    append(&n, 8);
}

void Message::append_string(const std::string& s) {
    append_u16(static_cast<uint16_t>(s.size()));
    if (!s.empty()) append(s.data(), s.size());
}

// ---------------------------------------------------------------------------
// Payload read helpers
// ---------------------------------------------------------------------------
bool Message::read_u8(const uint8_t* buf, size_t len, size_t& pos, uint8_t& out) {
    if (pos + 1 > len) return false;
    out = buf[pos++]; return true;
}

bool Message::read_u16(const uint8_t* buf, size_t len, size_t& pos, uint16_t& out) {
    if (pos + 2 > len) return false;
    uint16_t n; std::memcpy(&n, buf + pos, 2); pos += 2;
    out = ntohs(n); return true;
}

bool Message::read_u32(const uint8_t* buf, size_t len, size_t& pos, uint32_t& out) {
    if (pos + 4 > len) return false;
    uint32_t n; std::memcpy(&n, buf + pos, 4); pos += 4;
    out = ntohl(n); return true;
}

bool Message::read_u64(const uint8_t* buf, size_t len, size_t& pos, uint64_t& out) {
    uint32_t hi, lo;
    if (!read_u32(buf, len, pos, hi)) return false;
    if (!read_u32(buf, len, pos, lo)) return false;
    out = (static_cast<uint64_t>(hi) << 32) | lo; return true;
}

bool Message::read_id(const uint8_t* buf, size_t len, size_t& pos,
                      std::array<char, NODE_ID_SIZE>& out) {
    if (pos + NODE_ID_SIZE > len) return false;
    std::memcpy(out.data(), buf + pos, NODE_ID_SIZE); pos += NODE_ID_SIZE;
    return true;
}

bool Message::read_string(const uint8_t* buf, size_t len, size_t& pos,
                          std::string& out) {
    uint16_t slen;
    if (!read_u16(buf, len, pos, slen)) return false;
    if (pos + slen > len) return false;
    out.assign(reinterpret_cast<const char*>(buf + pos), slen);
    pos += slen;
    return true;
}

} // namespace protocol
