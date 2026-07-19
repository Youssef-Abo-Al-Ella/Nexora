#include <protocol/peer_router.h>
#include <protocol/hidden_service_fixture.h>
#include <protocol/timing_guard.h>
#include <DHT/DHTManager.h>
#include <resources.h>

#include <winsock2.h>
#include <cstring>
#include <chrono>
#include <algorithm>
#include <thread>
#include <sstream>
#include <unordered_set>
#include <openssl/hmac.h>

#ifndef NDEBUG
#include <log.h>
#endif

namespace protocol {

namespace {
constexpr const char* BOOTSTRAP_KEY_SALT = "peer-router-bootstrap";
constexpr const char* BOOTSTRAP_ENCRYPTION_INFO = "bootstrap-encryption";
constexpr const char* BOOTSTRAP_AUTH_INFO = "bootstrap-authentication";
constexpr const char* TRANSPORT_KEY_SALT = "peer-router-transport";
constexpr const char* TRANSPORT_ENCRYPTION_INFO = "payload-encryption";
constexpr const char* TRANSPORT_AUTH_INFO = "payload-authentication";

size_t random_inclusive_size_t(size_t min_value, size_t max_value) {
    if (max_value <= min_value) {
        return min_value;
    }

    const std::string bytes = random_bytes(sizeof(uint64_t));
    uint64_t value = 0;
    std::memcpy(&value,
                bytes.data(),
                std::min(bytes.size(), sizeof(value)));
    return min_value + static_cast<size_t>(value % (max_value - min_value + 1));
}

void secure_shuffle_path(std::vector<node>& values) {
    if (values.size() < 2U) {
        return;
    }

    for (size_t i = values.size(); i > 1U; --i) {
        const size_t swap_index = random_inclusive_size_t(0U, i - 1U);
        std::swap(values[i - 1U], values[swap_index]);
    }
}

std::string append_len_prefixed(std::string& out, const std::string& value) {
    out += std::to_string(value.size());
    out.push_back(':');
    out += value;
    return out;
}

std::string build_transcript(std::initializer_list<std::string> parts) {
    std::string out;
    for (const auto& part : parts) {
        append_len_prefixed(out, part);
    }
    return out;
}

bool fill_true_random_bytes(char* buffer, const size_t len) {
    if (len == 0) {
        return true;
    }
    return RAND_bytes(reinterpret_cast<unsigned char*>(buffer),
                      static_cast<int>(len)) == 1;
}

bool serialize_message_with_random_padding(const Message& msg,
                                           const size_t target_size,
                                           std::string& out) {
    if (target_size == 0 || target_size > BUFFER_SIZE) {
        return false;
    }

    char message_buffer[BUFFER_SIZE]{};
    const size_t serialized_len = msg.serialize(message_buffer, target_size);
    if (serialized_len == 0 || serialized_len > target_size) {
        return false;
    }

    out.assign(message_buffer, serialized_len);
    if (serialized_len == target_size) {
        return true;
    }

    const size_t padding_len = target_size - serialized_len;
    const size_t start = out.size();
    out.resize(target_size);
    return fill_true_random_bytes(out.data() + start, padding_len);
}

bool is_plaintext_handshake(const MessageType type) {
    return type == MessageType::HANDSHAKE_INIT ||
           type == MessageType::HANDSHAKE_RESPONSE ||
           type == MessageType::HANDSHAKE_COMPLETE;
}

bool is_zero_id(const std::array<char, NODE_ID_SIZE>& id) {
    return std::all_of(id.begin(), id.end(), [](const char byte) {
        return byte == 0;
    });
}

bool compute_hmac_bytes(const std::string& key,
                        const std::string& data,
                        std::array<uint8_t, HMAC_SIZE>& out) {
    unsigned int md_len = 0;
    unsigned char md[EVP_MAX_MD_SIZE];
    HMAC(EVP_sha256(),
         key.data(),
         static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()),
         data.size(),
         md,
         &md_len);
    if (md_len < HMAC_SIZE) {
        return false;
    }
    std::memcpy(out.data(), md, HMAC_SIZE);
    return true;
}
}

// ---------------------------------------------------------------------------
// Construction / destruction
// ---------------------------------------------------------------------------
PeerRouter::PeerRouter(
    const std::array<char, NODE_ID_SIZE>& my_node_id,
    sock* sock, database* pdb, PQIdentity* pq_identity,
    DHTManager* pdht, ExeResourceManager* pres)
    : socket(sock), db(pdb), identity(pq_identity), dht(pdht), resources(pres),
      group_mgr(my_node_id),
      circuit_mgr(pq_identity),
      hidden_mgr(&circuit_mgr),
      my_id(my_node_id) {}

PeerRouter::~PeerRouter() { stop(); }

void PeerRouter::ensure_local_identities() {
    if (identity && !identity->is_initialized()) {
        identity->generate();
    }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
bool PeerRouter::bootstrap() {
    if (!resources) return false;

    // Try to read bootstrap data from exe resources.
    std::string bs = resources->get_resource("BOOTSTRAP", true);
    if (bs.empty()) {
#ifndef NDEBUG
        LogFile::getInstance().write(
            "No BOOTSTRAP resource found", "PeerRouter::bootstrap", WARNING);
#endif
        return false;
    }

    // Expected format:
    //   group_id_hex|head_ip|head_port|head_pubkey_pem
    // Parsed and stored into the group manager.
    // (Full implementation would parse and set up initial group state.)
#ifndef NDEBUG
    LogFile::getInstance().write(
        "Bootstrap data loaded (" + std::to_string(bs.size()) + " bytes)",
        "PeerRouter::bootstrap", INFO);
#endif
    return true;
}

bool PeerRouter::create_network() {
    ensure_local_identities();
    // This node becomes the root head of a new single-member group.
    std::array<char, NODE_ID_SIZE> gid{};
    const std::string public_bundle = identity ? identity->serialize_public_bundle() : std::string{};
    std::string seed = public_bundle + std::to_string(now_ms());
    std::string hash = sha256::hash(seed);
    hex_to_id(hash, gid);

    group_mgr.set_group_id(gid);
    group_mgr.set_head(my_id);
    // Add self as first member
    node self;
    self.set_node_id(my_id);
    self.set_ip(static_cast<uint32_t>(0x7f000001U));
    self.set_port(socket ? socket->get_local_port() : 0);
    self.set_public_key(public_bundle);
    self.set_last_seen();
    group_mgr.add_member(self);

    invitation_mgr.register_peer(my_id, now_ms());
    record_event("created network group=" + id_to_hex(gid) +
                 " udp=" + std::to_string(socket ? socket->get_local_port() : 0));

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Network created. Group " + id_to_hex(gid),
        "PeerRouter::create_network", INFO);
#endif
    return true;
}

bool PeerRouter::join_network(const node& contact,
                               const InvitationToken& token) {
    ensure_local_identities();
    pending_join_contact = contact;
    pending_join_contact_valid = true;
    pending_join_token = token;
    pending_join_token_valid = true;
    if (contact.get_public_key().empty()) {
        record_event("join_network missing contact bundle");
        return false;
    }

    return send_handshake_init(
        contact.get_ip(),
        contact.get_port(),
        contact.get_public_key(),
        is_zero_id(contact.get_id()) ? std::string{} : id_to_hex(contact.get_id()));
}

// ---------------------------------------------------------------------------
// Main event loop
// ---------------------------------------------------------------------------
void PeerRouter::run() {
    if (running.exchange(true)) {
        return;
    }
    if (socket) {
        socket->set_keepalive_paused(true);
    }
    heartbeat_mgr.start();
    {
        std::lock_guard lk(worker_mtx);
        workers.clear();
        workers.emplace_back(&PeerRouter::recv_loop, this);
        workers.emplace_back(&PeerRouter::heartbeat_loop, this);
        workers.emplace_back(&PeerRouter::epoch_loop, this);
        workers.emplace_back(&PeerRouter::gossip_loop, this);
        workers.emplace_back(&PeerRouter::transport_normalization_loop, this);
        workers.emplace_back(&PeerRouter::circuit_maint_loop, this);
        workers.emplace_back(&PeerRouter::reconnect_loop, this);
    }

    if (hidden_mgr.is_hidden()) {
        hidden_mgr.start();
    }

    // Block until stopped
    {
        std::lock_guard lk(worker_mtx);
        for (auto& t : workers)
            if (t.joinable()) t.join();
        workers.clear();
    }
    if (socket) {
        socket->set_keepalive_paused(false);
    }
    running = false;
}

void PeerRouter::stop() {
    if (!running.exchange(false)) {
        heartbeat_mgr.stop();
        hidden_mgr.stop();
        if (socket) {
            socket->set_keepalive_paused(false);
        }
        return;
    }
    heartbeat_mgr.stop();
    hidden_mgr.stop();
    {
        std::lock_guard lk(normalized_send_mtx);
        normalized_send_queue.clear();
    }
    if (socket) {
        socket->set_keepalive_paused(false);
    }
}

// ---------------------------------------------------------------------------
// Receive loop — read UDP datagrams and dispatch.
// ---------------------------------------------------------------------------
void PeerRouter::recv_loop() {
    char buffer[BUFFER_SIZE]{};
    while (running) {
        unsigned int src_ip = 0;
        unsigned short src_port = 0;
        size_t bytes_received = 0;
        if (!socket->recv_data(buffer, &src_ip, &src_port, &bytes_received))
            continue;

        Message msg;
        std::string endpoint_session_key;
        const bool have_endpoint_session =
            lookup_endpoint_session_key(src_ip, src_port, endpoint_session_key);

        bool decoded = false;
        if (have_endpoint_session) {
            decoded = decrypt_datagram_to_message(
                buffer, bytes_received, endpoint_session_key, msg);
        } else {
            decoded = decrypt_bootstrap_datagram_to_message(
                buffer, bytes_received, msg);
        }
        if (!decoded) {
            continue;
        }

        if (msg.header.version != PROTOCOL_VERSION) {
#ifndef NDEBUG
            LogFile::getInstance().write(
                "Transport protection failed from endpoint " +
                std::to_string(src_ip) + ":" + std::to_string(src_port),
                "PeerRouter::recv_loop", WARNING);
#endif
            continue;
        }

        dispatch(msg, src_ip, src_port);
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------
void PeerRouter::dispatch(const Message& msg,
                           uint32_t src_ip, uint16_t src_port) {
    auto type = static_cast<MessageType>(msg.header.msg_type);

    switch (type) {
    case MessageType::HANDSHAKE_INIT:
        on_handshake_init(msg, src_ip, src_port); break;
    case MessageType::HANDSHAKE_RESPONSE:
        on_handshake_response(msg, src_ip, src_port); break;
    case MessageType::HEARTBEAT:
        on_heartbeat(msg); break;
    case MessageType::JOIN_REQUEST:
        on_join_request(msg, src_ip, src_port); break;
    case MessageType::JOIN_ACCEPT:
        on_join_accept(msg); break;
    case MessageType::MEMBER_ANNOUNCE:
        on_member_announce(msg); break;
    case MessageType::SLOT_QUERY:
        on_slot_query(msg, src_ip, src_port); break;
    case MessageType::SLOT_RESPONSE:
        on_slot_response(msg); break;
    case MessageType::ELECTION_PROPOSE:
        on_election_propose(msg); break;
    case MessageType::ELECTION_RESULT:
        on_election_result(msg); break;
    case MessageType::GOSSIP_SYNC:
        on_gossip_sync(msg); break;
    case MessageType::RANDOM_WALK_REQUEST:
        on_random_walk(msg, src_ip, src_port); break;
    case MessageType::RANDOM_WALK_RESPONSE:
        on_random_walk_response(msg); break;
    case MessageType::CIRCUIT_CREATE:
        on_circuit_create(msg, src_ip, src_port); break;
    case MessageType::CIRCUIT_CREATED:
        on_circuit_created(msg); break;
    case MessageType::CIRCUIT_EXTEND:
        on_circuit_extend(msg, src_ip, src_port); break;
    case MessageType::CIRCUIT_EXTENDED:
        on_circuit_extended(msg, src_ip, src_port); break;
    case MessageType::CIRCUIT_RELAY:
        on_circuit_relay(msg); break;
    case MessageType::CIRCUIT_DESTROY:
        on_circuit_destroy(msg); break;
    case MessageType::DATA:
        on_data(msg); break;
    case MessageType::HIDDEN_INTRODUCE:
        on_hidden_introduce(msg, src_ip, src_port); break;
    case MessageType::HIDDEN_RENDEZVOUS:
        on_hidden_rendezvous(msg, src_ip, src_port); break;
    case MessageType::STATUS_BEACON:
        on_status_beacon(msg, src_ip, src_port); break;
    case MessageType::PUNCH_SYNC:
        on_punch_sync(msg, src_ip, src_port); break;
    case MessageType::PUNCH_ACK:
        on_punch_ack(msg, src_ip, src_port); break;
    case MessageType::PUNCH_RESULT:
        on_punch_result(msg, src_ip, src_port); break;
    default:
#ifndef NDEBUG
        LogFile::getInstance().write(
            "Unknown message type 0x" +
            std::to_string(msg.header.msg_type),
            "PeerRouter::dispatch", WARNING);
#endif
        break;
    }
}

// ---------------------------------------------------------------------------
// Handshake — authenticated PQ identity exchange + ML-KEM session key setup.
// ---------------------------------------------------------------------------
void PeerRouter::on_handshake_init(const Message& msg,
                                    uint32_t ip, uint16_t port) {
    record_event("recv handshake_init from " + id_to_hex(msg.header.sender_id) +
                 " payload=" + std::to_string(msg.payload.size()));
    size_t pos = 0;
    std::string peer_bundle;
    std::string nonce;
    uint64_t challenge_timestamp_raw = 0;
    std::string request_kem_ciphertext;
    std::string signature;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, peer_bundle)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, nonce)
        || !Message::read_u64(msg.payload.data(), msg.payload.size(), pos, challenge_timestamp_raw)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, request_kem_ciphertext)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, signature)) {
        record_event("reject handshake_init malformed");
        return;
    }
    const int64_t challenge_timestamp_ms =
        static_cast<int64_t>(challenge_timestamp_raw);
    if (!is_bootstrap_challenge_fresh(challenge_timestamp_ms)) {
        record_event("reject handshake_init timestamp");
        return;
    }

    const std::string init_transcript = build_transcript({
        "HS1",
        id_to_hex(msg.header.sender_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        peer_bundle,
        request_kem_ciphertext
    });
    if (!PQIdentity::verify_message(init_transcript, signature, peer_bundle)) {
        record_event("reject handshake_init signature");
        return;
    }
    if (!accept_bootstrap_replay_marker(peer_bundle, nonce, challenge_timestamp_ms)) {
        record_event("reject handshake_init replay");
        return;
    }

    std::string response_kem_ciphertext;
    std::string shared_secret;
    if (!PQIdentity::encapsulate_to_bundle(peer_bundle, response_kem_ciphertext, shared_secret)) {
        record_event("reject handshake_init encapsulate");
        return;
    }

    const std::string my_bundle = identity ? identity->serialize_public_bundle() : std::string{};
    const std::string response_transcript = build_transcript({
        "HS2",
        id_to_hex(msg.header.sender_id),
        id_to_hex(my_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        peer_bundle,
        my_bundle,
        response_kem_ciphertext
    });
    const std::string response_sig = identity ? identity->sign_message(response_transcript) : std::string{};
    const std::string session_key = PQIdentity::hkdf_sha256(
        shared_secret, nonce, response_transcript, AES_KEY_SIZE);
    if (session_key.size() != AES_KEY_SIZE) {
        record_event("reject handshake_init session-key");
        return;
    }
    remember_session(msg.header.sender_id, ip, port, session_key, peer_bundle);

    // Build response
    Message resp = Message::create(MessageType::HANDSHAKE_RESPONSE,
                                   my_id, next_seq());
    resp.append_string(my_bundle);
    resp.append_string(nonce);
    resp.append_u64(challenge_timestamp_raw);
    resp.append_string(response_kem_ciphertext);
    resp.append_string(response_sig);
    record_event("send handshake_response to " + id_to_hex(msg.header.sender_id) +
                 " payload=" + std::to_string(resp.payload.size()));
    if (!send_bootstrap_datagram(resp, ip, port, response_kem_ciphertext, shared_secret)) {
        record_event("send handshake_response failed");
    }
}

void PeerRouter::on_handshake_response(const Message& msg,
                                        uint32_t ip, uint16_t port) {
    record_event("recv handshake_response from " + id_to_hex(msg.header.sender_id) +
                 " payload=" + std::to_string(msg.payload.size()));
    size_t pos = 0;
    std::string peer_bundle;
    std::string nonce;
    uint64_t challenge_timestamp_raw = 0;
    std::string kem_ciphertext;
    std::string signature;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, peer_bundle)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, nonce)
        || !Message::read_u64(msg.payload.data(), msg.payload.size(), pos, challenge_timestamp_raw)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, kem_ciphertext)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, signature)) {
        record_event("reject handshake_response malformed");
        return;
    }
    const int64_t challenge_timestamp_ms =
        static_cast<int64_t>(challenge_timestamp_raw);
    if (!is_bootstrap_challenge_fresh(challenge_timestamp_ms)) {
        record_event("reject handshake_response timestamp");
        return;
    }

    PendingHandshakeState pending_state;
    {
        std::lock_guard lk(bootstrap_mtx);
        auto pending_it = pending_handshakes.find(nonce);
        if (pending_it == pending_handshakes.end()) {
            record_event("reject handshake_response nonce");
            return;
        }
        pending_state = pending_it->second;
    }
    const auto peer_key = id_to_hex(msg.header.sender_id);
    if (pending_state.challenge_timestamp_ms != challenge_timestamp_ms) {
        record_event("reject handshake_response challenge");
        return;
    }
    if (!pending_state.expected_peer_id_hex.empty() &&
        pending_state.expected_peer_id_hex != peer_key) {
        record_event("reject handshake_response peer-id");
        return;
    }
    if (!pending_state.expected_peer_bundle.empty() &&
        pending_state.expected_peer_bundle != peer_bundle) {
        record_event("reject handshake_response peer-bundle");
        return;
    }

    const std::string my_bundle = identity ? identity->serialize_public_bundle() : std::string{};
    const std::string response_transcript = build_transcript({
        "HS2",
        id_to_hex(my_id),
        id_to_hex(msg.header.sender_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        my_bundle,
        peer_bundle,
        kem_ciphertext
    });
    if (!PQIdentity::verify_message(response_transcript, signature, peer_bundle)) {
        record_event("reject handshake_response signature");
        return;
    }

    std::string shared_secret;
    if (!identity || !identity->decapsulate(kem_ciphertext, shared_secret)) {
        record_event("reject handshake_response decapsulate");
        return;
    }
    if (!accept_bootstrap_replay_marker(peer_bundle, nonce, challenge_timestamp_ms)) {
        record_event("reject handshake_response replay");
        return;
    }

    const std::string session_key = PQIdentity::hkdf_sha256(
        shared_secret, nonce, response_transcript, AES_KEY_SIZE);
    if (session_key.size() != AES_KEY_SIZE) {
        record_event("reject handshake_response session-key");
        return;
    }
    remember_session(msg.header.sender_id, ip, port, session_key, peer_bundle);
    {
        std::lock_guard lk(bootstrap_mtx);
        pending_handshakes.erase(nonce);
    }
    record_event("accepted handshake_response from " + peer_key);

    if (pending_join_contact_valid &&
        pending_join_token_valid &&
        pending_join_contact.get_public_key() == peer_bundle) {
        pending_join_contact.set_node_id(msg.header.sender_id);

        Message jr = Message::create(MessageType::JOIN_REQUEST, my_id, next_seq());
        jr.append(pending_join_token.inviter_id.data(), NODE_ID_SIZE);
        jr.append(pending_join_token.token.data(), 32);
        jr.append_u64(static_cast<uint64_t>(pending_join_token.created_at_ms));
        jr.append_u64(static_cast<uint64_t>(pending_join_token.expires_at_ms));
        jr.append_string(pending_join_token.inviter_signature);
        jr.append_string(my_bundle);
        const std::string jr_sig = identity
            ? identity->sign_message(build_transcript({
                "JR1",
                std::string(reinterpret_cast<const char*>(pending_join_token.token.data()),
                            pending_join_token.token.size()),
                my_bundle,
                id_to_hex(my_id)
            }))
            : std::string{};
        jr.append_string(jr_sig);
        jr.header.flags |= FLAG_SIGNED;
        record_event("send join_request to " + pending_join_contact.endpoint_string() +
                     " payload=" + std::to_string(jr.payload.size()) +
                     " session=1");
        if (send_to(jr, pending_join_contact.get_ip(), pending_join_contact.get_port())) {
            pending_join_token_valid = false;
        }
    }
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------
void PeerRouter::on_heartbeat(const Message& msg) {
    if (msg.payload.size() < 14) return;
    size_t pos = 0;
    uint32_t epoch = 0, uptime = 0, bw = 0;
    uint16_t members = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, epoch);
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, uptime);
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, bw);
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, members);

    heartbeat_mgr.process(msg.header.sender_id, epoch, uptime, bw);
    group_mgr.update_heartbeat(msg.header.sender_id, bw);

    {
        std::lock_guard lk(reconnect_mtx);
        auto& st = reconnect_states[id_to_hex(msg.header.sender_id)];
        st.status = PeerStatus::ONLINE;
        st.last_seen_ms = now_ms();
    }
}

// ---------------------------------------------------------------------------
// Join
// ---------------------------------------------------------------------------
void PeerRouter::on_join_request(const Message& msg,
                                  uint32_t ip, uint16_t port) {
    record_event("recv join_request from " + id_to_hex(msg.header.sender_id) +
                 " payload=" + std::to_string(msg.payload.size()));
    if (msg.payload.size() < NODE_ID_SIZE + 32 + 16 + 2) return;

    size_t pos = 0;
    std::array<char, NODE_ID_SIZE> inviter_id{};
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, inviter_id);

    std::array<uint8_t, 32> token{};
    std::memcpy(token.data(), msg.payload.data() + pos, 32); pos += 32;

    uint64_t created_at = 0;
    uint64_t expires_at = 0;
    Message::read_u64(msg.payload.data(), msg.payload.size(), pos, created_at);
    Message::read_u64(msg.payload.data(), msg.payload.size(), pos, expires_at);

    std::string inviter_signature;
    std::string peer_bundle;
    std::string join_signature;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, inviter_signature)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, peer_bundle)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, join_signature)) {
        record_event("reject join_request malformed");
        return;
    }

    const std::string join_transcript = build_transcript({
        "JR1",
        std::string(reinterpret_cast<const char*>(token.data()), token.size()),
        peer_bundle,
        id_to_hex(msg.header.sender_id)
    });
    if (!PQIdentity::verify_message(join_transcript, join_signature, peer_bundle)) {
        record_event("reject join_request signature");
        return;
    }

    // Verify the inviter is a member
    if (!group_mgr.is_member(inviter_id)) {
        record_event("reject join_request inviter-not-member");
        return;
    }

    std::string inviter_bundle;
    for (const auto& member : group_mgr.get_info().members) {
        if (member.peer.get_id() == inviter_id) {
            inviter_bundle = member.peer.get_public_key();
            break;
        }
    }
    if (inviter_bundle.empty()) {
        record_event("reject join_request missing-inviter-bundle");
        return;
    }

    InvitationToken full_token;
    full_token.inviter_id = inviter_id;
    full_token.token = token;
    full_token.created_at_ms = static_cast<int64_t>(created_at);
    full_token.expires_at_ms = static_cast<int64_t>(expires_at);
    full_token.inviter_signature = inviter_signature;
    const std::string invitee_bundle_hash = PQIdentity::bundle_hash(peer_bundle);
    if (!invitation_mgr.validate_token(full_token, invitee_bundle_hash, inviter_bundle)) {
        record_event("reject join_request invalid-token");
        return;
    }

    // Check capacity
    if (group_mgr.is_full()) {
        record_event("join_request group-full");
        // Send SLOT_QUERY downward
        Message sq = Message::create(MessageType::SLOT_QUERY, my_id, next_seq());
        sq.append(msg.header.sender_id.data(), NODE_ID_SIZE);
        sq.append_u8(static_cast<uint8_t>(SLOT_QUERY_TTL));
        sq.append_u8(0);
        sq.append_u16(1);

        for (const auto& child : group_mgr.get_info().children)
            send_to(sq, child.head_ip, child.head_port);
        return;
    }

    // Add the new peer
    node new_peer;
    new_peer.set_node_id(msg.header.sender_id);
    new_peer.set_ip(ip);
    new_peer.set_port(port);
    new_peer.set_public_key(peer_bundle);
    new_peer.set_last_seen();

    if (group_mgr.add_member(new_peer)) {
        invitation_mgr.register_peer(msg.header.sender_id, now_ms());
        invitation_mgr.mark_used(token);
        peer_public_bundles[id_to_hex(msg.header.sender_id)] = peer_bundle;
        record_event("accepted join_request from " + id_to_hex(msg.header.sender_id));

        // Send JOIN_ACCEPT
        Message ja = Message::create(MessageType::JOIN_ACCEPT, my_id, next_seq());
        ja.append(group_mgr.get_info().group_id.data(), NODE_ID_SIZE);
        ja.append_u32(group_mgr.get_epoch());
        ja.append_u16(static_cast<uint16_t>(group_mgr.member_count()));
        for (const auto& member : group_mgr.get_info().members) {
            ja.append_string(member.peer.to_string());
        }
        record_event("send join_accept to " + id_to_hex(msg.header.sender_id) +
                     " payload=" + std::to_string(ja.payload.size()) +
                     " members=" + std::to_string(group_mgr.member_count()));
        send_to(ja, ip, port);

        // Announce new member to all group peers
        for (const auto& m : group_mgr.get_info().members) {
            if (m.peer.get_id() == msg.header.sender_id || m.peer.get_id() == my_id) {
                continue;
            }

            Message ma = Message::create(MessageType::MEMBER_ANNOUNCE, my_id, next_seq());
            ma.append_string(new_peer.to_string());
            send_to_peer(ma, m.peer.get_id());
        }
    } else {
        record_event("reject join_request duplicate-or-capacity");
    }
}

void PeerRouter::on_join_accept(const Message& msg) {
    record_event("recv join_accept from " + id_to_hex(msg.header.sender_id) +
                 " payload=" + std::to_string(msg.payload.size()));
    if (msg.payload.size() < NODE_ID_SIZE + 6) return;
    size_t pos = 0;
    std::array<char, NODE_ID_SIZE> gid{};
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, gid);
    uint32_t epoch = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, epoch);
    uint16_t member_count = 0;
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, member_count);

    group_mgr.set_group_id(gid);
    group_mgr.set_head(msg.header.sender_id);

    node self;
    self.set_node_id(my_id);
    self.set_ip(static_cast<uint32_t>(0x7f000001U));
    self.set_port(socket ? socket->get_local_port() : 0);
    self.set_public_key(identity ? identity->serialize_public_bundle() : std::string{});
    self.set_last_seen();
    group_mgr.add_member(self);

    for (uint16_t i = 0; i < member_count && pos < msg.payload.size(); ++i) {
        std::string member_blob;
        if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, member_blob)) {
            break;
        }
        group_mgr.add_member(node::from_string(member_blob));
    }

    if (pending_join_contact_valid) {
        pending_join_contact.set_node_id(msg.header.sender_id);
        pending_join_contact.set_last_seen();
        group_mgr.add_member(pending_join_contact);
        pending_join_contact_valid = false;
    }
    record_event("joined group " + id_to_hex(gid) +
                 " members=" + std::to_string(group_mgr.member_count()));

    for (const auto& member : group_mgr.get_info().members) {
        if (member.peer.get_id() == my_id) continue;
        start_session_with_peer(member.peer);
    }

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Joined group " + id_to_hex(gid) + " at epoch " + std::to_string(epoch),
        "PeerRouter::on_join_accept", INFO);
#endif
}

void PeerRouter::on_member_announce(const Message& msg) {
    record_event("recv member_announce from " + id_to_hex(msg.header.sender_id));
    size_t pos = 0;
    std::string member_blob;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, member_blob)) {
        return;
    }

    node announced = node::from_string(member_blob);
    announced.set_last_seen();
    if (!group_mgr.add_member(announced)) {
        group_mgr.update_heartbeat(announced.get_id(), 0);
    }
    start_session_with_peer(announced);
}

// ---------------------------------------------------------------------------
// Slot query — propagate downward until a group with space is found.
// ---------------------------------------------------------------------------
void PeerRouter::on_slot_query(const Message& msg,
                                uint32_t ip, uint16_t port) {
    if (msg.payload.size() < NODE_ID_SIZE + 4) return;
    size_t pos = 0;
    std::array<char, NODE_ID_SIZE> orig{};
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, orig);
    uint8_t ttl = 0, hops = 0;
    uint16_t slots = 0;
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, ttl);
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, hops);
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, slots);

    if (!group_mgr.is_full()) {
        // Respond with available slot
        Message sr = Message::create(MessageType::SLOT_RESPONSE, my_id, next_seq());
        sr.append(group_mgr.get_info().group_id.data(), NODE_ID_SIZE);
        sr.append(group_mgr.get_info().head_id.data(), NODE_ID_SIZE);
        // Find head member for IP/port
        for (const auto& m : group_mgr.get_info().members) {
            if (m.peer.get_id() == group_mgr.get_info().head_id) {
                sr.append_u32(m.peer.get_ip());
                sr.append_u16(m.peer.get_port());
                break;
            }
        }
        sr.append_u16(
            static_cast<uint16_t>(MAX_GROUP_SIZE - group_mgr.member_count()));
        send_to(sr, ip, port);   // send back toward requester
        return;
    }

    if (ttl == 0) return;  // exceeded propagation depth

    // Forward to children with decremented TTL
    Message fwd = Message::create(MessageType::SLOT_QUERY, my_id, next_seq());
    fwd.append(orig.data(), NODE_ID_SIZE);
    fwd.append_u8(ttl - 1);
    fwd.append_u8(hops + 1);
    fwd.append_u16(slots);
    for (const auto& child : group_mgr.get_info().children)
        send_to(fwd, child.head_ip, child.head_port);
}

void PeerRouter::on_slot_response(const Message& msg) {
    // Forward to requesting peer or handle locally.
    // In a full implementation this would be routed back along the
    // query path.  For now we log the available group.
#ifndef NDEBUG
    LogFile::getInstance().write(
        "Slot available in a downstream group",
        "PeerRouter::on_slot_response", INFO);
#endif
    (void)msg;
}

// ---------------------------------------------------------------------------
// Head election
// ---------------------------------------------------------------------------
void PeerRouter::on_election_propose(const Message& msg) {
    if (msg.payload.size() < 4) return;
    size_t pos = 0;
    uint32_t epoch = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, epoch);

    run_election();
}

void PeerRouter::on_election_result(const Message& msg) {
    if (msg.payload.size() < NODE_ID_SIZE + 4) return;
    size_t pos = 0;
    uint32_t epoch = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, epoch);
    std::array<char, NODE_ID_SIZE> winner{};
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, winner);

    group_mgr.set_head(winner);

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Epoch " + std::to_string(epoch) +
        " new head: " + id_to_hex(winner),
        "PeerRouter::on_election_result", INFO);
#endif
}

void PeerRouter::run_election() {
    uint32_t epoch = group_mgr.get_epoch();
    auto live = group_mgr.get_live_member_ids();

    // Exclude the current head from candidates
    auto head = group_mgr.get_info().head_id;
    live.erase(std::remove(live.begin(), live.end(), head), live.end());

    if (live.empty()) return;   // no candidates

    auto winner = group_mgr.elect_head(epoch, live);
    group_mgr.set_head(winner);

    // Broadcast result
    Message er = Message::create(MessageType::ELECTION_RESULT, my_id, next_seq());
    er.append_u32(epoch);
    er.append(winner.data(), NODE_ID_SIZE);

    for (const auto& m : group_mgr.get_info().members)
        send_to_peer(er, m.peer.get_id());

    // Trigger gossip so parent/children learn about the new head
    if (gossip_mgr.check_rate_limit()) {
        GossipEntry ge;
        ge.group_id  = group_mgr.get_info().group_id;
        ge.head_id   = winner;
        ge.epoch     = epoch;
        ge.level     = group_mgr.get_info().level;
        gossip_mgr.upsert(ge);

        auto entries = gossip_mgr.get_sync_entries();
        Message gs = Message::create(MessageType::GOSSIP_SYNC, my_id, next_seq());
        gs.append_u16(static_cast<uint16_t>(entries.size()));
        for (const auto& e : entries) {
            gs.append(e.group_id.data(), NODE_ID_SIZE);
            gs.append(e.head_id.data(), NODE_ID_SIZE);
            gs.append_u32(e.head_ip);
            gs.append_u16(e.head_port);
            gs.append_u32(e.epoch);
            gs.append_u8(e.level);
        }

        const auto& info = group_mgr.get_info();
        if (info.parent.head_ip)
            send_to(gs, info.parent.head_ip, info.parent.head_port);
        for (const auto& child : info.children)
            send_to(gs, child.head_ip, child.head_port);
        gossip_mgr.mark_sent();
    }
}

// ---------------------------------------------------------------------------
// Gossip
// ---------------------------------------------------------------------------
void PeerRouter::on_gossip_sync(const Message& msg) {
    if (msg.payload.size() < 2) return;
    size_t pos = 0;
    uint16_t count = 0;
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, count);

    std::vector<GossipEntry> entries;
    for (uint16_t i = 0; i < count; ++i) {
        GossipEntry e;
        if (!Message::read_id(msg.payload.data(), msg.payload.size(), pos, e.group_id)) break;
        if (!Message::read_id(msg.payload.data(), msg.payload.size(), pos, e.head_id)) break;
        if (!Message::read_u32(msg.payload.data(), msg.payload.size(), pos, e.head_ip)) break;
        if (!Message::read_u16(msg.payload.data(), msg.payload.size(), pos, e.head_port)) break;
        if (!Message::read_u32(msg.payload.data(), msg.payload.size(), pos, e.epoch)) break;
        if (!Message::read_u8(msg.payload.data(), msg.payload.size(), pos, e.level)) break;
        entries.push_back(e);
    }
    gossip_mgr.process_sync(entries);
}

void PeerRouter::on_random_walk(const Message& msg,
                                 uint32_t ip, uint16_t port) {
    if (msg.payload.size() < NODE_ID_SIZE + 10) return;
    size_t pos = 0;
    std::array<char, NODE_ID_SIZE> orig{};
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, orig);
    uint8_t ttl = 0, hops = 0;
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, ttl);
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, hops);
    uint64_t nonce = 0;
    Message::read_u64(msg.payload.data(), msg.payload.size(), pos, nonce);

    if (!gossip_mgr.check_rate_limit()) return;
    if (!gossip_mgr.register_walk_nonce(nonce)) return;

    if (ttl > 0 && gossip_mgr.should_forward_walk(ttl)) {
        GossipEntry next = gossip_mgr.get_random_entry(
            group_mgr.get_info().group_id,
            msg.header.sender_id);
        if (next.head_ip != 0) {
            Message fwd = Message::create(MessageType::RANDOM_WALK_REQUEST,
                                          my_id, next_seq());
            fwd.append(orig.data(), NODE_ID_SIZE);
            fwd.append_u8(ttl - 1);
            fwd.append_u8(hops + 1);
            fwd.append_u64(nonce);

            random_delay(MIN_RELAY_DELAY_MS,
                MIN_RELAY_DELAY_MS + runtime_options.random_walk_delay_jitter_ms);
            send_to(fwd, next.head_ip, next.head_port);
        }
    }

    // Always respond with our own group info
    Message resp = Message::create(MessageType::RANDOM_WALK_RESPONSE,
                                   my_id, next_seq());
    GossipEntry self_entry;
    self_entry.group_id = group_mgr.get_info().group_id;
    self_entry.head_id  = group_mgr.get_info().head_id;
    self_entry.epoch    = group_mgr.get_epoch();
    self_entry.level    = group_mgr.get_info().level;
    resp.append(self_entry.group_id.data(), NODE_ID_SIZE);
    resp.append(self_entry.head_id.data(), NODE_ID_SIZE);
    resp.append_u32(self_entry.head_ip);
    resp.append_u16(self_entry.head_port);
    resp.append_u32(self_entry.epoch);
    resp.append_u8(self_entry.level);
    send_to(resp, ip, port);
}

void PeerRouter::on_random_walk_response(const Message& msg) {
    if (msg.payload.size() < (NODE_ID_SIZE * 2) + 11) return;

    size_t pos = 0;
    GossipEntry entry;
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, entry.group_id);
    Message::read_id(msg.payload.data(), msg.payload.size(), pos, entry.head_id);
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, entry.head_ip);
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, entry.head_port);
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, entry.epoch);
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, entry.level);
    gossip_mgr.upsert(entry);
}

// ---------------------------------------------------------------------------
// Circuit
// ---------------------------------------------------------------------------
void PeerRouter::on_circuit_create(const Message& msg,
                                    uint32_t ip, uint16_t port) {
    if (msg.payload.size() < 6) return;
    size_t pos = 0;
    uint32_t cid = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);
    uint16_t skin_len = 0;
    Message::read_u16(msg.payload.data(), msg.payload.size(), pos, skin_len);
    if (pos + skin_len > msg.payload.size()) return;
    std::string skin(
        reinterpret_cast<const char*>(msg.payload.data() + pos), skin_len);

    std::string confirm = circuit_mgr.handle_create(
        cid, skin, msg.header.sender_id, ip, port);

    if (!confirm.empty()) {
        Message resp = Message::create(MessageType::CIRCUIT_CREATED,
                                       my_id, next_seq());
        resp.append_u32(cid);
        resp.append_string(confirm);
        send_to(resp, ip, port);
    }
}

void PeerRouter::on_circuit_created(const Message& msg) {
    if (msg.payload.size() < 6) return;
    size_t pos = 0;
    uint32_t cid = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);
    std::string confirm;
    Message::read_string(msg.payload.data(), msg.payload.size(), pos, confirm);
    if (!circuit_mgr.process_created(cid, confirm)) {
        return;
    }

    uint32_t parent_inbound_cid = 0;
    if (circuit_mgr.get_parent_inbound_circuit(cid, parent_inbound_cid) &&
        circuit_mgr.attach_outbound_link(parent_inbound_cid, cid)) {
        Message extended = Message::create(MessageType::CIRCUIT_EXTENDED,
                                           my_id, next_seq());
        extended.append_u32(parent_inbound_cid);
        on_circuit_extended(extended, 0, 0);
        return;
    }

    {
        std::lock_guard lk(hidden_session_mtx);
        auto pending_it = pending_hidden_circuit_builds.find(cid);
        if (pending_it != pending_hidden_circuit_builds.end()) {
            pending_it->second.established_hops = 1;
        }
    }

    if (start_next_hidden_extend(cid)) {
        return;
    }

    flush_hidden_payload_queue(cid);
}

void PeerRouter::on_circuit_extend(const Message& msg,
                                   uint32_t ip, uint16_t port) {
    if (msg.payload.size() < 6) return;
    size_t pos = 0;
    uint32_t cid = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);
    std::string cell;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, cell)) {
        return;
    }

    auto result = circuit_mgr.handle_relay(cid, cell);
    if (!result.is_endpoint) {
        Message forward = Message::create(MessageType::CIRCUIT_EXTEND,
                                          my_id, next_seq());
        forward.append_u32(result.next_circuit_id);
        forward.append_string(result.data);
        send_to(forward, result.next_ip, result.next_port);
        return;
    }

    node next_hop;
    std::string onion_skin;
    if (!CircuitManager::parse_extend_plaintext(result.data, next_hop, onion_skin)) {
        return;
    }

    std::string contact_bundle;
    if (!lookup_known_peer_bundle(next_hop.get_id(), contact_bundle)) {
        return;
    }
    next_hop.set_public_key(contact_bundle);

    const uint32_t outbound_cid = circuit_mgr.prepare_create(next_hop, onion_skin, cid);
    if (outbound_cid == 0) {
        return;
    }

    Message create = Message::create(MessageType::CIRCUIT_CREATE,
                                     my_id, next_seq());
    create.append_u32(outbound_cid);
    create.append_u16(static_cast<uint16_t>(onion_skin.size()));
    create.append(onion_skin.data(), onion_skin.size());
    send_to(create, next_hop.get_ip(), next_hop.get_port());
}

void PeerRouter::on_circuit_extended(const Message& msg,
                                     uint32_t ip, uint16_t port) {
    if (msg.payload.size() < 4) return;
    size_t pos = 0;
    uint32_t cid = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);

    uint32_t prev_ip = ip;
    uint16_t prev_port = port;
    if (circuit_mgr.get_prev_hop(cid, prev_ip, prev_port)) {
        Message upstream = Message::create(MessageType::CIRCUIT_EXTENDED,
                                           my_id, next_seq());
        upstream.append_u32(cid);
        send_to(upstream, prev_ip, prev_port);
        return;
    }
    if (!circuit_mgr.process_extended(cid)) {
        return;
    }

    {
        std::lock_guard lk(hidden_session_mtx);
        auto pending_it = pending_hidden_circuit_builds.find(cid);
        if (pending_it != pending_hidden_circuit_builds.end()) {
            ++pending_it->second.established_hops;
        }
    }

    if (start_next_hidden_extend(cid)) {
        return;
    }

    flush_hidden_payload_queue(cid);
}

void PeerRouter::on_circuit_relay(const Message& msg) {
    if (msg.payload.size() < 7) return;
    size_t pos = 0;
    uint32_t cid = 0;
    uint8_t dir = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);
    Message::read_u8(msg.payload.data(), msg.payload.size(), pos, dir);
    std::string cell;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, cell)) {
        return;
    }

    // Add random delay to frustrate timing correlation
    random_delay();

    auto result = circuit_mgr.handle_relay(cid, cell);
    if (result.is_endpoint) {
        std::string plaintext = result.data;
        Message inner;
        const std::string unpadded = unpad(plaintext);
        if (Message::deserialize(plaintext.data(), plaintext.size(), inner) ||
            Message::deserialize(unpadded.data(), unpadded.size(), inner)) {
            dispatch(inner, 0, 0);
            return;
        }

        Message delivered = Message::create(MessageType::DATA, msg.header.sender_id, next_seq());
        delivered.payload.assign(plaintext.begin(), plaintext.end());
        on_data(delivered);
    } else if (result.next_ip != 0) {
        // Forward to next hop
        Message fwd = Message::create(MessageType::CIRCUIT_RELAY,
                                      my_id, next_seq());
        fwd.append_u32(result.next_circuit_id);
        fwd.append_u8(dir);
        fwd.append_string(result.data);
        send_to(fwd, result.next_ip, result.next_port);
    }
}

void PeerRouter::on_circuit_destroy(const Message& msg) {
    if (msg.payload.size() < 4) return;
    size_t pos = 0;
    uint32_t cid = 0;
    Message::read_u32(msg.payload.data(), msg.payload.size(), pos, cid);
    circuit_mgr.destroy(cid);
}

void PeerRouter::on_hidden_introduce(const Message& msg,
                                     uint32_t /*ip*/, uint16_t /*port*/) {
    std::string encoded(msg.payload.begin(), msg.payload.end());
    HiddenNodeManager::IntroduceEnvelope intro;
    if (!HiddenNodeManager::parse_introduce_envelope(encoded, intro)) {
        record_event("reject hidden_introduce malformed");
        return;
    }
    if (!HiddenNodeManager::validate_introduce_envelope(
            intro,
            hidden_service_fixture::service_id_hex(),
            now_ms())) {
        record_event("reject hidden_introduce validation");
        return;
    }

    const std::string session_key = HiddenNodeManager::derive_rendezvous_session_key(
        intro,
        hidden_service_fixture::public_bundle());
    if (session_key.size() != AES_KEY_SIZE) {
        record_event("reject hidden_introduce session-key");
        return;
    }

    {
        std::lock_guard lk(hidden_session_mtx);
        hidden_sessions[intro.client_temp_public_bundle] = HiddenRendezvousSession{
            intro.client_temp_public_bundle,
            intro.hidden_service_id_hex,
            intro.rendezvous_id_hex,
            session_key,
            now_ms()
        };
    }

    node rendezvous;
    std::array<char, NODE_ID_SIZE> rendezvous_id{};
    if (hex_to_id(intro.rendezvous_id_hex, rendezvous_id)) {
        rendezvous.set_node_id(rendezvous_id);
        rendezvous.set_ip(intro.rendezvous_ip);
        rendezvous.set_port(intro.rendezvous_port);
        rendezvous.set_public_key(intro.rendezvous_public_bundle);

        std::vector<node> relay_candidates;
        for (const auto& member : group_mgr.snapshot_info().members) {
            if (member.peer.get_id() == my_id || member.peer.get_id() == rendezvous_id) {
                continue;
            }
            relay_candidates.push_back(member.peer);
        }

        uint32_t rendezvous_circuit_id = 0;
        if (build_circuit_to_peer(rendezvous, relay_candidates, rendezvous_circuit_id)) {
            record_event("accepted hidden_introduce rp=" + intro.rendezvous_id_hex +
                         " circuit=" + std::to_string(rendezvous_circuit_id));
            return;
        }
    }

    record_event("accepted hidden_introduce rp=" + intro.rendezvous_id_hex);
}

void PeerRouter::on_hidden_rendezvous(const Message& msg,
                                      uint32_t /*ip*/, uint16_t /*port*/) {
    record_event("hidden_rendezvous payload=" + std::to_string(msg.payload.size()));
}

// ---------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------
void PeerRouter::on_data(const Message& msg) {
    // Application-layer data handling.
    // If hidden mode, attempt hybrid decryption.
    if (hidden_mgr.is_hidden() && (msg.header.flags & FLAG_HIDDEN)) {
        std::string plain = hidden_mgr.decrypt_hidden_data(
            std::string(msg.payload.begin(), msg.payload.end()));
        if (!plain.empty()) {
#ifndef NDEBUG
            LogFile::getInstance().write(
                "Hidden data received (" + std::to_string(plain.size()) + " bytes)",
                "PeerRouter::on_data", INFO);
#endif
        }
        return;
    }
    if (msg.header.flags & FLAG_PADDED) {
        record_event("recv cover-cell from " + id_to_hex(msg.header.sender_id));
        return;
    }
    // Normal data — pass to application layer.
#ifndef NDEBUG
    LogFile::getInstance().write(
        "Data received from " + id_to_hex(msg.header.sender_id),
        "PeerRouter::on_data", INFO);
#endif
    {
        std::lock_guard lk(inbox_mtx);
        received_data.push_back(ReceivedDataRecord{
            id_to_hex(msg.header.sender_id),
            std::string(msg.payload.begin(), msg.payload.end()),
            now_ms()
        });
        while (received_data.size() > 32U) {
            received_data.pop_front();
        }
    }
}

void PeerRouter::on_status_beacon(const Message& msg,
                                  uint32_t ip, uint16_t port) {
    size_t pos = 0;
    uint8_t role = 0;
    uint8_t status = 0;
    uint64_t observed = 0;
    if (msg.payload.size() >= 10) {
        Message::read_u8(msg.payload.data(), msg.payload.size(), pos, role);
        Message::read_u8(msg.payload.data(), msg.payload.size(), pos, status);
        Message::read_u64(msg.payload.data(), msg.payload.size(), pos, observed);
    }

    (void)role;
    (void)observed;

    socket->register_nat_keepalive_endpoint(ip, port);
    std::lock_guard lk(reconnect_mtx);
    auto& st = reconnect_states[id_to_hex(msg.header.sender_id)];
    st.last_seen_ms = now_ms();
    st.status = (status == 0) ? PeerStatus::OFFLINE : PeerStatus::ONLINE;
}

void PeerRouter::on_punch_sync(const Message& msg,
                               uint32_t ip, uint16_t port) {
    size_t pos = 0;
    uint8_t scope = 0;
    uint64_t nonce = 0;
    uint32_t hinted_ip = 0;
    uint16_t hinted_port = 0;
    uint16_t ttl_ms = 0;
    if (msg.payload.size() >= 17) {
        Message::read_u8(msg.payload.data(), msg.payload.size(), pos, scope);
        Message::read_u64(msg.payload.data(), msg.payload.size(), pos, nonce);
        Message::read_u32(msg.payload.data(), msg.payload.size(), pos, hinted_ip);
        Message::read_u16(msg.payload.data(), msg.payload.size(), pos, hinted_port);
        Message::read_u16(msg.payload.data(), msg.payload.size(), pos, ttl_ms);
    }

    (void)scope;
    (void)hinted_ip;
    (void)hinted_port;
    (void)ttl_ms;

    socket->register_nat_keepalive_endpoint(ip, port);

    Message ack = Message::create(MessageType::PUNCH_ACK, my_id, next_seq());
    ack.append_u64(nonce);
    ack.append_u8(1); // accepted
    ack.append_u32(ip);
    ack.append_u16(port);
    send_to(ack, ip, port);

    Message result = Message::create(MessageType::PUNCH_RESULT, my_id, next_seq());
    result.append_u64(nonce);
    result.append_u8(1); // success
    result.append_u32(ip);
    result.append_u16(port);
    send_to(result, ip, port);

    maybe_start_handshake(msg.header.sender_id, ip, port);
}

void PeerRouter::on_punch_ack(const Message& msg,
                              uint32_t ip, uint16_t port) {
    size_t pos = 0;
    uint64_t nonce = 0;
    uint8_t accepted = 0;
    uint32_t reflected_ip = 0;
    uint16_t reflected_port = 0;
    if (msg.payload.size() >= 15) {
        Message::read_u64(msg.payload.data(), msg.payload.size(), pos, nonce);
        Message::read_u8(msg.payload.data(), msg.payload.size(), pos, accepted);
        Message::read_u32(msg.payload.data(), msg.payload.size(), pos, reflected_ip);
        Message::read_u16(msg.payload.data(), msg.payload.size(), pos, reflected_port);
    }

    (void)nonce;
    (void)reflected_ip;
    (void)reflected_port;

    socket->register_nat_keepalive_endpoint(ip, port);
    {
        std::lock_guard lk(reconnect_mtx);
        auto& st = reconnect_states[id_to_hex(msg.header.sender_id)];
        st.last_seen_ms = now_ms();
        if (accepted) st.status = PeerStatus::ONLINE;
    }

    if (accepted)
        maybe_start_handshake(msg.header.sender_id, ip, port);
}

void PeerRouter::on_punch_result(const Message& msg,
                                 uint32_t ip, uint16_t port) {
    size_t pos = 0;
    uint64_t nonce = 0;
    uint8_t success = 0;
    uint32_t observed_ip = 0;
    uint16_t observed_port = 0;
    if (msg.payload.size() >= 15) {
        Message::read_u64(msg.payload.data(), msg.payload.size(), pos, nonce);
        Message::read_u8(msg.payload.data(), msg.payload.size(), pos, success);
        Message::read_u32(msg.payload.data(), msg.payload.size(), pos, observed_ip);
        Message::read_u16(msg.payload.data(), msg.payload.size(), pos, observed_port);
    }

    (void)nonce;
    (void)observed_ip;
    (void)observed_port;

    if (success) {
        socket->register_nat_keepalive_endpoint(ip, port);
        {
            std::lock_guard lk(reconnect_mtx);
            auto& st = reconnect_states[id_to_hex(msg.header.sender_id)];
            st.status = PeerStatus::ONLINE;
            st.last_seen_ms = now_ms();
        }
        maybe_start_handshake(msg.header.sender_id, ip, port);
    }
}

// ---------------------------------------------------------------------------
// Background loops
// ---------------------------------------------------------------------------
void PeerRouter::heartbeat_loop() {
    while (running) {
        uint32_t interval = add_jitter(HEARTBEAT_INTERVAL_SEC * 1000);
        std::this_thread::sleep_for(std::chrono::milliseconds(interval));
        if (!running) break;

        if (!heartbeat_mgr.should_send()) continue;

        Message hb = Message::create(MessageType::HEARTBEAT, my_id, next_seq());
        hb.append_u32(group_mgr.get_epoch());
        hb.append_u32(heartbeat_mgr.get_uptime_sec());
        hb.append_u32(0);  // bandwidth placeholder
        hb.append_u16(static_cast<uint16_t>(group_mgr.member_count()));

        for (const auto& m : group_mgr.get_info().members) {
            if (m.peer.get_id() == my_id) continue;
            if (!has_session_key(m.peer.get_id())) {
                start_session_with_peer(m.peer);
                continue;
            }
            send_to_peer(hb, m.peer.get_id());
        }
        heartbeat_mgr.mark_sent();
    }
}

void PeerRouter::epoch_loop() {
    while (running) {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        if (!running) break;

        if (heartbeat_mgr.check_epoch_boundary()) {
            group_mgr.advance_epoch();
            // Head triggers election
            if (group_mgr.am_i_head()) {
                Message ep = Message::create(MessageType::ELECTION_PROPOSE,
                                             my_id, next_seq());
                ep.append_u32(group_mgr.get_epoch());
                for (const auto& m : group_mgr.get_info().members)
                    send_to_peer(ep, m.peer.get_id());

                run_election();
            }
        }
    }
}

void PeerRouter::gossip_loop() {
    while (running) {
        std::this_thread::sleep_for(std::chrono::seconds(GOSSIP_INTERVAL_SEC));
        if (!running) break;

        if (!gossip_mgr.should_gossip()) continue;
        if (!gossip_mgr.check_rate_limit()) continue;

        auto entries = gossip_mgr.get_sync_entries();
        if (entries.empty()) continue;

        Message gs = Message::create(MessageType::GOSSIP_SYNC, my_id, next_seq());
        gs.append_u16(static_cast<uint16_t>(entries.size()));
        for (const auto& e : entries) {
            gs.append(e.group_id.data(), NODE_ID_SIZE);
            gs.append(e.head_id.data(), NODE_ID_SIZE);
            gs.append_u32(e.head_ip);
            gs.append_u16(e.head_port);
            gs.append_u32(e.epoch);
            gs.append_u8(e.level);
        }

        // Send to parent & children
        const auto& info = group_mgr.get_info();
        if (info.parent.head_ip)
            send_to(gs, info.parent.head_ip, info.parent.head_port);
        for (const auto& child : info.children)
            send_to(gs, child.head_ip, child.head_port);

        // Initiate a random walk periodically for broader discovery
        Message rw = Message::create(MessageType::RANDOM_WALK_REQUEST,
                                     my_id, next_seq());
        rw.append(my_id.data(), NODE_ID_SIZE);
        rw.append_u8(runtime_options.random_walk_max_hops);
        rw.append_u8(0);
        rw.append_u64(static_cast<uint64_t>(now_ms()));
        auto re = gossip_mgr.get_random_entry(group_mgr.get_info().group_id, my_id);
        if (re.head_ip)
            send_to(rw, re.head_ip, re.head_port);

        gossip_mgr.mark_sent();
    }
}

void PeerRouter::transport_normalization_loop() {
    auto next_tick = std::chrono::steady_clock::now();
    while (running) {
        next_tick += std::chrono::milliseconds(NORMALIZED_EGRESS_INTERVAL_MS);
        std::this_thread::sleep_until(next_tick);
        if (!running) {
            break;
        }
        process_normalized_egress_once();
    }
}

void PeerRouter::circuit_maint_loop() {
    while (running) {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        if (!running) break;
        circuit_mgr.cleanup_expired();
        invitation_mgr.cleanup();
        if (db) {
            db->flush();
        }
    }
}

void PeerRouter::cover_traffic_loop() {
    while (running) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(COVER_TRAFFIC_INTERVAL_MS));
        if (!running) {
            break;
        }
#ifdef DEMO_MODE
        if (!runtime_options.cover_traffic_enabled || !hidden_mgr.is_hidden()) {
            continue;
        }

        std::vector<node> send_path;
        std::vector<node> return_path;
        if (!hidden_mgr.get_fake_traffic_paths(send_path, return_path)) {
            if (!configure_hidden_fake_traffic_paths() ||
                !hidden_mgr.get_fake_traffic_paths(send_path, return_path)) {
                continue;
            }
        }

        send_hidden_fake_traffic(send_path, "send");
        send_hidden_fake_traffic(return_path, "return");
#endif
    }
}

void PeerRouter::reconnect_loop() {
    while (running) {
        const uint32_t interval = add_jitter(
            RECONNECT_SWEEP_INTERVAL_SEC * 1000,
            RECONNECT_SWEEP_JITTER_MS);
        std::this_thread::sleep_for(std::chrono::milliseconds(interval));
        if (!running) break;

        update_local_peer_status();

        const auto& info = group_mgr.get_info();
        Message status = Message::create(MessageType::STATUS_BEACON, my_id, next_seq());
        status.append_u8(0); // role: regular node
        status.append_u8(1); // online
        status.append_u64(static_cast<uint64_t>(now_ms()));

        int live_others = 0;
        for (const auto& m : info.members) {
            if (m.peer.get_id() == my_id) continue;
            if (heartbeat_mgr.is_alive(m.peer.get_id())) {
                live_others++;
                if (!has_session_key(m.peer.get_id())) {
                    start_session_with_peer(m.peer);
                } else {
                    send_to_peer(status, m.peer.get_id());
                }
                continue;
            }

            send_punch_sync(m.peer.get_id(), m.peer.get_ip(), m.peer.get_port(), 0);
            maybe_start_handshake(m.peer.get_id(), m.peer.get_ip(), m.peer.get_port());
        }

        const int64_t now = now_ms();
        if (live_others == 0) {
            if (isolated_since_ms == 0) isolated_since_ms = now;
        } else {
            isolated_since_ms = 0;
            parent_attempts_while_isolated = 0;
            continue;
        }

        if ((now - isolated_since_ms) <
            static_cast<int64_t>(ISOLATION_WINDOW_SEC) * 1000) {
            continue;
        }

        std::array<char, NODE_ID_SIZE> parent_id{};
        uint32_t parent_ip = 0;
        uint16_t parent_port = 0;
        const bool have_parent = resolve_parent_endpoint(parent_id, parent_ip, parent_port);
        const bool parent_active = have_parent && is_relation_active(parent_id);

        const bool should_try_grandparent =
            !have_parent ||
            (!parent_active &&
             parent_attempts_while_isolated >= PARENT_RETRY_BEFORE_GRANDPARENT);

        if (!should_try_grandparent && have_parent) {
            if (send_punch_sync(parent_id, parent_ip, parent_port, 1))
                parent_attempts_while_isolated++;
            maybe_start_handshake(parent_id, parent_ip, parent_port);
            continue;
        }

        std::array<char, NODE_ID_SIZE> gp_id{};
        uint32_t gp_ip = 0;
        uint16_t gp_port = 0;
        if (resolve_grandparent_endpoint(gp_id, gp_ip, gp_port)) {
            send_punch_sync(gp_id, gp_ip, gp_port, 2);
            maybe_start_handshake(gp_id, gp_ip, gp_port);
        } else if (have_parent) {
            send_punch_sync(parent_id, parent_ip, parent_port, 1);
            maybe_start_handshake(parent_id, parent_ip, parent_port);
        }
    }
}

void PeerRouter::update_local_peer_status() {
    const auto& info = group_mgr.get_info();
    const int64_t now = now_ms();

    std::lock_guard lk(reconnect_mtx);
    for (const auto& m : info.members) {
        if (m.peer.get_id() == my_id) continue;
        auto key = id_to_hex(m.peer.get_id());
        auto& st = reconnect_states[key];
        if (heartbeat_mgr.is_alive(m.peer.get_id())) {
            st.status = PeerStatus::ONLINE;
            st.last_seen_ms = now;
        } else if (st.status != PeerStatus::ISOLATED) {
            st.status = PeerStatus::OFFLINE;
        }
    }
}

void PeerRouter::maybe_start_handshake(
    const std::array<char, NODE_ID_SIZE>& peer_id,
    uint32_t ip, uint16_t port) {
    const int64_t now = now_ms();
    {
        std::lock_guard lk(reconnect_mtx);
        auto& st = reconnect_states[id_to_hex(peer_id)];
        if ((now - st.last_handshake_ms) <
            static_cast<int64_t>(HANDSHAKE_RETRY_COOLDOWN_MS)) {
            return;
        }
        st.last_handshake_ms = now;
    }

    std::string peer_bundle;
    if (!lookup_known_peer_bundle(peer_id, peer_bundle) ||
        !send_handshake_init(ip, port, peer_bundle, id_to_hex(peer_id))) {
        std::lock_guard lk(reconnect_mtx);
        reconnect_states[id_to_hex(peer_id)].handshake_failures++;
    }
}

bool PeerRouter::send_punch_sync(const std::array<char, NODE_ID_SIZE>& peer_id,
                                 uint32_t ip, uint16_t port,
                                 uint8_t scope) {
    if (ip == 0 || port == 0) return false;

    const int64_t now = now_ms();
    {
        std::lock_guard lk(reconnect_mtx);
        auto& st = reconnect_states[id_to_hex(peer_id)];
        if ((now - st.last_probe_ms) <
            static_cast<int64_t>(PUNCH_RETRY_COOLDOWN_MS)) {
            return false;
        }
        st.last_probe_ms = now;
    }

    Message probe = Message::create(MessageType::PUNCH_SYNC, my_id, next_seq());
    probe.header.flags |= FLAG_RECON_PROBE;
    const uint64_t nonce = static_cast<uint64_t>(now);
    probe.append_u8(scope);
    probe.append_u64(nonce);
    probe.append_u32(ip);
    probe.append_u16(port);
    probe.append_u16(static_cast<uint16_t>(PUNCH_RETRY_COOLDOWN_MS));
    const bool sent = send_to(probe, ip, port);

    if (!sent) {
        std::lock_guard lk(reconnect_mtx);
        reconnect_states[id_to_hex(peer_id)].probe_failures++;
    }
    return sent;
}

bool PeerRouter::resolve_parent_endpoint(std::array<char, NODE_ID_SIZE>& peer_id,
                                         uint32_t& ip, uint16_t& port) const {
    const auto& info = group_mgr.get_info();
    peer_id = info.parent.head_id;
    ip = info.parent.head_ip;
    port = info.parent.head_port;
    return ip != 0 && port != 0;
}

bool PeerRouter::resolve_grandparent_endpoint(std::array<char, NODE_ID_SIZE>& peer_id,
                                              uint32_t& ip, uint16_t& port) const {
    const auto& info = group_mgr.get_info();
    for (const auto& ng : info.known_above) {
        if (ng.head_ip == 0 || ng.head_port == 0) continue;
        if (ng.group_id == info.parent.group_id) continue;
        peer_id = ng.head_id;
        ip = ng.head_ip;
        port = ng.head_port;
        return true;
    }

    if (!info.known_above.empty()) {
        peer_id = info.known_above.front().head_id;
        ip = info.known_above.front().head_ip;
        port = info.known_above.front().head_port;
        return ip != 0 && port != 0;
    }

    return false;
}

bool PeerRouter::is_relation_active(
    const std::array<char, NODE_ID_SIZE>& peer_id) const {
    std::lock_guard lk(reconnect_mtx);
    auto it = reconnect_states.find(id_to_hex(peer_id));
    if (it == reconnect_states.end()) return false;
    const int64_t age = now_ms() - it->second.last_seen_ms;
    return age <= static_cast<int64_t>(RELATION_ACTIVE_TIMEOUT_SEC) * 1000;
}

bool PeerRouter::resolve_endpoint_peer_id(
    const uint32_t ip, const uint16_t port,
    std::array<char, NODE_ID_SIZE>& peer_id) const {
    const auto endpoint_matches = [&](const uint32_t peer_ip, const uint16_t peer_port) {
#ifdef DEMO_MODE
        return peer_ip == ip && peer_port == port;
#else
        (void)peer_port;
        return peer_ip == ip;
#endif
    };

    const auto& info = group_mgr.get_info();
    for (const auto& member : info.members) {
        if (endpoint_matches(member.peer.get_ip(), member.peer.get_port())) {
            peer_id = member.peer.get_id();
            return true;
        }
    }

    if (pending_join_contact_valid &&
        endpoint_matches(pending_join_contact.get_ip(), pending_join_contact.get_port())) {
        peer_id = pending_join_contact.get_id();
        return true;
    }

    const auto matches_neighbor = [&](const GroupNeighbor& neighbor) {
        return endpoint_matches(neighbor.head_ip, neighbor.head_port);
    };

    if (matches_neighbor(info.parent)) {
        peer_id = info.parent.head_id;
        return true;
    }

    for (const auto& child : info.children) {
        if (matches_neighbor(child)) {
            peer_id = child.head_id;
            return true;
        }
    }

    for (const auto& neighbor : info.known_above) {
        if (matches_neighbor(neighbor)) {
            peer_id = neighbor.head_id;
            return true;
        }
    }

    for (const auto& neighbor : info.known_below) {
        if (matches_neighbor(neighbor)) {
            peer_id = neighbor.head_id;
            return true;
        }
    }

    return false;
}

bool PeerRouter::has_session_key(
    const std::array<char, NODE_ID_SIZE>& peer_id) const {
    std::lock_guard lk(session_mtx);
    return session_keys.find(id_to_hex(peer_id)) != session_keys.end();
}

bool PeerRouter::has_endpoint_session_for_peer(const node& peer) const {
    std::string session_key;
    return lookup_endpoint_session_key(peer.get_ip(), peer.get_port(), session_key);
}

std::string PeerRouter::make_endpoint_key(
    const uint32_t ip, const uint16_t port) const {
#ifdef DEMO_MODE
    return std::to_string(ip) + ":" + std::to_string(port);
#else
    (void)port;
    return std::to_string(ip);
#endif
}

bool PeerRouter::lookup_endpoint_session_key(
    const uint32_t ip, const uint16_t port,
    std::string& session_key) const {
    std::lock_guard lk(session_mtx);
    auto it = endpoint_session_keys.find(make_endpoint_key(ip, port));
    if (it == endpoint_session_keys.end()) {
        return false;
    }
    session_key = it->second;
    return true;
}

bool PeerRouter::lookup_known_peer_bundle(
    const std::array<char, NODE_ID_SIZE>& peer_id,
    std::string& peer_bundle) const {
    const std::string peer_id_hex = id_to_hex(peer_id);
    {
        std::lock_guard lk(session_mtx);
        auto it = peer_public_bundles.find(peer_id_hex);
        if (it != peer_public_bundles.end() && !it->second.empty()) {
            peer_bundle = it->second;
            return true;
        }
    }

    for (const auto& member : group_mgr.get_info().members) {
        if (member.peer.get_id() == peer_id && !member.peer.get_public_key().empty()) {
            peer_bundle = member.peer.get_public_key();
            return true;
        }
    }

    if (pending_join_contact_valid &&
        pending_join_contact.get_id() == peer_id &&
        !pending_join_contact.get_public_key().empty()) {
        peer_bundle = pending_join_contact.get_public_key();
        return true;
    }

    return false;
}

void PeerRouter::remember_session(
    const std::array<char, NODE_ID_SIZE>& peer_id,
    const uint32_t ip, const uint16_t port,
    const std::string& session_key,
    const std::string& peer_bundle) {
    std::lock_guard lk(session_mtx);
    session_keys[id_to_hex(peer_id)] = session_key;
    endpoint_session_keys[make_endpoint_key(ip, port)] = session_key;
    peer_public_bundles[id_to_hex(peer_id)] = peer_bundle;
}

bool PeerRouter::derive_bootstrap_keys(
    const std::string& shared_secret,
    std::string& encryption_key,
    std::string& auth_key) const {
    if (shared_secret.empty()) {
        return false;
    }

    encryption_key = PQIdentity::hkdf_sha256(
        shared_secret,
        BOOTSTRAP_KEY_SALT,
        BOOTSTRAP_ENCRYPTION_INFO,
        AES_KEY_SIZE);
    auth_key = PQIdentity::hkdf_sha256(
        shared_secret,
        BOOTSTRAP_KEY_SALT,
        BOOTSTRAP_AUTH_INFO,
        AES_KEY_SIZE);
    return encryption_key.size() == AES_KEY_SIZE &&
           auth_key.size() == AES_KEY_SIZE;
}

bool PeerRouter::derive_transport_keys(
    const std::string& session_key,
    std::string& encryption_key,
    std::string& auth_key) const {
    if (session_key.size() != AES_KEY_SIZE) {
        return false;
    }

    encryption_key = PQIdentity::hkdf_sha256(
        session_key,
        TRANSPORT_KEY_SALT,
        TRANSPORT_ENCRYPTION_INFO,
        AES_KEY_SIZE);
    auth_key = PQIdentity::hkdf_sha256(
        session_key,
        TRANSPORT_KEY_SALT,
        TRANSPORT_AUTH_INFO,
        AES_KEY_SIZE);
    return encryption_key.size() == AES_KEY_SIZE &&
           auth_key.size() == AES_KEY_SIZE;
}

bool PeerRouter::serialize_bootstrap_datagram(
    const Message& msg,
    const std::string& kem_ciphertext,
    const std::string& shared_secret,
    char* buffer,
    const size_t buf_size,
    size_t& out_len) const {
    std::string encryption_key;
    std::string auth_key;
    if (!derive_bootstrap_keys(shared_secret, encryption_key, auth_key)) {
        return false;
    }

    if (buf_size <= BOOTSTRAP_KEM_LEN_FIELD_SIZE + BOOTSTRAP_HMAC_SIZE + AES_IV_SIZE ||
        kem_ciphertext.size() > UINT16_MAX) {
        return false;
    }

    const size_t fixed_plaintext_size =
        buf_size -
        BOOTSTRAP_KEM_LEN_FIELD_SIZE -
        kem_ciphertext.size() -
        BOOTSTRAP_HMAC_SIZE -
        AES_IV_SIZE;
    std::string plaintext;
    if (!serialize_message_with_random_padding(msg, fixed_plaintext_size, plaintext)) {
        return false;
    }

    AES_wrapper aes;
    aes.set(encryption_key);
    const std::string ciphertext = aes.encrypt(plaintext);
    if ((ciphertext.empty() && !plaintext.empty()) ||
        ciphertext.size() != (fixed_plaintext_size + AES_IV_SIZE)) {
        return false;
    }

    std::array<uint8_t, BOOTSTRAP_HMAC_SIZE> hmac{};
    if (!compute_hmac_bytes(auth_key, ciphertext, hmac)) {
        return false;
    }

    out_len = buf_size;

    const uint16_t kem_len_net =
        htons(static_cast<uint16_t>(kem_ciphertext.size()));
    std::memcpy(buffer, &kem_len_net, BOOTSTRAP_KEM_LEN_FIELD_SIZE);
    std::memcpy(buffer + BOOTSTRAP_KEM_LEN_FIELD_SIZE,
                kem_ciphertext.data(),
                kem_ciphertext.size());
    std::memcpy(buffer + BOOTSTRAP_KEM_LEN_FIELD_SIZE + kem_ciphertext.size(),
                ciphertext.data(),
                ciphertext.size());
    std::memcpy(buffer + out_len - BOOTSTRAP_HMAC_SIZE,
                hmac.data(),
                BOOTSTRAP_HMAC_SIZE);
    return true;
}

bool PeerRouter::decrypt_bootstrap_datagram_to_message(
    const char* buffer,
    const size_t len,
    Message& msg) const {
    if (!identity ||
        len <= BOOTSTRAP_KEM_LEN_FIELD_SIZE + BOOTSTRAP_HMAC_SIZE) {
        return false;
    }

    uint16_t kem_len_net = 0;
    std::memcpy(&kem_len_net, buffer, BOOTSTRAP_KEM_LEN_FIELD_SIZE);
    const size_t kem_len = ntohs(kem_len_net);
    if (kem_len == 0 ||
        len <= BOOTSTRAP_KEM_LEN_FIELD_SIZE + kem_len + BOOTSTRAP_HMAC_SIZE) {
        return false;
    }

    const std::string kem_ciphertext(
        buffer + BOOTSTRAP_KEM_LEN_FIELD_SIZE,
        kem_len);
    const size_t ciphertext_len =
        len - BOOTSTRAP_KEM_LEN_FIELD_SIZE - kem_len - BOOTSTRAP_HMAC_SIZE;
    const char* ciphertext_ptr =
        buffer + BOOTSTRAP_KEM_LEN_FIELD_SIZE + kem_len;
    const char* mac_ptr = ciphertext_ptr + ciphertext_len;

    std::string shared_secret;
    if (!identity->decapsulate(kem_ciphertext, shared_secret)) {
        return false;
    }

    std::string encryption_key;
    std::string auth_key;
    if (!derive_bootstrap_keys(shared_secret, encryption_key, auth_key)) {
        return false;
    }

    const std::string ciphertext(ciphertext_ptr, ciphertext_len);
    std::array<uint8_t, BOOTSTRAP_HMAC_SIZE> expected_hmac{};
    if (!compute_hmac_bytes(auth_key, ciphertext, expected_hmac)) {
        return false;
    }
    if (!constant_time_compare(
            expected_hmac.data(),
            reinterpret_cast<const uint8_t*>(mac_ptr),
            BOOTSTRAP_HMAC_SIZE)) {
        return false;
    }

    AES_wrapper aes;
    aes.set(encryption_key);
    const std::string plaintext = aes.decrypt(ciphertext);
    if (plaintext.empty() && ciphertext.size() > AES_IV_SIZE) {
        return false;
    }
    if (!Message::deserialize(plaintext.data(), plaintext.size(), msg)) {
        return false;
    }

    const MessageType type =
        static_cast<MessageType>(msg.header.msg_type);
    if (type != MessageType::HANDSHAKE_INIT &&
        type != MessageType::HANDSHAKE_RESPONSE) {
        return false;
    }

    size_t pos = 0;
    std::string peer_bundle;
    std::string nonce;
    uint64_t challenge_timestamp_raw = 0;
    std::string inner_kem_ciphertext;
    std::string signature;
    if (!Message::read_string(msg.payload.data(), msg.payload.size(), pos, peer_bundle)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, nonce)
        || !Message::read_u64(msg.payload.data(), msg.payload.size(), pos, challenge_timestamp_raw)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, inner_kem_ciphertext)
        || !Message::read_string(msg.payload.data(), msg.payload.size(), pos, signature)) {
        return false;
    }
    (void)peer_bundle;
    (void)nonce;
    (void)challenge_timestamp_raw;
    (void)signature;
    return inner_kem_ciphertext == kem_ciphertext;
}

bool PeerRouter::serialize_encrypted_datagram(
    const Message& msg,
    const std::string& session_key,
    char* buffer,
    const size_t buf_size,
    size_t& out_len) const {
    std::string encryption_key;
    std::string auth_key;
    if (!derive_transport_keys(session_key, encryption_key, auth_key)) {
        return false;
    }

    if (buf_size <= HMAC_SIZE + AES_IV_SIZE) {
        return false;
    }

    const size_t fixed_plaintext_size = buf_size - HMAC_SIZE - AES_IV_SIZE;
    std::string plaintext;
    if (!serialize_message_with_random_padding(msg, fixed_plaintext_size, plaintext)) {
        return false;
    }

    AES_wrapper aes;
    aes.set(encryption_key);
    const std::string ciphertext = aes.encrypt(plaintext);
    if ((ciphertext.empty() && !plaintext.empty()) ||
        ciphertext.size() != (fixed_plaintext_size + AES_IV_SIZE)) {
        return false;
    }

    std::array<uint8_t, HMAC_SIZE> hmac{};
    if (!compute_hmac_bytes(auth_key, ciphertext, hmac)) {
        return false;
    }

    out_len = buf_size;

    std::memcpy(buffer, ciphertext.data(), ciphertext.size());
    std::memcpy(buffer + ciphertext.size(), hmac.data(), HMAC_SIZE);
    return true;
}

bool PeerRouter::decrypt_datagram_to_message(
    const char* buffer,
    const size_t len,
    const std::string& session_key,
    Message& msg) const {
    if (len <= HMAC_SIZE) {
        return false;
    }

    std::string encryption_key;
    std::string auth_key;
    if (!derive_transport_keys(session_key, encryption_key, auth_key)) {
        return false;
    }

    const std::string ciphertext(buffer, len - HMAC_SIZE);
    std::array<uint8_t, HMAC_SIZE> expected_hmac{};
    if (!compute_hmac_bytes(auth_key, ciphertext, expected_hmac)) {
        return false;
    }
    if (!constant_time_compare(
            expected_hmac.data(),
            reinterpret_cast<const uint8_t*>(buffer + len - HMAC_SIZE),
            HMAC_SIZE)) {
        return false;
    }

    AES_wrapper aes;
    aes.set(encryption_key);
    const std::string plaintext = aes.decrypt(ciphertext);
    if (plaintext.empty() && ciphertext.size() > AES_IV_SIZE) {
        return false;
    }
    return Message::deserialize(plaintext.data(), plaintext.size(), msg);
}

bool PeerRouter::send_bootstrap_datagram(
    const Message& msg,
    const uint32_t ip, const uint16_t port,
    const std::string& kem_ciphertext,
    const std::string& shared_secret) {
    char buffer[BUFFER_SIZE]{};
    size_t len = 0;
    if (!serialize_bootstrap_datagram(
            msg, kem_ciphertext, shared_secret, buffer, BUFFER_SIZE, len)) {
        record_event("bootstrap wrap failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " endpoint=" + std::to_string(ip) + ":" + std::to_string(port));
        return false;
    }

    if (len != BUFFER_SIZE) {
        record_event("bootstrap wrap failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " bytes=" + std::to_string(len));
        return false;
    }

    if (!enqueue_bootstrap_message(msg, kem_ciphertext, shared_secret, ip, port)) {
        record_event("bootstrap queue failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " bytes=" + std::to_string(len));
        return false;
    }
    return true;
}

bool PeerRouter::send_handshake_init(
    const uint32_t ip, const uint16_t port,
    const std::string& peer_bundle,
    const std::string& expected_peer_id_hex) {
    if (!identity || peer_bundle.empty()) {
        return false;
    }

    const std::string my_bundle = identity->serialize_public_bundle();
    const std::string nonce = random_bytes(32);
    const int64_t challenge_timestamp_ms = now_ms();

    std::string kem_ciphertext;
    std::string shared_secret;
    if (!PQIdentity::encapsulate_to_bundle(peer_bundle, kem_ciphertext, shared_secret)) {
        return false;
    }

    const std::string init_transcript = build_transcript({
        "HS1",
        id_to_hex(my_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        my_bundle,
        kem_ciphertext
    });
    const std::string signature = identity->sign_message(init_transcript);

    Message hs = Message::create(MessageType::HANDSHAKE_INIT, my_id, next_seq());
    hs.append_string(my_bundle);
    hs.append_string(nonce);
    hs.append_u64(static_cast<uint64_t>(challenge_timestamp_ms));
    hs.append_string(kem_ciphertext);
    hs.append_string(signature);

    {
        std::lock_guard lk(bootstrap_mtx);
        pending_handshakes[nonce] = PendingHandshakeState{
            challenge_timestamp_ms,
            expected_peer_id_hex,
            peer_bundle
        };
    }

    if (!send_bootstrap_datagram(hs, ip, port, kem_ciphertext, shared_secret)) {
        std::lock_guard lk(bootstrap_mtx);
        pending_handshakes.erase(nonce);
        return false;
    }

    record_event("send handshake_init to " +
                 std::to_string(ip) + ":" + std::to_string(port) +
                 " payload=" + std::to_string(hs.payload.size()));
    return true;
}

bool PeerRouter::is_bootstrap_challenge_fresh(
    const int64_t challenge_timestamp_ms) const {
    const int64_t age_ms = now_ms() - challenge_timestamp_ms;
    const int64_t window_ms =
        static_cast<int64_t>(BOOTSTRAP_CHALLENGE_WINDOW_SEC) * 1000;
    return age_ms >= -window_ms && age_ms <= window_ms;
}

bool PeerRouter::accept_bootstrap_replay_marker(
    const std::string& peer_bundle,
    const std::string& nonce,
    const int64_t challenge_timestamp_ms) {
    const std::string bundle_hash = sha256::hash(peer_bundle);
    const std::string replay_key = build_transcript({bundle_hash, nonce});
    const int64_t now = now_ms();
    const int64_t replay_window_ms =
        static_cast<int64_t>(BOOTSTRAP_REPLAY_WINDOW_SEC) * 1000;
    const int64_t sweep_interval_ms =
        static_cast<int64_t>(BOOTSTRAP_REPLAY_SWEEP_INTERVAL_SEC) * 1000;

    std::lock_guard lk(bootstrap_mtx);
    if ((now - last_bootstrap_replay_sweep_ms) >= sweep_interval_ms) {
        for (auto it = bootstrap_replay_cache.begin();
             it != bootstrap_replay_cache.end();) {
            if ((now - it->second) > replay_window_ms) {
                it = bootstrap_replay_cache.erase(it);
            } else {
                ++it;
            }
        }
        last_bootstrap_replay_sweep_ms = now;
    }

    auto it = bootstrap_replay_cache.find(replay_key);
    if (it != bootstrap_replay_cache.end() &&
        (now - it->second) <= replay_window_ms) {
        return false;
    }

    (void)challenge_timestamp_ms;
    bootstrap_replay_cache[replay_key] = now;
    return true;
}

void PeerRouter::start_session_with_peer(const node& peer) {
    if (peer.get_id() == my_id) {
        return;
    }
    if (peer.get_ip() == 0 || peer.get_port() == 0) {
        return;
    }
    if (has_endpoint_session_for_peer(peer)) {
        return;
    }
    maybe_start_handshake(peer.get_id(), peer.get_ip(), peer.get_port());
}

// ---------------------------------------------------------------------------
// Send helpers
// ---------------------------------------------------------------------------
bool PeerRouter::send_to(const Message& msg, uint32_t ip, uint16_t port) {
    char buffer[BUFFER_SIZE]{};
    size_t len = 0;
    std::string endpoint_session_key;
    if (is_plaintext_handshake(static_cast<MessageType>(msg.header.msg_type))) {
        record_event("plaintext transport blocked type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " endpoint=" + std::to_string(ip) + ":" + std::to_string(port));
        return false;
    }
    if (!lookup_endpoint_session_key(ip, port, endpoint_session_key)) {
        std::array<char, NODE_ID_SIZE> peer_id{};
        if (resolve_endpoint_peer_id(ip, port, peer_id)) {
            maybe_start_handshake(peer_id, ip, port);
        }
        record_event("missing endpoint session type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " endpoint=" + std::to_string(ip) + ":" + std::to_string(port));
        return false;
    }
    if (!serialize_encrypted_datagram(msg, endpoint_session_key, buffer, BUFFER_SIZE, len)) {
        record_event("transport wrap failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " endpoint=" + std::to_string(ip) + ":" + std::to_string(port));
        return false;
    }

    if (len == 0 || len != BUFFER_SIZE) {
        record_event("serialize failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " payload=" + std::to_string(msg.payload.size()) +
                     " buffer=" + std::to_string(BUFFER_SIZE) +
                     " bytes=" + std::to_string(len));
#ifndef NDEBUG
        LogFile::getInstance().write(
            "Serialize failed for message type " +
            std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
            " payload=" + std::to_string(msg.payload.size()) +
            " buffer=" + std::to_string(BUFFER_SIZE) +
            " bytes=" + std::to_string(len),
            "PeerRouter::send_to", WARNING);
#endif
        return false;
    }
    if (!enqueue_transport_message(msg, endpoint_session_key, ip, port)) {
#ifndef NDEBUG
        LogFile::getInstance().write(
            "Normalized queue failed for message type " +
            std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
            " bytes=" + std::to_string(len) +
            " endpoint=" + std::to_string(ip) + ":" + std::to_string(port),
            "PeerRouter::send_to", WARNING);
#endif
        record_event("normalized queue failed type=" +
                     std::to_string(static_cast<unsigned int>(msg.header.msg_type)) +
                     " bytes=" + std::to_string(len));
        return false;
    }
    return true;
}

bool PeerRouter::send_to_peer(const Message& msg,
                               const std::array<char, NODE_ID_SIZE>& peer_id) {
    for (const auto& m : group_mgr.get_info().members) {
        if (m.peer.get_id() == peer_id) {
            if (!has_endpoint_session_for_peer(m.peer)) {
                start_session_with_peer(m.peer);
                return false;
            }
            return send_to(msg, m.peer.get_ip(), m.peer.get_port());
        }
    }
    return false;
}

bool PeerRouter::enqueue_transport_message(const Message& msg,
                                           const std::string& session_key,
                                           const uint32_t ip,
                                           const uint16_t port,
                                           const bool is_cover) {
    if (!socket || session_key.empty() || ip == 0 || port == 0) {
        return false;
    }

    QueuedDatagram datagram;
    datagram.ip = ip;
    datagram.port = port;
    datagram.msg = msg;
    datagram.session_key = session_key;
    datagram.kind = QueuedDatagramKind::Transport;
    datagram.is_cover = is_cover;

    std::lock_guard lk(normalized_send_mtx);
    normalized_send_queue.push_back(std::move(datagram));
    return true;
}

bool PeerRouter::enqueue_bootstrap_message(const Message& msg,
                                           const std::string& kem_ciphertext,
                                           const std::string& shared_secret,
                                           const uint32_t ip,
                                           const uint16_t port) {
    if (!socket || kem_ciphertext.empty() || shared_secret.empty() ||
        ip == 0 || port == 0) {
        return false;
    }

    QueuedDatagram datagram;
    datagram.ip = ip;
    datagram.port = port;
    datagram.msg = msg;
    datagram.kem_ciphertext = kem_ciphertext;
    datagram.shared_secret = shared_secret;
    datagram.kind = QueuedDatagramKind::Bootstrap;

    std::lock_guard lk(normalized_send_mtx);
    normalized_send_queue.push_back(std::move(datagram));
    return true;
}

bool PeerRouter::serialize_queued_datagram(const QueuedDatagram& datagram,
                                           char* buffer,
                                           const size_t buf_size,
                                           size_t& out_len) const {
    if (!buffer || buf_size != BUFFER_SIZE || datagram.ip == 0 || datagram.port == 0) {
        return false;
    }

    Message outbound = datagram.msg;
    outbound.header.timestamp_ms = now_ms();

    if (datagram.kind == QueuedDatagramKind::Bootstrap) {
        return serialize_bootstrap_datagram(
            outbound,
            datagram.kem_ciphertext,
            datagram.shared_secret,
            buffer,
            buf_size,
            out_len);
    }

    return serialize_encrypted_datagram(
        outbound,
        datagram.session_key,
        buffer,
        buf_size,
        out_len);
}

bool PeerRouter::process_normalized_egress_once() {
    QueuedDatagram datagram;
    bool have_packet = false;
    {
        std::lock_guard lk(normalized_send_mtx);
        if (!normalized_send_queue.empty()) {
            datagram = std::move(normalized_send_queue.front());
            normalized_send_queue.pop_front();
            have_packet = true;
        }
    }

    if (!have_packet) {
        std::string cover_packet;
        have_packet = build_cover_packet(datagram.ip, datagram.port, cover_packet);
        if (have_packet) {
            datagram.is_cover = true;
            std::lock_guard lk(send_mtx);
            const bool sent = socket && socket->send_data(
                cover_packet.data(),
                cover_packet.size(),
                datagram.ip,
                datagram.port);
            if (sent && socket) {
                socket->register_nat_keepalive_endpoint(datagram.ip, datagram.port);
            } else if (!sent) {
                record_event("cover normalized send failed endpoint=" +
                             std::to_string(datagram.ip) + ":" +
                             std::to_string(datagram.port));
            }
            return sent;
        }
    }

    if (!have_packet || !socket) {
        return false;
    }

    char buffer[BUFFER_SIZE]{};
    size_t len = 0;
    if (!serialize_queued_datagram(datagram, buffer, BUFFER_SIZE, len) ||
        len != BUFFER_SIZE) {
        record_event(std::string(datagram.is_cover ? "cover" : "data") +
                     " normalized serialize failed endpoint=" +
                     std::to_string(datagram.ip) + ":" +
                     std::to_string(datagram.port));
        return false;
    }

    std::lock_guard lk(send_mtx);
    const bool sent = socket->send_data(
        buffer,
        len,
        datagram.ip,
        datagram.port);
    if (sent) {
        socket->register_nat_keepalive_endpoint(datagram.ip, datagram.port);
    } else {
        record_event(std::string(datagram.is_cover ? "cover" : "data") +
                     " normalized send failed endpoint=" +
                     std::to_string(datagram.ip) + ":" +
                     std::to_string(datagram.port));
    }
    return sent;
}

bool PeerRouter::build_cover_packet(uint32_t& ip,
                                    uint16_t& port,
                                    std::string& packet) {
    ip = 0;
    port = 0;
    packet.clear();

    const auto& members = group_mgr.get_info().members;
    if (members.empty()) {
        return false;
    }

    const size_t member_count = members.size();
    for (size_t offset = 0; offset < member_count; ++offset) {
        const size_t index = (normalized_cover_peer_cursor + offset) % member_count;
        const node& peer = members[index].peer;
        if (peer.get_id() == my_id || peer.get_ip() == 0 || peer.get_port() == 0) {
            continue;
        }

        std::string endpoint_session_key;
        if (!lookup_endpoint_session_key(peer.get_ip(), peer.get_port(),
                                         endpoint_session_key)) {
            if (!peer.get_public_key().empty()) {
                start_session_with_peer(peer);
            }
            continue;
        }

        std::string dummy = hidden_mgr.generate_cover_cell();
        if (dummy.size() != CIRCUIT_CELL_SIZE) {
            dummy.resize(CIRCUIT_CELL_SIZE, '\0');
        }

        Message cover = Message::create(MessageType::DATA, my_id, next_seq());
        cover.header.flags |= FLAG_PADDED;
        cover.payload.assign(dummy.begin(), dummy.end());

        QueuedDatagram datagram;
        datagram.ip = peer.get_ip();
        datagram.port = peer.get_port();
        datagram.msg = std::move(cover);
        datagram.session_key = endpoint_session_key;
        datagram.kind = QueuedDatagramKind::Transport;
        datagram.is_cover = true;

        char buffer[BUFFER_SIZE]{};
        size_t len = 0;
        if (!serialize_queued_datagram(
                datagram,
                buffer,
                BUFFER_SIZE,
                len) ||
            len != BUFFER_SIZE) {
            continue;
        }

        ip = datagram.ip;
        port = datagram.port;
        packet.assign(buffer, len);
        normalized_cover_peer_cursor = (index + 1) % member_count;
        return true;
    }

    return false;
}

uint32_t PeerRouter::next_seq() { return seq_counter++; }

bool PeerRouter::build_circuit_along_path(const std::vector<node>& path,
                                          uint32_t& circuit_id) {
    circuit_id = 0;
    if (path.size() < CIRCUIT_MIN_HOPS || path.size() > CIRCUIT_MAX_HOPS) {
        record_event("hidden circuit build failed: path length outside 3-7 hop bounds");
        return false;
    }

    std::unordered_set<std::string> used_ids;
    for (const auto& hop : path) {
        if (hop.get_ip() == 0 || hop.get_port() == 0 || hop.get_public_key().empty()) {
            record_event("hidden circuit build failed: path contains incomplete hop");
            return false;
        }
        if (!used_ids.insert(id_to_hex(hop.get_id())).second) {
            record_event("hidden circuit build failed: path contains duplicate hop");
            return false;
        }
    }

    const node& destination = path.back();
    std::string onion_skin;
    circuit_id = circuit_mgr.prepare_create(path.front(), onion_skin);
    if (circuit_id == 0) {
        record_event("hidden circuit build failed: create preparation");
        return false;
    }

    {
        std::lock_guard lk(hidden_session_mtx);
        pending_hidden_circuit_builds[circuit_id] = PendingHiddenCircuitBuild{
            path,
            0,
            destination.get_id()
        };
        hidden_circuit_by_destination[id_to_hex(destination.get_id())] = circuit_id;
    }

    Message create = Message::create(MessageType::CIRCUIT_CREATE,
                                     my_id, next_seq());
    create.append_u32(circuit_id);
    create.append_u16(static_cast<uint16_t>(onion_skin.size()));
    create.append(onion_skin.data(), onion_skin.size());
    if (!send_to(create,
                 path.front().get_ip(),
                 path.front().get_port())) {
        record_event("hidden circuit build failed: first hop send");
        std::lock_guard lk(hidden_session_mtx);
        pending_hidden_circuit_builds.erase(circuit_id);
        hidden_circuit_by_destination.erase(id_to_hex(destination.get_id()));
        pending_hidden_payloads.erase(circuit_id);
        return false;
    }

    record_event("hidden circuit create sent path_hops=" + std::to_string(path.size()) +
                 " destination=" + destination.endpoint_string());
    return true;
}

bool PeerRouter::build_circuit_to_peer(const node& destination,
                                       const std::vector<node>& relay_candidates,
                                       uint32_t& circuit_id,
                                       size_t preferred_total_hops) {
    circuit_id = 0;
    if (destination.get_ip() == 0 || destination.get_port() == 0 ||
        destination.get_public_key().empty()) {
        record_event("hidden circuit build failed: missing destination or relays");
        return false;
    }
    if (relay_candidates.size() < (CIRCUIT_MIN_HOPS - 1)) {
        record_event("hidden circuit build failed: insufficient relays");
        return false;
    }

    const size_t max_total_hops =
        std::min<size_t>(CIRCUIT_MAX_HOPS, relay_candidates.size() + 1U);
    preferred_total_hops = std::clamp(preferred_total_hops, CIRCUIT_MIN_HOPS, max_total_hops);
    const size_t relay_count_needed = preferred_total_hops - 1U;

    std::vector<node> shuffled_relays = relay_candidates;
    secure_shuffle_path(shuffled_relays);

    std::vector<node> path;
    path.reserve(preferred_total_hops);
    std::unordered_set<std::string> used_ids;
    for (const auto& relay : shuffled_relays) {
        if (relay.get_ip() == 0 || relay.get_port() == 0 ||
            relay.get_public_key().empty()) {
            continue;
        }
        const std::string relay_id_hex = id_to_hex(relay.get_id());
        if (!used_ids.insert(relay_id_hex).second) {
            continue;
        }
        path.push_back(relay);
        if (path.size() >= relay_count_needed) {
            break;
        }
    }
    if (path.size() < relay_count_needed) {
        record_event("hidden circuit build failed: eligible relay set too small");
        return false;
    }
    path.push_back(destination);
    return build_circuit_along_path(path, circuit_id);
}

#ifdef DEMO_MODE
bool PeerRouter::configure_hidden_fake_traffic_paths() {
    std::vector<node> candidates;
    for (const auto& member : group_mgr.snapshot_info().members) {
        if (member.peer.get_id() == my_id) {
            continue;
        }
        candidates.push_back(member.peer);
    }

    if (!hidden_mgr.plan_fake_traffic_paths(candidates, CIRCUIT_MIN_HOPS, CIRCUIT_MAX_HOPS)) {
        record_event("hidden fake traffic paths unavailable: need at least 6 eligible peers");
        return false;
    }

    std::vector<node> send_path;
    std::vector<node> return_path;
    if (hidden_mgr.get_fake_traffic_paths(send_path, return_path)) {
        record_event("hidden fake traffic paths planned send_hops=" +
                     std::to_string(send_path.size()) +
                     " return_hops=" + std::to_string(return_path.size()));
    }
    return true;
}

bool PeerRouter::send_hidden_fake_traffic(const std::vector<node>& path,
                                          const std::string& direction) {
    if (path.size() < CIRCUIT_MIN_HOPS) {
        return false;
    }

    const node& destination = path.back();
    const std::string destination_key = id_to_hex(destination.get_id());
    uint32_t circuit_id = 0;
    bool circuit_build_pending = false;
    {
        std::lock_guard lk(hidden_session_mtx);
        auto it = hidden_circuit_by_destination.find(destination_key);
        if (it != hidden_circuit_by_destination.end()) {
            circuit_id = it->second;
            circuit_build_pending =
                pending_hidden_circuit_builds.find(circuit_id) !=
                pending_hidden_circuit_builds.end();
        }
    }

    if (circuit_id == 0 || (!circuit_build_pending && !circuit_mgr.is_active(circuit_id))) {
        if (!build_circuit_along_path(path, circuit_id)) {
            return false;
        }
    }

    const std::string payload = hidden_mgr.next_fake_traffic_payload(direction);
    {
        std::lock_guard lk(hidden_session_mtx);
        pending_hidden_payloads[circuit_id].push_back(payload);
    }

    if (circuit_mgr.is_active(circuit_id)) {
        return flush_hidden_payload_queue(circuit_id);
    }

    record_event("hidden fake traffic queued direction=" + direction +
                 " hops=" + std::to_string(path.size()));
    return true;
}
#endif

bool PeerRouter::start_next_hidden_extend(uint32_t circuit_id) {
    PendingHiddenCircuitBuild pending;
    {
        std::lock_guard lk(hidden_session_mtx);
        auto it = pending_hidden_circuit_builds.find(circuit_id);
        if (it == pending_hidden_circuit_builds.end()) {
            return false;
        }
        if (it->second.established_hops >= it->second.path.size()) {
            pending_hidden_circuit_builds.erase(it);
            return false;
        }
        pending = it->second;
    }

    const node& next_hop = pending.path[pending.established_hops];
    std::string payload;
    if (!circuit_mgr.prepare_extend(circuit_id, next_hop, payload)) {
        record_event("hidden circuit extend failed: prepare extend");
        return false;
    }

    node first_hop;
    if (!circuit_mgr.get_first_hop(circuit_id, first_hop)) {
        record_event("hidden circuit extend failed: first hop lookup");
        return false;
    }

    Message extend = Message::create(MessageType::CIRCUIT_EXTEND,
                                     my_id, next_seq());
    extend.append_u32(circuit_id);
    extend.append_string(payload);
    if (!send_to(extend, first_hop.get_ip(), first_hop.get_port())) {
        record_event("hidden circuit extend failed: send extend");
        return false;
    }

    record_event("hidden circuit extend sent next=" + next_hop.endpoint_string());
    return true;
}

bool PeerRouter::flush_hidden_payload_queue(uint32_t circuit_id) {
    if (!circuit_mgr.is_active(circuit_id)) {
        return false;
    }

    std::deque<std::string> payloads;
    {
        std::lock_guard lk(hidden_session_mtx);
        auto it = pending_hidden_payloads.find(circuit_id);
        if (it == pending_hidden_payloads.end() || it->second.empty()) {
            pending_hidden_circuit_builds.erase(circuit_id);
            return false;
        }
        payloads = it->second;
        pending_hidden_payloads.erase(it);
        pending_hidden_circuit_builds.erase(circuit_id);
    }

    node first_hop;
    if (!circuit_mgr.get_first_hop(circuit_id, first_hop)) {
        return false;
    }

    bool sent_any = false;
    while (!payloads.empty()) {
        const std::string payload = payloads.front();
        payloads.pop_front();

        Message inner = Message::create(MessageType::DATA, my_id, next_seq());
        inner.payload.assign(payload.begin(), payload.end());

        char inner_buffer[BUFFER_SIZE]{};
        const size_t inner_len = inner.serialize(inner_buffer, BUFFER_SIZE);
        if (inner_len == 0) {
            continue;
        }

        const std::string cell = circuit_mgr.wrap_cell(
            circuit_id,
            std::string(inner_buffer, inner_len));
        if (cell.empty()) {
            continue;
        }

        Message relay = Message::create(MessageType::CIRCUIT_RELAY,
                                        my_id, next_seq());
        relay.append_u32(circuit_id);
        relay.append_u8(0);
        relay.append_string(cell);
        sent_any = send_to(relay, first_hop.get_ip(), first_hop.get_port()) || sent_any;
    }

    if (sent_any) {
        record_event("hidden payload flushed on circuit " + std::to_string(circuit_id));
    }
    return sent_any;
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------
void PeerRouter::enable_hidden_mode() {
    hidden_mgr.enable_hidden_mode();
#ifdef DEMO_MODE
    if (configure_hidden_fake_traffic_paths()) {
        std::vector<node> send_path;
        std::vector<node> return_path;
        if (hidden_mgr.get_fake_traffic_paths(send_path, return_path)) {
            send_hidden_fake_traffic(send_path, "send");
            send_hidden_fake_traffic(return_path, "return");
        }
    }
#endif
}

void PeerRouter::set_cover_traffic_enabled(bool enabled) {
    runtime_options.cover_traffic_enabled = enabled;
}

void PeerRouter::configure_random_walk(uint8_t max_hops, uint32_t delay_jitter_ms) {
    runtime_options.random_walk_max_hops =
        std::clamp<uint8_t>(max_hops, 1, static_cast<uint8_t>(RANDOM_WALK_MAX_HOPS));
    runtime_options.random_walk_delay_jitter_ms =
        std::max<uint32_t>(delay_jitter_ms, 1);
}

InvitationToken PeerRouter::invite_peer(
    const std::string& invitee_pubkey_hash) {
    return invitation_mgr.create_token(my_id, invitee_pubkey_hash, *identity);
}

InvitationToken PeerRouter::issue_demo_invite(
    const std::string& invitee_pubkey_hash) {
    return invitation_mgr.create_token(my_id, invitee_pubkey_hash, *identity, true);
}

bool PeerRouter::send_data_to(
    const std::array<char, NODE_ID_SIZE>& peer_id,
    const std::string& data) {

    Message msg = Message::create(MessageType::DATA, my_id, next_seq());

    if (hidden_mgr.is_hidden()) {
        node destination;
        std::vector<node> relay_candidates;
        for (const auto& member : group_mgr.get_info().members) {
            if (member.peer.get_id() == my_id) {
                continue;
            }
            if (member.peer.get_id() == peer_id) {
                destination = member.peer;
                continue;
            }
            relay_candidates.push_back(member.peer);
        }

        if (destination.get_ip() == 0 || destination.get_port() == 0 ||
            destination.get_public_key().empty()) {
            record_event("hidden send failed: destination unavailable");
            return false;
        }

        const std::string destination_key = id_to_hex(peer_id);
        uint32_t circuit_id = 0;
        bool circuit_build_pending = false;
        {
            std::lock_guard lk(hidden_session_mtx);
            auto it = hidden_circuit_by_destination.find(destination_key);
            if (it != hidden_circuit_by_destination.end()) {
                circuit_id = it->second;
                circuit_build_pending =
                    pending_hidden_circuit_builds.find(circuit_id) !=
                    pending_hidden_circuit_builds.end();
            }
        }

        if (circuit_id == 0 || (!circuit_build_pending && !circuit_mgr.is_active(circuit_id))) {
            const size_t preferred_total_hops =
                random_inclusive_size_t(
                    CIRCUIT_MIN_HOPS,
                    std::min<size_t>(CIRCUIT_MAX_HOPS, relay_candidates.size() + 1U));
            if (!build_circuit_to_peer(destination,
                                       relay_candidates,
                                       circuit_id,
                                       preferred_total_hops)) {
                return false;
            }
        }

        {
            std::lock_guard lk(hidden_session_mtx);
            pending_hidden_payloads[circuit_id].push_back(data);
        }

        if (circuit_mgr.is_active(circuit_id)) {
            return flush_hidden_payload_queue(circuit_id);
        }

        record_event("hidden circuit pending activation for " + destination.endpoint_string());
        return true;
    }

    msg.payload.assign(data.begin(), data.end());

    if (!has_session_key(peer_id)) {
        for (const auto& member : group_mgr.get_info().members) {
            if (member.peer.get_id() == peer_id) {
                start_session_with_peer(member.peer);
                break;
            }
        }
        return false;
    }

    return send_to_peer(msg, peer_id);
}

bool PeerRouter::setup_hidden_intro_points(size_t count) {
    std::vector<node> candidates;
    for (const auto& member : group_mgr.snapshot_info().members) {
        if (member.peer.get_id() == my_id) {
            continue;
        }
        candidates.push_back(member.peer);
    }
    return hidden_mgr.setup_intro_points(candidates, count);
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------
bool PeerRouter::is_running() const { return running.load(); }
bool PeerRouter::is_head()    const { return group_mgr.am_i_head(); }
const GroupInfo& PeerRouter::get_group_info() const {
    return group_mgr.get_info();
}
GroupInfo PeerRouter::snapshot_group_info() const {
    return group_mgr.snapshot_info();
}
bool PeerRouter::is_cover_traffic_enabled() const {
    return runtime_options.cover_traffic_enabled;
}
bool PeerRouter::is_hidden_mode_enabled() const {
    return hidden_mgr.is_hidden();
}
uint8_t PeerRouter::get_random_walk_max_hops() const {
    return runtime_options.random_walk_max_hops;
}
uint32_t PeerRouter::get_random_walk_delay_jitter_ms() const {
    return runtime_options.random_walk_delay_jitter_ms;
}
std::vector<PeerRouter::PeerReconnectSnapshot> PeerRouter::snapshot_peer_statuses() const {
    std::vector<PeerReconnectSnapshot> out;
    std::lock_guard lk(reconnect_mtx);
    out.reserve(reconnect_states.size());
    for (const auto& [peer_id_hex, state] : reconnect_states) {
        out.push_back(PeerReconnectSnapshot{
            peer_id_hex,
            state.status,
            state.last_probe_ms,
            state.last_handshake_ms,
            state.last_seen_ms,
            state.probe_failures,
            state.handshake_failures
        });
    }
    return out;
}
std::vector<PeerRouter::ReceivedDataRecord> PeerRouter::snapshot_received_data() const {
    std::lock_guard lk(inbox_mtx);
    return std::vector<ReceivedDataRecord>(received_data.begin(), received_data.end());
}
std::vector<std::string> PeerRouter::snapshot_recent_events() const {
    std::lock_guard lk(event_mtx);
    return std::vector<std::string>(recent_events.begin(), recent_events.end());
}
std::string PeerRouter::hidden_descriptor() const {
    return hidden_mgr.create_descriptor();
}
std::string PeerRouter::hidden_cover_sample() const {
    return hidden_mgr.generate_cover_cell();
}

void PeerRouter::record_event(std::string event) {
    std::lock_guard lk(event_mtx);
    if (recent_events.size() >= 64) {
        recent_events.pop_front();
    }
    recent_events.push_back(std::move(event));
}

} // namespace protocol
