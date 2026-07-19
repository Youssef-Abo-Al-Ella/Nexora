#include <gtest/gtest.h>
#include <protocol/message.h>
#include <protocol/group.h>
#include <protocol/peer_router.h>
#include <protocol/invitation.h>
#include <protocol/heartbeat.h>
#include <protocol/timing_guard.h>

#include <crypto.h>
#include <chrono>
#include <thread>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <openssl/hmac.h>

struct PeerRouterTestAccess {
    static bool serialize_encrypted_datagram(
        const protocol::PeerRouter& router,
        const protocol::Message& msg,
        const std::string& session_key,
        char* buffer,
        const size_t buf_size,
        size_t& out_len) {
        return router.serialize_encrypted_datagram(
            msg, session_key, buffer, buf_size, out_len);
    }

    static bool decrypt_datagram_to_message(
        const protocol::PeerRouter& router,
        const char* buffer,
        const size_t len,
        const std::string& session_key,
        protocol::Message& msg) {
        return router.decrypt_datagram_to_message(
            buffer, len, session_key, msg);
    }

    static bool serialize_bootstrap_datagram(
        const protocol::PeerRouter& router,
        const protocol::Message& msg,
        const std::string& kem_ciphertext,
        const std::string& shared_secret,
        char* buffer,
        const size_t buf_size,
        size_t& out_len) {
        return router.serialize_bootstrap_datagram(
            msg, kem_ciphertext, shared_secret, buffer, buf_size, out_len);
    }

    static bool decrypt_bootstrap_datagram_to_message(
        const protocol::PeerRouter& router,
        const char* buffer,
        const size_t len,
        protocol::Message& msg) {
        return router.decrypt_bootstrap_datagram_to_message(
            buffer, len, msg);
    }

    static bool is_bootstrap_challenge_fresh(
        const protocol::PeerRouter& router,
        const int64_t challenge_timestamp_ms) {
        return router.is_bootstrap_challenge_fresh(challenge_timestamp_ms);
    }

    static bool accept_bootstrap_replay_marker(
        protocol::PeerRouter& router,
        const std::string& peer_bundle,
        const std::string& nonce,
        const int64_t challenge_timestamp_ms) {
        return router.accept_bootstrap_replay_marker(
            peer_bundle, nonce, challenge_timestamp_ms);
    }

    static std::string make_endpoint_key(
        const protocol::PeerRouter& router,
        const uint32_t ip,
        const uint16_t port) {
        return router.make_endpoint_key(ip, port);
    }

    static void add_group_member(
        protocol::PeerRouter& router,
        const node& member) {
        router.group_mgr.add_member(member);
    }

    static void set_endpoint_session_key(
        protocol::PeerRouter& router,
        const uint32_t ip,
        const uint16_t port,
        const std::string& session_key) {
        router.endpoint_session_keys[router.make_endpoint_key(ip, port)] = session_key;
    }

    static bool build_cover_packet(
        protocol::PeerRouter& router,
        uint32_t& ip,
        uint16_t& port,
        std::string& packet) {
        return router.build_cover_packet(ip, port, packet);
    }

    static bool send_to(
        protocol::PeerRouter& router,
        const protocol::Message& msg,
        const uint32_t ip,
        const uint16_t port) {
        return router.send_to(msg, ip, port);
    }

    static bool send_bootstrap_datagram(
        protocol::PeerRouter& router,
        const protocol::Message& msg,
        const uint32_t ip,
        const uint16_t port,
        const std::string& kem_ciphertext,
        const std::string& shared_secret) {
        return router.send_bootstrap_datagram(
            msg, ip, port, kem_ciphertext, shared_secret);
    }

    static bool process_normalized_egress_once(
        protocol::PeerRouter& router) {
        return router.process_normalized_egress_once();
    }

    static void transport_normalization_loop(
        protocol::PeerRouter& router) {
        router.transport_normalization_loop();
    }

    static void set_running(
        protocol::PeerRouter& router,
        const bool value) {
        router.running.store(value);
    }

    static void set_bootstrap_replay_entry(
        protocol::PeerRouter& router,
        const std::string& replay_key,
        const int64_t accepted_at_ms) {
        router.bootstrap_replay_cache[replay_key] = accepted_at_ms;
    }

    static void set_last_bootstrap_replay_sweep_ms(
        protocol::PeerRouter& router,
        const int64_t value) {
        router.last_bootstrap_replay_sweep_ms = value;
    }
};

namespace {

class FakeSock final : public sock {
public:
    struct SentPacket {
        std::string data;
        unsigned int ip = 0;
        unsigned int port = 0;
        std::chrono::steady_clock::time_point sent_at{};
        int64_t sent_at_ms = 0;
    };

    FakeSock() : sock(MYSOCK_DGRAM) {}

    bool connect_socket(unsigned int, unsigned short) override { return true; }

    bool send_data(const char* buffer,
                   size_t len,
                   unsigned int ip,
                   unsigned int port) override {
        if (!buffer || len == 0) {
            return false;
        }

        SentPacket packet;
        packet.data.assign(buffer, len);
        packet.ip = ip;
        packet.port = port;
        packet.sent_at = std::chrono::steady_clock::now();
        packet.sent_at_ms = protocol::now_ms();

        std::lock_guard<std::mutex> lock(mutex_);
        sent_packets_.push_back(std::move(packet));
        return true;
    }

    bool recv_data(char(&)[BUFFER_SIZE],
                   unsigned int* = nullptr,
                   unsigned short* = nullptr,
                   size_t* = nullptr) override {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        return false;
    }

    bool close_socket() override { return true; }
    bool is_valid() override { return true; }

    void register_nat_keepalive_endpoint(unsigned int ip,
                                         unsigned short port) override {
        std::lock_guard<std::mutex> lock(mutex_);
        keepalive_endpoints_.emplace_back(ip, port);
    }

    void set_keepalive_paused(bool paused) override {
        keepalive_paused_.store(paused);
    }

    unsigned short get_local_port() const override { return 4242; }

    std::vector<SentPacket> snapshot_sent_packets() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return sent_packets_;
    }

    bool wait_for_packet_count(const size_t expected,
                               const std::chrono::milliseconds timeout) const {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (sent_packets_.size() >= expected) {
                    return true;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return false;
    }

private:
    mutable std::mutex mutex_;
    std::vector<SentPacket> sent_packets_;
    std::vector<std::pair<unsigned int, unsigned short>> keepalive_endpoints_;
    std::atomic<bool> keepalive_paused_{false};
};

std::string test_append_len_prefixed(std::string& out, const std::string& value) {
    out += std::to_string(value.size());
    out.push_back(':');
    out += value;
    return out;
}

std::string test_build_transcript(std::initializer_list<std::string> parts) {
    std::string out;
    for (const auto& part : parts) {
        test_append_len_prefixed(out, part);
    }
    return out;
}

} // namespace

class ProtocolTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(ProtocolTest, TestMessageSerialization) {
    std::array<char, 32> test_id = {0};
    test_id[0] = 1;
    
    // Create a dummy message
    protocol::Message msg = protocol::Message::create(protocol::MessageType::JOIN_REQUEST, test_id, 123);
    
    EXPECT_EQ(msg.header.msg_type, static_cast<uint8_t>(protocol::MessageType::JOIN_REQUEST));
    EXPECT_EQ(msg.header.sequence, 123);
    EXPECT_EQ(memcmp(msg.header.sender_id.data(), test_id.data(), 32), 0);
    
    msg.append_u32(0xDEADBEEF);
    EXPECT_EQ(msg.payload.size(), 4);
    
    char buffer[2048];
    size_t size = msg.serialize(buffer, sizeof(buffer));
    EXPECT_GT(size, 82); // Header is 82 bytes
    
    protocol::Message deserialized;
    bool deserialize_success = protocol::Message::deserialize(buffer, size, deserialized);
    ASSERT_TRUE(deserialize_success);
    
    EXPECT_EQ(deserialized.header.msg_type, static_cast<uint8_t>(protocol::MessageType::JOIN_REQUEST));
    EXPECT_EQ(deserialized.header.sequence, 123);
    
    size_t pos = 0;
    uint32_t val = 0;
    protocol::Message::read_u32(deserialized.payload.data(), deserialized.payload.size(), pos, val);
    EXPECT_EQ(val, 0xDEADBEEF);
}

TEST_F(ProtocolTest, TestGroupManagerElectionFallback) {
    std::array<char, 32> my_id = {1};
    protocol::GroupManager group_mgr(my_id);
    
    node n1; n1.set_node_id(my_id);
    group_mgr.add_member(n1);

    EXPECT_EQ(group_mgr.member_count(), 1); 
    
    // Add dummy members
    node n2; n2.set_node_id({2});
    group_mgr.add_member(n2);
    
    node n3; n3.set_node_id({3});
    group_mgr.add_member(n3);
    
    EXPECT_EQ(group_mgr.member_count(), 3); 

    // Run election
    auto eligible = group_mgr.get_live_member_ids();
    auto winner = group_mgr.elect_head(1, eligible);

    // It should consistently pick the exact same winner based on the fallback hashes of IDs {1, 2, 3}.
    std::array<char, 32> empty_winner{};
    EXPECT_NE(winner, empty_winner); // not empty
    
    // Re-electing should give the same result
    auto winner2 = group_mgr.elect_head(1, eligible);
    EXPECT_EQ(winner, winner2);
}

TEST_F(ProtocolTest, TestInvitationRateLimits) {
    protocol::InvitationManager inv_mgr;
    std::array<char, 32> peer1_id = {1};
    
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    
    // Register peer that just joined
    inv_mgr.register_peer(peer1_id, now_ms);
    
    // Peer should not be able to invite yet (violates MIN_AGE_FOR_INVITE_SEC)
    EXPECT_FALSE(inv_mgr.can_invite(peer1_id));
    
    // Update peer logic by registering them as having joined min_age seconds ago
    // However, `register_peer` only registers if not present. So we need to cheat using 
    // a different peer ID or rely on the logic ignoring the overwrite attempt vs just using a different ID.
    std::array<char, 32> peer_old_id = {2};
    auto old_ms = now_ms - (protocol::MIN_AGE_FOR_INVITE_SEC + 1) * 1000;
    inv_mgr.register_peer(peer_old_id, old_ms); 
    
    // Check if can_invite passes now
    EXPECT_TRUE(inv_mgr.can_invite(peer_old_id));
}

TEST_F(ProtocolTest, TestHeartbeatLiveness) {
    protocol::HeartbeatManager hb_mgr;
    std::array<char, 32> peer2_id = {2};
    std::array<char, 32> peer3_id = {3};

    // Simulate heartbeats from peers
    hb_mgr.process(peer2_id, 1, 100, 1000);
    hb_mgr.process(peer3_id, 1, 200, 2000);

    EXPECT_TRUE(hb_mgr.is_alive(peer2_id));
    EXPECT_TRUE(hb_mgr.is_alive(peer3_id));
    
    // We can't trivially fast-forward time to test timeout unless we mock time.
    // However, we can check basic epoch transition logic.
    EXPECT_EQ(hb_mgr.get_epoch(), 0);
    
    // The first call initializes the epoch timing and usually returns true if EPOCH_DURATION_SEC passed,
    // which it hasn't, so it should be false unless initialized as expired
    EXPECT_FALSE(hb_mgr.check_epoch_boundary()); 
}

TEST_F(ProtocolTest, TestMessageU64RoundTrip) {
    std::array<char, 32> test_id = {0};
    protocol::Message msg = protocol::Message::create(protocol::MessageType::DATA, test_id, 7);
    const uint64_t value = 0x0123456789ABCDEFull;
    msg.append_u64(value);

    char buffer[2048];
    const size_t size = msg.serialize(buffer, sizeof(buffer));
    ASSERT_GT(size, 0u);

    protocol::Message deserialized;
    ASSERT_TRUE(protocol::Message::deserialize(buffer, size, deserialized));

    size_t pos = 0;
    uint64_t roundtrip = 0;
    ASSERT_TRUE(protocol::Message::read_u64(deserialized.payload.data(), deserialized.payload.size(), pos, roundtrip));
    EXPECT_EQ(roundtrip, value);
}

TEST_F(ProtocolTest, TestPostQuantumIdentityPrimitives) {
    PQIdentity initiator;
    PQIdentity responder;
    ASSERT_TRUE(initiator.generate());
    ASSERT_TRUE(responder.generate());

    const std::string responder_bundle = responder.serialize_public_bundle();
    ASSERT_FALSE(responder_bundle.empty());

    const std::string message = "pq-handshake-transcript";
    const std::string signature = initiator.sign_message(message);
    ASSERT_FALSE(signature.empty());
    EXPECT_TRUE(PQIdentity::verify_message(
        message,
        signature,
        initiator.serialize_public_bundle()));

    std::string kem_ciphertext;
    std::string initiator_secret;
    ASSERT_TRUE(PQIdentity::encapsulate_to_bundle(
        responder_bundle,
        kem_ciphertext,
        initiator_secret));

    std::string responder_secret;
    ASSERT_TRUE(responder.decapsulate(kem_ciphertext, responder_secret));
    EXPECT_EQ(initiator_secret, responder_secret);

    const std::string initiator_key = PQIdentity::hkdf_sha256(
        initiator_secret, "salt", "info", protocol::AES_KEY_SIZE);
    const std::string responder_key = PQIdentity::hkdf_sha256(
        responder_secret, "salt", "info", protocol::AES_KEY_SIZE);
    EXPECT_EQ(initiator_key, responder_key);
    EXPECT_EQ(initiator_key.size(), protocol::AES_KEY_SIZE);
}

TEST_F(ProtocolTest, TestTransportDatagramEncryptionRoundTrip) {
    std::array<char, 32> router_id = {0};
    router_id[0] = 7;
    protocol::PeerRouter router(router_id, nullptr, nullptr, nullptr);

    const std::string session_key = PQIdentity::hkdf_sha256(
        "shared-secret",
        "transport-test",
        "session",
        protocol::AES_KEY_SIZE);
    ASSERT_EQ(session_key.size(), protocol::AES_KEY_SIZE);

    std::array<char, 32> test_id = {0};
    test_id[0] = 9;
    protocol::Message msg = protocol::Message::create(protocol::MessageType::DATA, test_id, 88);
    const std::string application_data = "payload should not appear in wireshark";
    const std::string sender_id_bytes(test_id.data(), test_id.size());
    msg.append_string(application_data);

    char plaintext_buffer[2048];
    const size_t plaintext_size = msg.serialize(plaintext_buffer, sizeof(plaintext_buffer));
    ASSERT_GT(plaintext_size, 0u);
    const std::string plaintext_datagram(plaintext_buffer, plaintext_size);
    EXPECT_NE(plaintext_datagram.find(application_data), std::string::npos);
    EXPECT_NE(plaintext_datagram.find(sender_id_bytes), std::string::npos);

    char sealed_buffer[BUFFER_SIZE];
    size_t sealed_len = 0;
    ASSERT_TRUE(PeerRouterTestAccess::serialize_encrypted_datagram(
        router,
        msg, session_key, sealed_buffer, sizeof(sealed_buffer), sealed_len));
    EXPECT_EQ(sealed_len, sizeof(sealed_buffer));
    std::string sealed(sealed_buffer, sealed_len);
    ASSERT_GT(sealed.size(), protocol::HMAC_SIZE);
    EXPECT_EQ(sealed.find(application_data), std::string::npos);
    EXPECT_EQ(sealed.find(sender_id_bytes), std::string::npos);

    std::string tampered = sealed;
    tampered[tampered.size() - 1] ^= 0x01;
    protocol::Message roundtrip;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_datagram_to_message(
        router,
        sealed.data(), sealed.size(), session_key, roundtrip));
    protocol::Message rejected;
    EXPECT_FALSE(PeerRouterTestAccess::decrypt_datagram_to_message(
        router,
        tampered.data(), tampered.size(), session_key, rejected));
    size_t pos = 0;
    std::string recovered_application_data;
    ASSERT_TRUE(protocol::Message::read_string(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, recovered_application_data));
    EXPECT_EQ(recovered_application_data, application_data);
}

TEST_F(ProtocolTest, TestCoverPacketUsesFixedSizeEncryptedTransport) {
    std::array<char, 32> router_id = {0};
    router_id[0] = 0x51;
    protocol::PeerRouter router(router_id, nullptr, nullptr, nullptr);

    node peer;
    std::array<char, 32> peer_id = {0};
    peer_id[0] = 0x61;
    peer.set_node_id(peer_id);
    peer.set_ip(0x7f000001U);
    peer.set_port(4242);
    peer.set_last_seen();
    PeerRouterTestAccess::add_group_member(router, peer);

    const std::string session_key = PQIdentity::hkdf_sha256(
        "cover-shared-secret",
        "cover-transport-test",
        "session",
        protocol::AES_KEY_SIZE);
    ASSERT_EQ(session_key.size(), protocol::AES_KEY_SIZE);
    PeerRouterTestAccess::set_endpoint_session_key(
        router,
        peer.get_ip(),
        peer.get_port(),
        session_key);

    uint32_t ip = 0;
    uint16_t port = 0;
    std::string packet;
    ASSERT_TRUE(PeerRouterTestAccess::build_cover_packet(router, ip, port, packet));
    EXPECT_EQ(ip, peer.get_ip());
    EXPECT_EQ(port, peer.get_port());
    EXPECT_EQ(packet.size(), BUFFER_SIZE);

    protocol::Message cover;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_datagram_to_message(
        router,
        packet.data(),
        packet.size(),
        session_key,
        cover));
    EXPECT_EQ(cover.header.msg_type, static_cast<uint8_t>(protocol::MessageType::DATA));
    EXPECT_NE(cover.header.flags & protocol::FLAG_PADDED, 0);
    EXPECT_EQ(cover.payload.size(), protocol::CIRCUIT_CELL_SIZE);
}

TEST_F(ProtocolTest, TestIdleNormalizedEgressSendsFixedSizeCoverWithoutCoverFlag) {
    FakeSock sock;
    std::array<char, 32> router_id = {0};
    router_id[0] = 0x52;
    protocol::PeerRouter router(router_id, &sock, nullptr, nullptr);

    node peer;
    std::array<char, 32> peer_id = {0};
    peer_id[0] = 0x62;
    peer.set_node_id(peer_id);
    peer.set_ip(0x7f000001U);
    peer.set_port(5252);
    peer.set_last_seen();
    PeerRouterTestAccess::add_group_member(router, peer);

    const std::string session_key = PQIdentity::hkdf_sha256(
        "idle-cover-secret",
        "idle-cover-transport-test",
        "session",
        protocol::AES_KEY_SIZE);
    ASSERT_EQ(session_key.size(), protocol::AES_KEY_SIZE);
    PeerRouterTestAccess::set_endpoint_session_key(
        router,
        peer.get_ip(),
        peer.get_port(),
        session_key);

    ASSERT_TRUE(PeerRouterTestAccess::process_normalized_egress_once(router));
    const auto packets = sock.snapshot_sent_packets();
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets.front().data.size(), BUFFER_SIZE);
    EXPECT_EQ(packets.front().ip, peer.get_ip());
    EXPECT_EQ(packets.front().port, peer.get_port());

    protocol::Message cover;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_datagram_to_message(
        router,
        packets.front().data.data(),
        packets.front().data.size(),
        session_key,
        cover));
    EXPECT_EQ(cover.header.msg_type, static_cast<uint8_t>(protocol::MessageType::DATA));
    EXPECT_NE(cover.header.flags & protocol::FLAG_PADDED, 0);
    EXPECT_EQ(cover.payload.size(), protocol::CIRCUIT_CELL_SIZE);
}

TEST_F(ProtocolTest, TestNormalizedTransportEgressRestampsTimestampAtSendTime) {
    FakeSock sock;
    std::array<char, 32> router_id = {0};
    router_id[0] = 0x53;
    protocol::PeerRouter router(router_id, &sock, nullptr, nullptr);

    const uint32_t ip = 0x7f000001U;
    const uint16_t port = 6262;
    const std::string session_key = PQIdentity::hkdf_sha256(
        "restamp-shared-secret",
        "restamp-transport-test",
        "session",
        protocol::AES_KEY_SIZE);
    ASSERT_EQ(session_key.size(), protocol::AES_KEY_SIZE);
    PeerRouterTestAccess::set_endpoint_session_key(router, ip, port, session_key);

    std::array<char, 32> sender_id = {0};
    sender_id[0] = 0x71;
    protocol::Message msg = protocol::Message::create(
        protocol::MessageType::DATA,
        sender_id,
        91);
    msg.append_string("restamp me");
    const int64_t queued_timestamp_ms = msg.header.timestamp_ms;

    ASSERT_TRUE(PeerRouterTestAccess::send_to(router, msg, ip, port));
    std::this_thread::sleep_for(
        std::chrono::milliseconds(protocol::NORMALIZED_EGRESS_INTERVAL_MS + 20));
    ASSERT_TRUE(PeerRouterTestAccess::process_normalized_egress_once(router));

    const auto packets = sock.snapshot_sent_packets();
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets.front().data.size(), BUFFER_SIZE);

    protocol::Message outbound;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_datagram_to_message(
        router,
        packets.front().data.data(),
        packets.front().data.size(),
        session_key,
        outbound));
    EXPECT_GT(outbound.header.timestamp_ms, queued_timestamp_ms);
    EXPECT_GE(outbound.header.timestamp_ms,
              queued_timestamp_ms + protocol::NORMALIZED_EGRESS_INTERVAL_MS / 2);
    EXPECT_LE(std::llabs(outbound.header.timestamp_ms - packets.front().sent_at_ms), 250);
}

TEST_F(ProtocolTest, TestBootstrapDatagramRoundTripAndTamperDetection) {
    PQIdentity initiator_identity;
    PQIdentity responder_identity;
    ASSERT_TRUE(initiator_identity.generate());
    ASSERT_TRUE(responder_identity.generate());

    std::array<char, 32> initiator_id = {0};
    initiator_id[0] = 0x11;
    std::array<char, 32> responder_id = {0};
    responder_id[0] = 0x22;

    protocol::PeerRouter initiator_router(
        initiator_id, nullptr, nullptr, &initiator_identity);
    protocol::PeerRouter responder_router(
        responder_id, nullptr, nullptr, &responder_identity);

    const std::string initiator_bundle =
        initiator_identity.serialize_public_bundle();
    const std::string responder_bundle =
        responder_identity.serialize_public_bundle();
    const std::string nonce = "bootstrap-nonce-32-bytes-fixed!!";
    const int64_t challenge_timestamp_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();

    std::string kem_ciphertext;
    std::string shared_secret;
    ASSERT_TRUE(PQIdentity::encapsulate_to_bundle(
        responder_bundle, kem_ciphertext, shared_secret));

    const std::string transcript = test_build_transcript({
        "HS1",
        protocol::id_to_hex(initiator_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        initiator_bundle,
        kem_ciphertext
    });
    const std::string signature =
        initiator_identity.sign_message(transcript);
    ASSERT_FALSE(signature.empty());

    protocol::Message hs = protocol::Message::create(
        protocol::MessageType::HANDSHAKE_INIT,
        initiator_id,
        1);
    hs.append_string(initiator_bundle);
    hs.append_string(nonce);
    hs.append_u64(static_cast<uint64_t>(challenge_timestamp_ms));
    hs.append_string(kem_ciphertext);
    hs.append_string(signature);

    char plaintext_buffer[BUFFER_SIZE];
    const size_t plaintext_len = hs.serialize(plaintext_buffer, sizeof(plaintext_buffer));
    ASSERT_GT(plaintext_len, 0u);
    const std::string plaintext_datagram(plaintext_buffer, plaintext_len);

    char sealed_buffer[BUFFER_SIZE];
    size_t sealed_len = 0;
    ASSERT_TRUE(PeerRouterTestAccess::serialize_bootstrap_datagram(
        initiator_router,
        hs, kem_ciphertext, shared_secret, sealed_buffer, sizeof(sealed_buffer), sealed_len));
    EXPECT_EQ(sealed_len, sizeof(sealed_buffer));
    const std::string sealed(sealed_buffer, sealed_len);
    EXPECT_EQ(sealed.find(initiator_bundle), std::string::npos);
    EXPECT_EQ(sealed.find(nonce), std::string::npos);
    EXPECT_EQ(sealed.find(signature), std::string::npos);
    EXPECT_NE(plaintext_datagram.find(nonce), std::string::npos);

    protocol::Message roundtrip;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_bootstrap_datagram_to_message(
        responder_router,
        sealed.data(), sealed.size(), roundtrip));
    EXPECT_EQ(roundtrip.header.msg_type,
              static_cast<uint8_t>(protocol::MessageType::HANDSHAKE_INIT));

    size_t pos = 0;
    std::string roundtrip_bundle;
    std::string roundtrip_nonce;
    uint64_t roundtrip_timestamp = 0;
    std::string roundtrip_kem_ciphertext;
    std::string roundtrip_signature;
    ASSERT_TRUE(protocol::Message::read_string(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, roundtrip_bundle));
    ASSERT_TRUE(protocol::Message::read_string(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, roundtrip_nonce));
    ASSERT_TRUE(protocol::Message::read_u64(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, roundtrip_timestamp));
    ASSERT_TRUE(protocol::Message::read_string(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, roundtrip_kem_ciphertext));
    ASSERT_TRUE(protocol::Message::read_string(
        roundtrip.payload.data(), roundtrip.payload.size(), pos, roundtrip_signature));
    EXPECT_EQ(roundtrip_bundle, initiator_bundle);
    EXPECT_EQ(roundtrip_nonce, nonce);
    EXPECT_EQ(roundtrip_timestamp, static_cast<uint64_t>(challenge_timestamp_ms));
    EXPECT_EQ(roundtrip_kem_ciphertext, kem_ciphertext);
    EXPECT_EQ(roundtrip_signature, signature);

    std::string tampered = sealed;
    tampered[tampered.size() - 1] ^= 0x01;
    protocol::Message rejected;
    EXPECT_FALSE(PeerRouterTestAccess::decrypt_bootstrap_datagram_to_message(
        responder_router,
        tampered.data(), tampered.size(), rejected));
}

TEST_F(ProtocolTest, TestNormalizedBootstrapEgressRestampsTimestampAtSendTime) {
    PQIdentity initiator_identity;
    PQIdentity responder_identity;
    ASSERT_TRUE(initiator_identity.generate());
    ASSERT_TRUE(responder_identity.generate());

    FakeSock sock;
    std::array<char, 32> initiator_id = {0};
    initiator_id[0] = 0x13;
    std::array<char, 32> responder_id = {0};
    responder_id[0] = 0x24;

    protocol::PeerRouter initiator_router(
        initiator_id, &sock, nullptr, &initiator_identity);
    protocol::PeerRouter responder_router(
        responder_id, nullptr, nullptr, &responder_identity);

    const std::string initiator_bundle =
        initiator_identity.serialize_public_bundle();
    const std::string responder_bundle =
        responder_identity.serialize_public_bundle();
    const std::string nonce = "bootstrap-queue-restamp-test-nonce";
    const int64_t challenge_timestamp_ms = protocol::now_ms();

    std::string kem_ciphertext;
    std::string shared_secret;
    ASSERT_TRUE(PQIdentity::encapsulate_to_bundle(
        responder_bundle, kem_ciphertext, shared_secret));

    const std::string transcript = test_build_transcript({
        "HS1",
        protocol::id_to_hex(initiator_id),
        nonce,
        std::to_string(challenge_timestamp_ms),
        initiator_bundle,
        kem_ciphertext
    });
    const std::string signature =
        initiator_identity.sign_message(transcript);
    ASSERT_FALSE(signature.empty());

    protocol::Message hs = protocol::Message::create(
        protocol::MessageType::HANDSHAKE_INIT,
        initiator_id,
        5);
    hs.append_string(initiator_bundle);
    hs.append_string(nonce);
    hs.append_u64(static_cast<uint64_t>(challenge_timestamp_ms));
    hs.append_string(kem_ciphertext);
    hs.append_string(signature);
    const int64_t queued_timestamp_ms = hs.header.timestamp_ms;

    ASSERT_TRUE(PeerRouterTestAccess::send_bootstrap_datagram(
        initiator_router,
        hs,
        0x7f000001U,
        7272,
        kem_ciphertext,
        shared_secret));
    std::this_thread::sleep_for(
        std::chrono::milliseconds(protocol::NORMALIZED_EGRESS_INTERVAL_MS + 20));
    ASSERT_TRUE(PeerRouterTestAccess::process_normalized_egress_once(initiator_router));

    const auto packets = sock.snapshot_sent_packets();
    ASSERT_EQ(packets.size(), 1u);
    EXPECT_EQ(packets.front().data.size(), BUFFER_SIZE);

    protocol::Message roundtrip;
    ASSERT_TRUE(PeerRouterTestAccess::decrypt_bootstrap_datagram_to_message(
        responder_router,
        packets.front().data.data(),
        packets.front().data.size(),
        roundtrip));
    EXPECT_GT(roundtrip.header.timestamp_ms, queued_timestamp_ms);
    EXPECT_GE(roundtrip.header.timestamp_ms,
              queued_timestamp_ms + protocol::NORMALIZED_EGRESS_INTERVAL_MS / 2);
    EXPECT_LE(std::llabs(roundtrip.header.timestamp_ms - packets.front().sent_at_ms), 250);
}

TEST_F(ProtocolTest, TestTransportNormalizationLoopSendsOnePacketPerTick) {
    FakeSock sock;
    std::array<char, 32> router_id = {0};
    router_id[0] = 0x54;
    protocol::PeerRouter router(router_id, &sock, nullptr, nullptr);

    const uint32_t ip = 0x7f000001U;
    const uint16_t port = 8282;
    const std::string session_key = PQIdentity::hkdf_sha256(
        "loop-cadence-secret",
        "loop-cadence-test",
        "session",
        protocol::AES_KEY_SIZE);
    ASSERT_EQ(session_key.size(), protocol::AES_KEY_SIZE);
    PeerRouterTestAccess::set_endpoint_session_key(router, ip, port, session_key);

    std::array<char, 32> sender_id = {0};
    sender_id[0] = 0x81;
    for (uint32_t seq = 1; seq <= 3; ++seq) {
        protocol::Message msg = protocol::Message::create(
            protocol::MessageType::DATA,
            sender_id,
            seq);
        msg.append_string("cadence-packet-" + std::to_string(seq));
        ASSERT_TRUE(PeerRouterTestAccess::send_to(router, msg, ip, port));
    }

    PeerRouterTestAccess::set_running(router, true);
    std::thread worker([&router]() {
        PeerRouterTestAccess::transport_normalization_loop(router);
    });

    ASSERT_TRUE(sock.wait_for_packet_count(3, std::chrono::seconds(2)));
    PeerRouterTestAccess::set_running(router, false);
    worker.join();

    const auto packets = sock.snapshot_sent_packets();
    ASSERT_GE(packets.size(), 3u);
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_EQ(packets[i].data.size(), BUFFER_SIZE);
    }

    for (size_t i = 1; i < 3; ++i) {
        const auto delta_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            packets[i].sent_at - packets[i - 1].sent_at).count();
        EXPECT_GE(delta_ms, static_cast<long long>(protocol::NORMALIZED_EGRESS_INTERVAL_MS - 20));
        EXPECT_LE(delta_ms, static_cast<long long>(protocol::NORMALIZED_EGRESS_INTERVAL_MS + 150));
    }
}

TEST_F(ProtocolTest, TestBootstrapChallengeWindowAndReplayCache) {
    PQIdentity identity;
    ASSERT_TRUE(identity.generate());

    std::array<char, 32> router_id = {0};
    router_id[0] = 0x33;
    protocol::PeerRouter router(router_id, nullptr, nullptr, &identity);

    const int64_t now_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    const int64_t window_ms =
        static_cast<int64_t>(protocol::BOOTSTRAP_CHALLENGE_WINDOW_SEC) * 1000;
    EXPECT_TRUE(PeerRouterTestAccess::is_bootstrap_challenge_fresh(router, now_ms));
    EXPECT_TRUE(PeerRouterTestAccess::is_bootstrap_challenge_fresh(router, now_ms - window_ms));
    EXPECT_FALSE(PeerRouterTestAccess::is_bootstrap_challenge_fresh(router, now_ms - window_ms - 1));
    EXPECT_FALSE(PeerRouterTestAccess::is_bootstrap_challenge_fresh(router, now_ms + window_ms + 1));

    const std::string peer_bundle = identity.serialize_public_bundle();
    const std::string nonce = "replay-cache-nonce-32-bytes-fixed";
    EXPECT_TRUE(PeerRouterTestAccess::accept_bootstrap_replay_marker(
        router, peer_bundle, nonce, now_ms));
    EXPECT_FALSE(PeerRouterTestAccess::accept_bootstrap_replay_marker(
        router, peer_bundle, nonce, now_ms));

    const std::string replay_key = test_build_transcript({
        sha256::hash(peer_bundle),
        nonce
    });
    PeerRouterTestAccess::set_bootstrap_replay_entry(
        router,
        replay_key,
        now_ms - static_cast<int64_t>(protocol::BOOTSTRAP_REPLAY_WINDOW_SEC + 1) * 1000);
    PeerRouterTestAccess::set_last_bootstrap_replay_sweep_ms(router, 0);
    EXPECT_TRUE(PeerRouterTestAccess::accept_bootstrap_replay_marker(
        router, peer_bundle, nonce, now_ms));
}

TEST_F(ProtocolTest, TestEndpointKeySelectionMatchesBuildMode) {
    std::array<char, 32> router_id = {0};
    router_id[0] = 0x44;
    protocol::PeerRouter router(router_id, nullptr, nullptr, nullptr);
    const std::string endpoint_key = PeerRouterTestAccess::make_endpoint_key(
        router, 0x7f000001U, 4242);
#ifdef DEMO_MODE
    EXPECT_EQ(endpoint_key, "2130706433:4242");
#else
    EXPECT_EQ(endpoint_key, "2130706433");
#endif
}

TEST_F(ProtocolTest, TestNodeStringRoundTripWithBundleLikePayload) {
    node original;
    std::array<char, 32> node_id{};
    for (size_t i = 0; i < node_id.size(); ++i) {
        node_id[i] = static_cast<char>(i + 1);
    }

    const std::string public_bundle =
        "PQB1|9:ML-DSA-65|10:ML-KEM-768|"
        "-----BEGIN PUBLIC KEY-----\n"
        "payload-with-|pipes-and-newlines\n"
        "-----END PUBLIC KEY-----\n";

    original.set_ip(0x7f000001U);
    original.set_port(54321);
    original.set_node_id(node_id);
    original.set_public_key(public_bundle);
    original.set_last_seen(1714700000);

    const std::string encoded = original.to_string();
    const node decoded = node::from_string(encoded);

    EXPECT_EQ(decoded.get_ip(), original.get_ip());
    EXPECT_EQ(decoded.get_port(), original.get_port());
    EXPECT_EQ(decoded.get_id(), original.get_id());
    EXPECT_EQ(decoded.get_public_key(), original.get_public_key());
    EXPECT_EQ(decoded.get_last_seen(), original.get_last_seen());
}
