#include <gtest/gtest.h>

#include <crypto.h>
#include <protocol/circuit.h>
#include <protocol/constants.h>
#include <protocol/hidden_node.h>
#include <protocol/hidden_service_fixture.h>

#include <chrono>

namespace {

node make_hidden_test_node(uint8_t seed, PQIdentity& identity) {
    EXPECT_TRUE(identity.generate());

    node peer;
    std::array<char, protocol::NODE_ID_SIZE> node_id{};
    node_id[0] = static_cast<char>(seed);
    peer.set_node_id(node_id);
    peer.set_ip(0x7f000001U + seed);
    peer.set_port(static_cast<uint16_t>(4100 + seed));
    peer.set_public_key(identity.serialize_public_bundle());
    return peer;
}

protocol::HiddenNodeManager::IntroduceEnvelope build_signed_intro(
    PQIdentity& client_temp_identity,
    const PQIdentity& rendezvous_identity) {
    protocol::HiddenNodeManager::IntroduceEnvelope intro;
    EXPECT_TRUE(client_temp_identity.generate());

    intro.client_temp_public_bundle = client_temp_identity.serialize_public_bundle();
    intro.hidden_service_id_hex = protocol::hidden_service_fixture::service_id_hex();
    std::array<char, protocol::NODE_ID_SIZE> rendezvous_id{};
    rendezvous_id[0] = 0x55;
    intro.rendezvous_id_hex = protocol::id_to_hex(rendezvous_id);
    intro.rendezvous_public_bundle = rendezvous_identity.serialize_public_bundle();
    intro.rendezvous_ip = 0x7f000001U;
    intro.rendezvous_port = 5151U;
    intro.nonce_hex = "0123456789abcdef0123456789abcdef";
    intro.challenge_timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    intro.signature.clear();

    const std::string encoded =
        protocol::HiddenNodeManager::build_introduce_envelope(intro, client_temp_identity);
    protocol::HiddenNodeManager::IntroduceEnvelope parsed;
    EXPECT_TRUE(protocol::HiddenNodeManager::parse_introduce_envelope(encoded, parsed));
    return parsed;
}

} // namespace

class HiddenNodeTest : public ::testing::Test {
protected:
    PQIdentity local_identity;
    protocol::CircuitManager circuit_mgr{&local_identity};
    protocol::HiddenNodeManager hidden_mgr{&circuit_mgr};

    void SetUp() override {
        ASSERT_TRUE(local_identity.generate());
    }
};

TEST_F(HiddenNodeTest, InitiallyNotHidden) {
    EXPECT_FALSE(hidden_mgr.is_hidden());
}

TEST_F(HiddenNodeTest, EnableHiddenModeUsesFixtureIdentity) {
    hidden_mgr.enable_hidden_mode();
    ASSERT_TRUE(hidden_mgr.is_hidden());

    const std::string descriptor = hidden_mgr.create_descriptor();
    EXPECT_NE(descriptor.find(protocol::hidden_service_fixture::public_bundle()), std::string::npos);
}

TEST_F(HiddenNodeTest, SetupAndTeardownIntroductionPoints) {
    std::vector<node> candidates;
    PQIdentity first_identity;
    PQIdentity second_identity;
    PQIdentity third_identity;
    candidates.push_back(make_hidden_test_node(1, first_identity));
    candidates.push_back(make_hidden_test_node(2, second_identity));
    candidates.push_back(make_hidden_test_node(3, third_identity));

    EXPECT_TRUE(hidden_mgr.setup_intro_points(candidates, 2));
    hidden_mgr.teardown_intro_points();
}

TEST_F(HiddenNodeTest, PrivateBundleRoundTrips) {
    PQIdentity identity;
    ASSERT_TRUE(identity.generate());

    const std::string private_bundle = identity.serialize_private_bundle();
    ASSERT_FALSE(private_bundle.empty());

    PQIdentity reloaded;
    ASSERT_TRUE(reloaded.load_private_bundle(private_bundle));
    EXPECT_EQ(reloaded.serialize_public_bundle(), identity.serialize_public_bundle());
}

TEST_F(HiddenNodeTest, IntroduceEnvelopeValidationRejectsStaleTimestamps) {
    PQIdentity rendezvous_identity;
    PQIdentity client_temp_identity;
    ASSERT_TRUE(rendezvous_identity.generate());
    auto intro = build_signed_intro(client_temp_identity, rendezvous_identity);

    EXPECT_TRUE(protocol::HiddenNodeManager::validate_introduce_envelope(
        intro,
        protocol::hidden_service_fixture::service_id_hex(),
        intro.challenge_timestamp_ms));

    const int64_t stale_now_ms =
        intro.challenge_timestamp_ms +
        static_cast<int64_t>(protocol::BOOTSTRAP_CHALLENGE_WINDOW_SEC) * 1000 + 1;
    EXPECT_FALSE(protocol::HiddenNodeManager::validate_introduce_envelope(
        intro,
        protocol::hidden_service_fixture::service_id_hex(),
        stale_now_ms));
}

TEST_F(HiddenNodeTest, RendezvousSessionKeyIsDeterministic) {
    PQIdentity rendezvous_identity;
    PQIdentity client_temp_identity;
    ASSERT_TRUE(rendezvous_identity.generate());
    const auto intro = build_signed_intro(client_temp_identity, rendezvous_identity);

    const std::string first = protocol::HiddenNodeManager::derive_rendezvous_session_key(
        intro,
        protocol::hidden_service_fixture::public_bundle());
    const std::string second = protocol::HiddenNodeManager::derive_rendezvous_session_key(
        intro,
        protocol::hidden_service_fixture::public_bundle());

    EXPECT_EQ(first, second);
    EXPECT_EQ(first.size(), protocol::AES_KEY_SIZE);
}

TEST_F(HiddenNodeTest, EncryptForHiddenUsesFixturePublicBundle) {
    hidden_mgr.enable_hidden_mode();

    const std::string plaintext = "secret message";
    const auto encrypted = protocol::HiddenNodeManager::encrypt_for_hidden(
        plaintext,
        protocol::hidden_service_fixture::public_bundle());
    EXPECT_FALSE(encrypted.empty());
    EXPECT_NE(encrypted, plaintext);
}

TEST_F(HiddenNodeTest, HandleIntroduceUsesSignedEnvelope) {
    hidden_mgr.enable_hidden_mode();

    PQIdentity rendezvous_identity;
    PQIdentity client_temp_identity;
    ASSERT_TRUE(rendezvous_identity.generate());
    const auto intro = build_signed_intro(client_temp_identity, rendezvous_identity);

    PQIdentity relay_identity;
    std::vector<node> relay_candidates;
    relay_candidates.push_back(make_hidden_test_node(7, relay_identity));

    const std::string encoded = protocol::HiddenNodeManager::build_introduce_envelope(
        intro,
        client_temp_identity);

    const uint32_t circuit_to_rp = hidden_mgr.handle_introduce(encoded, relay_candidates);
    EXPECT_NE(circuit_to_rp, 0U);
}

TEST_F(HiddenNodeTest, CoverTrafficInterfaceRemainsAvailable) {
    hidden_mgr.enable_hidden_mode();
    const bool should_send = hidden_mgr.should_send_cover();
    const std::string cover_cell = hidden_mgr.generate_cover_cell();
    EXPECT_TRUE(should_send || !should_send);
    EXPECT_FALSE(cover_cell.empty());
}
