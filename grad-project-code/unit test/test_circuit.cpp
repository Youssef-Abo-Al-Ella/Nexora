#include <gtest/gtest.h>

#include <crypto.h>
#include <node.h>
#include <protocol/circuit.h>
#include <protocol/constants.h>

namespace {

node make_test_node(uint8_t seed, PQIdentity& identity) {
    EXPECT_TRUE(identity.generate());

    node peer;
    std::array<char, protocol::NODE_ID_SIZE> node_id{};
    node_id[0] = static_cast<char>(seed);
    peer.set_node_id(node_id);
    peer.set_ip(0x7f000001U + seed);
    peer.set_port(static_cast<uint16_t>(3000 + seed));
    peer.set_public_key(identity.serialize_public_bundle());
    return peer;
}

} // namespace

class CircuitTest : public ::testing::Test {
protected:
    PQIdentity local_identity;
    protocol::CircuitManager circuit_mgr{&local_identity};

    void SetUp() override {
        ASSERT_TRUE(local_identity.generate());
    }
};

TEST_F(CircuitTest, PrepareCreateUsesPQBundle) {
    PQIdentity first_hop_identity;
    node first_hop = make_test_node(1, first_hop_identity);

    std::string out_skin;
    const uint32_t circuit_id = circuit_mgr.prepare_create(first_hop, out_skin);

    EXPECT_NE(circuit_id, 0U);
    EXPECT_FALSE(out_skin.empty());
}

TEST_F(CircuitTest, ProcessCreatedMarksCircuitActive) {
    PQIdentity first_hop_identity;
    node first_hop = make_test_node(2, first_hop_identity);

    std::string out_skin;
    const uint32_t circuit_id = circuit_mgr.prepare_create(first_hop, out_skin);
    ASSERT_NE(circuit_id, 0U);
    EXPECT_FALSE(circuit_mgr.is_active(circuit_id));

    ASSERT_FALSE(out_skin.empty());
    const std::string confirmation = sha256::hash("created|" + out_skin);
    EXPECT_TRUE(circuit_mgr.process_created(circuit_id, confirmation));
    EXPECT_TRUE(circuit_mgr.is_active(circuit_id));
}

TEST_F(CircuitTest, PrepareExtendBuildsTerminalPayload) {
    PQIdentity first_hop_identity;
    PQIdentity second_hop_identity;
    node first_hop = make_test_node(3, first_hop_identity);
    node second_hop = make_test_node(4, second_hop_identity);

    std::string out_skin;
    const uint32_t circuit_id = circuit_mgr.prepare_create(first_hop, out_skin);
    ASSERT_NE(circuit_id, 0U);
    ASSERT_TRUE(circuit_mgr.process_created(circuit_id, "created-ok"));

    std::string extend_payload;
    ASSERT_TRUE(circuit_mgr.prepare_extend(circuit_id, second_hop, extend_payload));
    EXPECT_FALSE(extend_payload.empty());

    node parsed_hop;
    std::string parsed_skin;
    EXPECT_FALSE(protocol::CircuitManager::parse_extend_plaintext(extend_payload, parsed_hop, parsed_skin));

    const std::string terminal_plaintext =
        protocol::CircuitManager::build_extend_plaintext(second_hop, "skin");
    ASSERT_TRUE(protocol::CircuitManager::parse_extend_plaintext(
        terminal_plaintext, parsed_hop, parsed_skin));
    EXPECT_EQ(parsed_hop.get_id(), second_hop.get_id());
    EXPECT_EQ(parsed_hop.get_ip(), second_hop.get_ip());
    EXPECT_EQ(parsed_hop.get_port(), second_hop.get_port());
    EXPECT_EQ(parsed_skin, "skin");
}

TEST_F(CircuitTest, RelayEndpointOnlyDeliversAtTerminus) {
    PQIdentity relay_identity;
    PQIdentity origin_identity;
    protocol::CircuitManager relay_mgr{&relay_identity};
    ASSERT_TRUE(relay_identity.generate());
    ASSERT_TRUE(origin_identity.generate());

    node relay = make_test_node(5, relay_identity);

    protocol::CircuitManager origin_mgr{&origin_identity};
    std::string onion_skin;
    const uint32_t outbound_cid = origin_mgr.prepare_create(relay, onion_skin);
    ASSERT_NE(outbound_cid, 0U);
    ASSERT_FALSE(onion_skin.empty());

    const std::array<char, protocol::NODE_ID_SIZE> origin_id{};
    const std::string confirmation = relay_mgr.handle_create(
        41U, onion_skin, origin_id, 0x7f000001U, 4010U);
    EXPECT_FALSE(confirmation.empty());

    const auto relay_result = relay_mgr.handle_relay(41U, "opaque-cell");
    EXPECT_TRUE(relay_result.is_endpoint);
    EXPECT_EQ(relay_result.next_ip, 0U);
}

TEST_F(CircuitTest, DestroyCircuitRemovesActiveState) {
    PQIdentity first_hop_identity;
    node first_hop = make_test_node(6, first_hop_identity);

    std::string out_skin;
    const uint32_t circuit_id = circuit_mgr.prepare_create(first_hop, out_skin);
    ASSERT_NE(circuit_id, 0U);
    ASSERT_TRUE(circuit_mgr.process_created(circuit_id, "created-ok"));
    circuit_mgr.destroy(circuit_id);
    EXPECT_FALSE(circuit_mgr.is_active(circuit_id));
}

TEST_F(CircuitTest, SelectRelaysFiltersByMinimumBandwidth) {
    std::vector<std::pair<node, uint32_t>> candidates_with_bw;

    PQIdentity n1_identity;
    PQIdentity n2_identity;
    PQIdentity n3_identity;
    candidates_with_bw.push_back({make_test_node(7, n1_identity), 512U});
    candidates_with_bw.push_back({make_test_node(8, n2_identity), 1024U});
    candidates_with_bw.push_back({make_test_node(9, n3_identity), 256U});

    const auto selected = protocol::CircuitManager::select_relays(candidates_with_bw, 2);
    EXPECT_LE(selected.size(), 2U);
    for (const auto& peer : selected) {
        EXPECT_NE(peer.get_id()[0], 9);
    }
}
