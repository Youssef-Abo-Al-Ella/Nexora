#include <gtest/gtest.h>
#include <protocol/peer_router.h>
#include <protocol/group.h>
#include <protocol/invitation.h>
#include <node.h>

class RouterTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(RouterTest, TestGroupManagerHierarchy) {
    // Test the hierarchical group structure used for NAT path opening
    std::array<char, 32> root_id = {1};
    protocol::GroupManager group_mgr(root_id);
    
    // Add members to form hierarchy
    node root; root.set_node_id(root_id);
    group_mgr.add_member(root);
    
    // Add child peers
    std::array<char, 32> peer1_id = {2};
    node peer1; peer1.set_node_id(peer1_id);
    group_mgr.add_member(peer1);
    
    std::array<char, 32> peer2_id = {3};
    node peer2; peer2.set_node_id(peer2_id);
    group_mgr.add_member(peer2);
    
    EXPECT_EQ(group_mgr.member_count(), 3);
    
    // Get live member IDs (simulates checking who's available for NAT hole punching)
    auto live_members = group_mgr.get_live_member_ids();
    EXPECT_GT(live_members.size(), 0);
}

TEST_F(RouterTest, TestInvitationFlow) {
    // Test that invitations work before NAT path opening
    protocol::InvitationManager inv_mgr;
    
    std::array<char, 32> old_peer_id = {10};
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    // Register a peer that has been in the network long enough to invite
    auto old_ms = now_ms - (protocol::MIN_AGE_FOR_INVITE_SEC + 1) * 1000;
    inv_mgr.register_peer(old_peer_id, old_ms);
    
    // Verify the peer can invite (reached minimum age)
    EXPECT_TRUE(inv_mgr.can_invite(old_peer_id));
}

TEST_F(RouterTest, TestHeartbeatAcrossHierarchy) {
    // Test heartbeat messages help detect peer liveness across hierarchy
    protocol::HeartbeatManager hb_mgr;
    
    std::array<char, 32> parent_id = {20};
    std::array<char, 32> child_id = {21};
    std::array<char, 32> grandchild_id = {22};
    
    // Simulate heartbeats from different levels of hierarchy
    hb_mgr.process(parent_id, 1, 100, 1000);
    hb_mgr.process(child_id, 1, 101, 1001);
    hb_mgr.process(grandchild_id, 1, 102, 1002);
    
    EXPECT_TRUE(hb_mgr.is_alive(parent_id));
    EXPECT_TRUE(hb_mgr.is_alive(child_id));
    EXPECT_TRUE(hb_mgr.is_alive(grandchild_id));
    
    // All are in same epoch initially
    EXPECT_EQ(hb_mgr.get_epoch(), 0);
}
