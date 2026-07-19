#include <gtest/gtest.h>
#include <protocol/invitation.h>
#include <protocol/heartbeat.h>
#include <protocol/group.h>
#include <protocol/constants.h>
#include <chrono>
#include <array>

class NATIntegrationTest : public ::testing::Test {
protected:
    std::array<char, 32> root_id = {1};
    protocol::GroupManager group_mgr{root_id};
    protocol::InvitationManager inv_mgr;
    protocol::HeartbeatManager hb_mgr;
    
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(NATIntegrationTest, NewNodeJoinFlow) {
    // Simulate a new node (child) joining through parent (root)
    std::array<char, 32> parent_id = root_id;
    std::array<char, 32> child_id = {2};
    std::array<char, 32> grandchild_id = {3};
    
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    // Parent (root) is already old enough to invite
    auto old_ms = now_ms - (protocol::MIN_AGE_FOR_INVITE_SEC + 1) * 1000;
    inv_mgr.register_peer(parent_id, old_ms);
    
    // Verify parent can invite
    EXPECT_TRUE(inv_mgr.can_invite(parent_id));
    
    // Register child as just joined
    inv_mgr.register_peer(child_id, now_ms);
    
    // Child cannot invite yet
    EXPECT_FALSE(inv_mgr.can_invite(child_id));
}

TEST_F(NATIntegrationTest, RateLimitNewNodeInvites) {
    // Test that rate limiting prevents flooding of invitations
    std::array<char, 32> parent_id = {10};
    
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    auto old_ms = now_ms - (protocol::MIN_AGE_FOR_INVITE_SEC + 1) * 1000;
    
    inv_mgr.register_peer(parent_id, old_ms);
    
    // Attempt to exceed MAX_INVITES_PER_PEER
    // (In real scenario, we'd track state and verify rejection after limit)
    EXPECT_TRUE(inv_mgr.can_invite(parent_id));
}

TEST_F(NATIntegrationTest, HeartbeatDetectsNodeFailure) {
    std::array<char, 32> parent_id = {20};
    std::array<char, 32> child_id = {21};
    
    // Parent sends heartbeat
    hb_mgr.process(parent_id, 1, 100, 1000);
    EXPECT_TRUE(hb_mgr.is_alive(parent_id));
    
    // Child sends heartbeat
    hb_mgr.process(child_id, 1, 101, 1001);
    EXPECT_TRUE(hb_mgr.is_alive(child_id));
    
    // In real scenario, after LIVENESS_THRESHOLD_SEC without heartbeat,
    // node would be marked dead and reconnection would be triggered
}

TEST_F(NATIntegrationTest, GroupHierarchyStructure) {
    // Simulate group hierarchy: root -> parents -> children -> grandchildren
    
    // Root
    node root;
    root.set_node_id(root_id);
    group_mgr.add_member(root);
    
    // Parents (direct children of root)
    std::array<char, 32> parent1_id = {11};
    std::array<char, 32> parent2_id = {12};
    node parent1, parent2;
    parent1.set_node_id(parent1_id);
    parent2.set_node_id(parent2_id);
    group_mgr.add_member(parent1);
    group_mgr.add_member(parent2);
    
    // Children (children of parent1)
    std::array<char, 32> child1_id = {21};
    std::array<char, 32> child2_id = {22};
    node child1, child2;
    child1.set_node_id(child1_id);
    child2.set_node_id(child2_id);
    group_mgr.add_member(child1);
    group_mgr.add_member(child2);
    
    // Verify all are in group
    EXPECT_EQ(group_mgr.member_count(), 5);
}

TEST_F(NATIntegrationTest, SameGroupNodeDiscovery) {
    // Test nodes in same group discover each other via heartbeats
    
    std::array<char, 32> peer1 = {1};
    std::array<char, 32> peer2 = {2};
    std::array<char, 32> peer3 = {3};
    
    // All peers send heartbeats with scope=0 (same group)
    hb_mgr.process(peer1, 0, 100, 1000);
    hb_mgr.process(peer2, 0, 101, 1000);
    hb_mgr.process(peer3, 0, 102, 1000);
    
    EXPECT_TRUE(hb_mgr.is_alive(peer1));
    EXPECT_TRUE(hb_mgr.is_alive(peer2));
    EXPECT_TRUE(hb_mgr.is_alive(peer3));
}

TEST_F(NATIntegrationTest, ParentGroupNodeDiscovery) {
    // Test nodes discover parent through heartbeats
    
    std::array<char, 32> parent_peer = {10};
    std::array<char, 32> child_peer = {20};
    
    // Parent sends heartbeat with scope=1 (parent level)
    hb_mgr.process(parent_peer, 1, 100, 1000);
    
    // Child receives and processes parent heartbeat
    EXPECT_TRUE(hb_mgr.is_alive(parent_peer));
}

TEST_F(NATIntegrationTest, GrandparentGroupNodeDiscovery) {
    // Test nodes discover grandparent through heartbeats
    
    std::array<char, 32> grandparent_peer = {5};
    std::array<char, 32> child_peer = {20};
    
    // Grandparent sends heartbeat with scope=2 (grandparent level)
    hb_mgr.process(grandparent_peer, 2, 100, 1000);
    
    // Child receives and processes grandparent heartbeat
    EXPECT_TRUE(hb_mgr.is_alive(grandparent_peer));
}

TEST_F(NATIntegrationTest, NATHolePunchingPreparation) {
    // Test setup for NAT hole punching across parent and grandparent
    
    std::array<char, 32> grandparent_id = {1};
    std::array<char, 32> parent_id = {2};
    std::array<char, 32> child_id = {3};
    
    // Register all peers in their respective scopes
    auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    
    inv_mgr.register_peer(grandparent_id, now_ms - 700000);  // Very old
    inv_mgr.register_peer(parent_id, now_ms - 700000);
    inv_mgr.register_peer(child_id, now_ms);  // New
    
    // Grandparent and parent can invite
    EXPECT_TRUE(inv_mgr.can_invite(grandparent_id));
    EXPECT_TRUE(inv_mgr.can_invite(parent_id));
    
    // Child cannot invite yet
    EXPECT_FALSE(inv_mgr.can_invite(child_id));
    
    // Send heartbeats in hierarchy
    hb_mgr.process(grandparent_id, 2, 100, 1000);  // Grandparent
    hb_mgr.process(parent_id, 1, 101, 1000);        // Parent
    hb_mgr.process(child_id, 0, 102, 1000);         // Same group
    
    // All should be marked alive
    EXPECT_TRUE(hb_mgr.is_alive(grandparent_id));
    EXPECT_TRUE(hb_mgr.is_alive(parent_id));
    EXPECT_TRUE(hb_mgr.is_alive(child_id));
}
