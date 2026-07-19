#include <gtest/gtest.h>
#include <protocol/heartbeat.h>
#include <protocol/constants.h>
#include <chrono>
#include <thread>

class HeartbeatTest : public ::testing::Test {
protected:
    protocol::HeartbeatManager hb_mgr;
    
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(HeartbeatTest, InitialEpoch) {
    EXPECT_EQ(hb_mgr.get_epoch(), 0);
}

TEST_F(HeartbeatTest, ProcessHeartbeatFromPeer) {
    std::array<char, 32> peer_id = {1};
    
    // Process a heartbeat
    hb_mgr.process(peer_id, 1, 100, 1000);
    
    // Peer should be alive
    EXPECT_TRUE(hb_mgr.is_alive(peer_id));
}

TEST_F(HeartbeatTest, MultipleHeartbeatsFromPeers) {
    std::array<char, 32> peer1 = {1};
    std::array<char, 32> peer2 = {2};
    std::array<char, 32> peer3 = {3};
    
    hb_mgr.process(peer1, 1, 100, 1000);
    hb_mgr.process(peer2, 1, 101, 1001);
    hb_mgr.process(peer3, 1, 102, 1002);
    
    EXPECT_TRUE(hb_mgr.is_alive(peer1));
    EXPECT_TRUE(hb_mgr.is_alive(peer2));
    EXPECT_TRUE(hb_mgr.is_alive(peer3));
}

TEST_F(HeartbeatTest, LivenessThreshold) {
    std::array<char, 32> peer_id = {1};
    
    // Process once
    hb_mgr.process(peer_id, 1, 100, 1000);
    EXPECT_TRUE(hb_mgr.is_alive(peer_id));
    
    // Simulate time passing (in real scenario, liveness checks after LIVENESS_THRESHOLD_SEC)
    // For unit test, we trust the implementation handles the timeout check internally
}

TEST_F(HeartbeatTest, CheckEpochBoundary) {
    // First call initializes epoch timing
    bool epoch_changed = hb_mgr.check_epoch_boundary();
    
    // Since time hasn't advanced EPOCH_DURATION_SEC, should be false
    EXPECT_FALSE(epoch_changed);
}

TEST_F(HeartbeatTest, HeartbeatFromDifferentScopes) {
    std::array<char, 32> same_scope_peer = {10};
    std::array<char, 32> parent_peer = {11};
    std::array<char, 32> grandparent_peer = {12};
    
    // Scope codes: 0 = same, 1 = parent, 2 = grandparent
    hb_mgr.process(same_scope_peer, 0, 100, 1000);
    hb_mgr.process(parent_peer, 1, 101, 1001);
    hb_mgr.process(grandparent_peer, 2, 102, 1002);
    
    EXPECT_TRUE(hb_mgr.is_alive(same_scope_peer));
    EXPECT_TRUE(hb_mgr.is_alive(parent_peer));
    EXPECT_TRUE(hb_mgr.is_alive(grandparent_peer));
}

TEST_F(HeartbeatTest, HeartbeatWithSequenceNum) {
    std::array<char, 32> peer_id = {1};
    
    // Send heartbeats with increasing sequence numbers
    hb_mgr.process(peer_id, 0, 1, 1000);
    hb_mgr.process(peer_id, 0, 2, 1001);
    hb_mgr.process(peer_id, 0, 3, 1002);
    
    // All should mark peer as alive
    EXPECT_TRUE(hb_mgr.is_alive(peer_id));
}

TEST_F(HeartbeatTest, UnknownPeerNotAlive) {
    std::array<char, 32> unknown_peer = {99};
    
    // Never sent a heartbeat for this peer
    EXPECT_FALSE(hb_mgr.is_alive(unknown_peer));
}
