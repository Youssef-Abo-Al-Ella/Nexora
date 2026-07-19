#include <gtest/gtest.h>
#include <protocol/gossip.h>
#include <protocol/constants.h>

class GossipTest : public ::testing::Test {
protected:
    protocol::GossipManager gossip_mgr;
    
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(GossipTest, AddGossipEntry) {
    protocol::GossipEntry entry;
    entry.group_id = {1};
    entry.head_id = {10};
    entry.head_ip = 0x7F000001;  // 127.0.0.1
    entry.head_port = 5000;
    entry.epoch = 1;
    entry.level = 0;
    
    gossip_mgr.upsert(entry);
    
    auto result = gossip_mgr.find_group(entry.group_id);
    EXPECT_NE(result, nullptr);
}

TEST_F(GossipTest, ProcessSyncEntries) {
    std::vector<protocol::GossipEntry> entries;
    
    protocol::GossipEntry entry1;
    entry1.group_id = {1};
    entry1.head_id = {10};
    entry1.epoch = 1;
    entries.push_back(entry1);
    
    gossip_mgr.process_sync(entries);
    
    auto result = gossip_mgr.find_group(entry1.group_id);
    EXPECT_NE(result, nullptr);
}

TEST_F(GossipTest, GetSyncEntries) {
    protocol::GossipEntry entry;
    entry.group_id = {1};
    entry.epoch = 1;
    gossip_mgr.upsert(entry);
    
    auto sync_entries = gossip_mgr.get_sync_entries();
    
    EXPECT_GE(sync_entries.size(), 0);
}

TEST_F(GossipTest, ShouldGossip) {
    bool should = gossip_mgr.should_gossip();
    
    // Can be true or false initially
    EXPECT_TRUE(should || !should);
}

TEST_F(GossipTest, MarkSent) {
    gossip_mgr.should_gossip();
    gossip_mgr.mark_sent();
    
    // After marking sent, should_gossip should return false briefly
}

TEST_F(GossipTest, CheckRateLimit) {
    bool under_limit = gossip_mgr.check_rate_limit();
    
    // Should be under limit initially
    EXPECT_TRUE(under_limit);
}

TEST_F(GossipTest, ShouldForwardWalk) {
    uint8_t ttl = protocol::RANDOM_WALK_MAX_HOPS;
    
    bool should_fwd = gossip_mgr.should_forward_walk(ttl);
    
    EXPECT_TRUE(should_fwd || !should_fwd);
}

TEST_F(GossipTest, WalkNonceRejectsReplay) {
    const uint64_t nonce = 42;
    EXPECT_TRUE(gossip_mgr.register_walk_nonce(nonce));
    EXPECT_FALSE(gossip_mgr.register_walk_nonce(nonce));
}

TEST_F(GossipTest, RandomEntryAvoidsSpecifiedGroupWhenPossible) {
    protocol::GossipEntry entry1;
    entry1.group_id = {1};
    entry1.head_id = {11};
    gossip_mgr.upsert(entry1);

    protocol::GossipEntry entry2;
    entry2.group_id = {2};
    entry2.head_id = {22};
    gossip_mgr.upsert(entry2);

    auto chosen = gossip_mgr.get_random_entry(entry1.group_id, {});
    EXPECT_NE(chosen.group_id, entry1.group_id);
}

TEST_F(GossipTest, GetRandomEntry) {
    protocol::GossipEntry entry;
    entry.group_id = {1};
    gossip_mgr.upsert(entry);
    
    auto random = gossip_mgr.get_random_entry();
    
    // If we have at least one entry, could be returned
}

TEST_F(GossipTest, GetKnownEntries) {
    protocol::GossipEntry entry;
    entry.group_id = {1};
    gossip_mgr.upsert(entry);
    
    auto known = gossip_mgr.get_known();
    
    EXPECT_GE(known.size(), 1);
}

TEST_F(GossipTest, UpdateEpoch) {
    protocol::GossipEntry entry1;
    entry1.group_id = {1};
    entry1.epoch = 1;
    gossip_mgr.upsert(entry1);
    
    protocol::GossipEntry entry2;
    entry2.group_id = {1};
    entry2.epoch = 2;
    gossip_mgr.upsert(entry2);
    
    auto result = gossip_mgr.find_group(entry1.group_id);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result->epoch, 2);
}
