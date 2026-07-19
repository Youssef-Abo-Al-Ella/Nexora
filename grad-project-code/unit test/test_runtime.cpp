#include <gtest/gtest.h>

#include <ApplicationRuntime.h>

TEST(RuntimeConfigTest, ParsesCoverTrafficAndRandomWalkOptions) {
    const std::vector<std::string> args = {
        "gradproject.exe",
        "--mode", "join",
        "--hidden",
        "--cover-traffic", "off",
        "--crypto-profile", "pq_default",
        "--random-walk-hops", "4",
        "--random-walk-delay-ms", "90",
        "--join-ip", "127.0.0.1",
        "--join-port", "8080"
    };

    const auto cfg = ApplicationRuntime::parse_args(args);
    EXPECT_EQ(cfg.mode, ApplicationRuntime::RuntimeConfig::Mode::Join);
    EXPECT_TRUE(cfg.hidden_mode);
    EXPECT_FALSE(cfg.cover_traffic_enabled);
    EXPECT_EQ(cfg.crypto_profile, "pq_default");
    EXPECT_EQ(cfg.random_walk_max_hops, 4);
    EXPECT_EQ(cfg.random_walk_delay_jitter_ms, 90u);
    EXPECT_EQ(cfg.join_ip, "127.0.0.1");
    EXPECT_EQ(cfg.join_port, 8080);
}

TEST(RuntimeConfigTest, ParsesDemoNodeRuntimeOptions) {
    const std::vector<std::string> args = {
        "demo_node.exe",
        "--mode", "idle",
        "--node-name", "faculty-demo",
        "--log-file", "logs\\faculty.log",
        "--control-port", "9107",
        "--work-dir", "runtime\\faculty-demo",
        "--resource-image", "bound-demo.exe",
        "--dht-key-path", "keys\\faculty.dht.key"
    };

    const auto cfg = ApplicationRuntime::parse_args(args);
    EXPECT_EQ(cfg.mode, ApplicationRuntime::RuntimeConfig::Mode::Idle);
    EXPECT_EQ(cfg.node_name, "faculty-demo");
    EXPECT_EQ(cfg.log_file, "logs\\faculty.log");
    EXPECT_EQ(cfg.control_port, 9107);
    EXPECT_EQ(cfg.work_dir, "runtime\\faculty-demo");
    EXPECT_EQ(cfg.resource_image_path, "bound-demo.exe");
    EXPECT_EQ(cfg.dht_key_path, "keys\\faculty.dht.key");
}

TEST(RuntimeLifecycleTest, SnapshotAndStopReflectConfiguredIdleState) {
    ApplicationRuntime::RuntimeConfig cfg;
    cfg.mode = ApplicationRuntime::RuntimeConfig::Mode::Idle;
    cfg.node_name = "demo-node";
    cfg.work_dir = "runtime\\demo-node";
    cfg.log_file = "logs\\runtime.log";
    cfg.dht_key_path = "keys\\node.dht.key";
    cfg.control_port = 9201;
    cfg.persistence_key = "faculty-demo-key";

    ApplicationRuntime runtime(cfg);
    const auto snapshot = runtime.snapshot();
    EXPECT_EQ(snapshot.state, "uninitialized");
    EXPECT_EQ(snapshot.mode, "idle");
    EXPECT_EQ(snapshot.node_name, "demo-node");
    EXPECT_EQ(snapshot.control_port, 9201);
    EXPECT_TRUE(snapshot.log_path.empty());
    EXPECT_TRUE(snapshot.work_dir.empty());
    EXPECT_TRUE(snapshot.resource_workspace.empty());
    EXPECT_TRUE(snapshot.resource_image_path.empty());
    EXPECT_FALSE(snapshot.ads.initialized);
    EXPECT_TRUE(snapshot.public_bundle_hash.empty());

    runtime.stop();
    EXPECT_EQ(runtime.snapshot().state, "stopped");
}
