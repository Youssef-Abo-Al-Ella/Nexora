#pragma once

// Optional macro for enabling Demo specific structures and simulator API
// #define DEMO_MODE 

#include <protocol/group.h>
#include <protocol/invitation.h>
#include <protocol/peer_router.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class ADS;
class database;
class ExeResourceManager;
class DHTManager;
class PQIdentity;
class udp_sock;
class random_gen;

class ApplicationRuntime {
public:
    struct RuntimeConfig {
        enum class Mode { Create, Join, Idle };
        Mode mode = Mode::Create;
        
        // Network/Group logic
        std::string join_ip;
        uint16_t join_port = 0;
        
        // Stealth / Obfuscation
        bool hidden_mode = false;
        bool cover_traffic_enabled = true;
        std::string crypto_profile = "pq_default";
        int random_walk_max_hops = 3;
        uint32_t random_walk_delay_jitter_ms = 100;
        
        // Demo/Dashboard specifics
        std::string node_name;
        std::string log_file;
        std::string work_dir;
        std::string resource_image_path;
        std::string dht_key_path;
        std::string persistence_key;
        uint16_t control_port = 0;
    };

    struct RuntimeSnapshot {
        std::string state;
        std::string mode;
        std::string node_name;
        uint16_t control_port = 0;
        std::string log_path;
        std::string work_dir;
        std::string resource_workspace;
        std::string resource_image_path;
        struct { bool initialized = false; } ads;
        std::string public_bundle_hash;
    };

    ApplicationRuntime() = default;
    ApplicationRuntime(const RuntimeConfig& config);
    ~ApplicationRuntime();

    static RuntimeConfig parse_args(const std::vector<std::string>& args);

    RuntimeSnapshot snapshot() const;
    void stop();
    int run();

private:
    RuntimeConfig config;
    std::string current_state = "uninitialized";

#ifdef DEMO_MODE
    database* db = nullptr;
    ExeResourceManager* resoucse_section = nullptr;
    DHTManager* dht = nullptr;
    random_gen* randomness_manager = nullptr;
    ADS* filesystem = nullptr;
    udp_sock* sock = nullptr;
#else
    database* db = nullptr;
    ExeResourceManager* resoucse_section = nullptr;
    random_gen* randomness_manager = nullptr;
    ADS* filesystem = nullptr;
#endif
};
