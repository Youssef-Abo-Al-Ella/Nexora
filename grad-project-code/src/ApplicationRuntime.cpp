#include <ApplicationRuntime.h>
#include <random_gen.h>
#include <ADS.h>
#include <resources.h>
#include <database.h>
#include <log.h>
#include <udp_sock.h>
#include <algorithm>

ApplicationRuntime::ApplicationRuntime(const RuntimeConfig& config) : config(config) {
    if (config.mode == RuntimeConfig::Mode::Idle) {
        current_state = "uninitialized";
    }
}

ApplicationRuntime::~ApplicationRuntime() {
    stop();
#ifdef DEMO_MODE
    delete dht;
    delete sock;
#endif
}

ApplicationRuntime::RuntimeConfig ApplicationRuntime::parse_args(const std::vector<std::string>& args) {
    RuntimeConfig cfg;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--mode" && i + 1 < args.size()) {
            std::string mode = args[++i];
            if (mode == "join") cfg.mode = RuntimeConfig::Mode::Join;
            else if (mode == "idle") cfg.mode = RuntimeConfig::Mode::Idle;
            else cfg.mode = RuntimeConfig::Mode::Create;
        }
        else if (arg == "--hidden") cfg.hidden_mode = true;
        else if (arg == "--cover-traffic" && i + 1 < args.size()) {
            cfg.cover_traffic_enabled = (args[++i] != "off");
        }
        else if (arg == "--crypto-profile" && i + 1 < args.size()) cfg.crypto_profile = args[++i];
        else if (arg == "--random-walk-hops" && i + 1 < args.size()) cfg.random_walk_max_hops = std::stoi(args[++i]);
        else if (arg == "--random-walk-delay-ms" && i + 1 < args.size()) cfg.random_walk_delay_jitter_ms = std::stoul(args[++i]);
        else if (arg == "--join-ip" && i + 1 < args.size()) cfg.join_ip = args[++i];
        else if (arg == "--join-port" && i + 1 < args.size()) cfg.join_port = std::stoi(args[++i]);
        else if (arg == "--node-name" && i + 1 < args.size()) cfg.node_name = args[++i];
        else if (arg == "--log-file" && i + 1 < args.size()) cfg.log_file = args[++i];
        else if (arg == "--control-port" && i + 1 < args.size()) cfg.control_port = std::stoi(args[++i]);
        else if (arg == "--work-dir" && i + 1 < args.size()) cfg.work_dir = args[++i];
        else if (arg == "--resource-image" && i + 1 < args.size()) cfg.resource_image_path = args[++i];
        else if (arg == "--dht-key-path" && i + 1 < args.size()) cfg.dht_key_path = args[++i];
    }
    return cfg;
}

ApplicationRuntime::RuntimeSnapshot ApplicationRuntime::snapshot() const {
    RuntimeSnapshot s;
    s.state = current_state;
    if (config.mode == RuntimeConfig::Mode::Idle) s.mode = "idle";
    else if (config.mode == RuntimeConfig::Mode::Join) s.mode = "join";
    else s.mode = "create";
    
    s.node_name = config.node_name;
    s.control_port = config.control_port;
    s.ads.initialized = (filesystem != nullptr);
    if (current_state == "uninitialized") {
        return s;
    }
    if (filesystem != nullptr || resoucse_section != nullptr || !config.log_file.empty() || !config.work_dir.empty() || !config.resource_image_path.empty()) {
        s.log_path = config.log_file;
        s.work_dir = config.work_dir;
        s.resource_image_path = config.resource_image_path;
    }
    return s;
}

void ApplicationRuntime::stop() {
    current_state = "stopped";
}

int ApplicationRuntime::run()
{
    current_state = "running";
#ifndef NDEBUG
    auto& log = LogFile::getInstance();
    log.write("real node init", "ApplicationRuntime::run", INFO);
#endif
    if (randomness_manager && !randomness_manager->initialize_seed_from_resource()) {
#ifndef NDEBUG
        log.write("failed to get/init the random main seed", "ApplicationRuntime::run", ERROR);
#endif
        return 1;
    }
    
#ifdef DEMO_MODE
    dht = new DHTManager();
    sock = new udp_sock(dht);
#endif

    // Placeholder until peer_router is wired in properly
    return 0;
}
