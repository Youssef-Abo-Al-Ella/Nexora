#pragma once

#ifdef DEMO_MODE

#include <protocol/constants.h>

#include <cstdint>
#include <memory>
#include <string>

class DemoSimulator {
public:
    struct ControllerConfig {
        std::string runtime_root;
        std::string host = "127.0.0.1";
        bool offline_dht = false;
        bool bypass_timers = false;
        bool encrypt_demo_traffic = protocol::DEMO_WIRE_ENCRYPT_DEFAULT;
        std::uint32_t tick_interval_ms = 200;
        std::uint64_t rng_seed = 0;
    };

    explicit DemoSimulator(ControllerConfig config = {});
    ~DemoSimulator();

    DemoSimulator(const DemoSimulator&) = delete;
    DemoSimulator& operator=(const DemoSimulator&) = delete;

    static ControllerConfig parse_config_json(const std::string& json_text);

    std::string handle_request_json(const std::string& request_json);
    std::string controller_snapshot_json() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#endif
