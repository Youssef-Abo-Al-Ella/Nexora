#include "simulator_api.h"

#ifdef DEMO_MODE

#include "demo_simulator.h"

#include <cstring>
#include <new>
#include <string>

namespace {

char* copy_string_for_c(const std::string& value) {
    char* buffer = new (std::nothrow) char[value.size() + 1U];
    if (!buffer) {
        return nullptr;
    }
#ifdef _WIN32
    strcpy_s(buffer, value.size() + 1U, value.c_str());
#else
    std::strcpy(buffer, value.c_str());
#endif
    return buffer;
}

} // namespace

SIM_API void* sim_create_controller(const char* config_json) {
    try {
        const std::string config_text = config_json ? config_json : "";
        DemoSimulator::ControllerConfig config = DemoSimulator::parse_config_json(config_text);
        return new DemoSimulator(std::move(config));
    } catch (...) {
        return nullptr;
    }
}

SIM_API void sim_destroy_controller(void* handle) {
    if (!handle) {
        return;
    }
    delete static_cast<DemoSimulator*>(handle);
}

SIM_API char* sim_command_json(void* handle, const char* request_json) {
    if (!handle) {
        return copy_string_for_c(R"({"id":"","ok":false,"result":{},"error":"Missing simulator controller"})");
    }

    try {
        DemoSimulator* simulator = static_cast<DemoSimulator*>(handle);
        const std::string request_text = request_json ? request_json : "";
        return copy_string_for_c(simulator->handle_request_json(request_text));
    } catch (...) {
        return copy_string_for_c(R"({"id":"","ok":false,"result":{},"error":"Unhandled simulator exception"})");
    }
}

SIM_API char* sim_get_controller_snapshot(void* handle) {
    if (!handle) {
        return copy_string_for_c("{}");
    }

    try {
        DemoSimulator* simulator = static_cast<DemoSimulator*>(handle);
        return copy_string_for_c(simulator->controller_snapshot_json());
    } catch (...) {
        return copy_string_for_c("{}");
    }
}

SIM_API void sim_free_string(char* ptr) {
    delete[] ptr;
}

#endif // DEMO_MODE
