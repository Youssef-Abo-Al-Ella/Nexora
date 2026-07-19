#pragma once

#ifdef DEMO_MODE

#ifdef _WIN32
#define SIM_API extern "C" __declspec(dllexport)
#else
#define SIM_API extern "C" __attribute__((visibility("default")))
#endif

SIM_API void* sim_create_controller(const char* config_json);
SIM_API void sim_destroy_controller(void* handle);
SIM_API char* sim_command_json(void* handle, const char* request_json);
SIM_API char* sim_get_controller_snapshot(void* handle);
SIM_API void sim_free_string(char* ptr);

#endif // DEMO_MODE
