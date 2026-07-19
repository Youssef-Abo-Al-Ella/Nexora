#pragma once

#include <random>
#include <string>
#include <Windows.h>
#include <vector>
#include <mutex>
#include <atomic>
#include <string_view>
#include <cstdint>

class ExeResourceManager;

class random_gen {
private:
    static unsigned long long main_seed;
    static std::mutex main_mutex;
    static std::atomic<bool> seed_initialized;
    static constexpr const char* CHARSET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static constexpr size_t CHARSET_SIZE = 62; // length of CHARSET

    unsigned long long seed;
    std::mt19937_64 rng; 

    bool check_file_permissions(const _WIN32_FIND_DATAA &file_info, std::string full_path) const noexcept;

public:
    random_gen();
    explicit random_gen(unsigned long long seed_value);
    static bool initialize_seed(unsigned long long seed_value);
    static bool initialize_seed_from_material(std::string_view seed_bytes);
    static bool initialize_seed_from_resource(ExeResourceManager* resource_manager = nullptr, const std::string& target_exe = "");
    static unsigned long long get_main_seed();
    static bool has_seed();
    static std::mt19937_64& get_thread_local_rng();

    std::vector<std::string> Gen_path(size_t search_size = 1024, size_t file_count = 1);
    int Gen_int(int min, int max);
    static int Gen_int(int min, int max, std::string_view stream_key, std::uint64_t counter);
    static std::string Gen_string(int length);
    static std::string Gen_string(int length, std::string_view stream_key, std::uint64_t counter);
    static std::string Gen_true_random_string(const unsigned int &min, const unsigned int &max);
};
