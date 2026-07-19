#pragma once

#include <protocol/constants.h>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <random>
#include <thread>
#include <chrono>
#include <string>
#include <openssl/rand.h>

namespace protocol {

// Constant-time comparison — prevents timing side-channels on secret data.
inline bool constant_time_compare(const void* a, const void* b, size_t len) {
    const auto* x = static_cast<const volatile uint8_t*>(a);
    const auto* y = static_cast<const volatile uint8_t*>(b);
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i)
        diff |= x[i] ^ y[i];
    return diff == 0;
}

// Random delay injection — frustrates traffic-correlation attacks.
inline void random_delay(uint32_t min_ms = MIN_RELAY_DELAY_MS,
                         uint32_t max_ms = MAX_RELAY_DELAY_MS) {
    thread_local std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<uint32_t> dist(min_ms, max_ms);
    std::this_thread::sleep_for(std::chrono::milliseconds(dist(rng)));
}

// Add jitter to a base interval (milliseconds).
inline uint32_t add_jitter(uint32_t base_ms,
                           uint32_t jitter_range_ms = HEARTBEAT_JITTER_MS) {
    thread_local std::mt19937 rng(std::random_device{}());
    std::uniform_int_distribution<uint32_t> dist(0, jitter_range_ms);
    return base_ms + dist(rng);
}

// PKCS#7-style padding for traffic-analysis resistance.
inline std::string pad_to_block(const std::string& data,
                                size_t block = PADDING_BLOCK_SIZE) {
    size_t target = ((data.size() + block - 1) / block) * block;
    if (target == data.size()) target += block;   // always add padding
    auto pad_val = static_cast<uint8_t>(target - data.size());
    std::string result = data;
    result.append(target - data.size(), static_cast<char>(pad_val));
    return result;
}

// Remove PKCS#7-style padding.
inline std::string unpad(const std::string& data) {
    if (data.empty()) return data;
    auto pad_val = static_cast<uint8_t>(data.back());
    if (pad_val == 0 || pad_val > data.size()) return data;
    for (size_t i = data.size() - pad_val; i < data.size(); ++i)
        if (static_cast<uint8_t>(data[i]) != pad_val) return data;
    return data.substr(0, data.size() - pad_val);
}

// Generate len cryptographically secure random bytes.
inline std::string random_bytes(size_t len) {
    std::string out(len, '\0');
    if (len == 0) {
        return out;
    }
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()),
                   static_cast<int>(out.size())) != 1) {
        return {};
    }
    return out;
}

// Current time in milliseconds since epoch.
inline int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace protocol
