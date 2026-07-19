#include <DHT/KeyManager.h>
#include <ADS.h>

#include <algorithm>
#include <fstream>
#include <log.h>
#include <optional>
#include <string_view>
#include <tuple>

namespace {
char hex_to_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<char>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<char>(10 + c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<char>(10 + c - 'A');
    }
    return -1;
}

std::string to_hex(const std::array<char, 32>& bytes) {
    static constexpr char hex_chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);

    for (char c : bytes) {
        const auto u = static_cast<unsigned char>(c);
        out.push_back(hex_chars[(u >> 4) & 0x0F]);
        out.push_back(hex_chars[u & 0x0F]);
    }

    return out;
}

bool try_from_hex(std::string_view hex, std::array<char, 32>& out) {
    if (hex.size() != out.size() * 2) {
        return false;
    }

    for (size_t i = 0; i < out.size(); ++i) {
        const char hi = hex_to_nibble(hex[i * 2]);
        const char lo = hex_to_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<char>((hi << 4) | lo);
    }

    return true;
}
}

KeyManager::KeyManager(std::optional<std::array<char, 32>> seed_override): seed_override_(std::move(seed_override)) {
    load_or_create();
}

lt::dht::public_key KeyManager::pub() const {
    return pub_;
}

lt::dht::secret_key KeyManager::sec() const {
    return sec_;
}

std::array<char, 32> KeyManager::pub_bytes() const {
    std::array<char, 32> out{};
    std::copy(pub_.bytes.begin(), pub_.bytes.end(), out.begin());
    return out;
}

void KeyManager::load_or_create() {
    std::array<char, 32> seed{};
    bool loaded = false;

    if (seed_override_.has_value()) {
        seed = *seed_override_;
        loaded = true;
    }

    ADS file;
    if (!file.init("dht_seed_store")) {
        LogFile::getInstance().write("Failed to initialize ADS for DHT seed store", "KeyManager", ERROR);
    }

    if (!loaded) {
        std::string text = file.read();
        constexpr std::string_view prefix = "seed:";
        const auto pos = text.find(prefix);
        if (pos != std::string::npos) {
            auto hex = text.substr(pos + prefix.size());
            const auto begin = hex.find_first_not_of(" \t\r\n");
            if (begin != std::string::npos) {
                const auto end = hex.find_last_not_of(" \t\r\n");
                hex = hex.substr(begin, end - begin + 1);
                loaded = try_from_hex(hex, seed);
            }
        }
    }

    if (!loaded) {
        seed = lt::dht::ed25519_create_seed();
        file.clear_file();
        file.write("seed: " + to_hex(seed));
        LogFile::getInstance().write("Generated new DHT seed via ADS", "KeyManager::load_or_create", INFO);
    }
    else {
        file.clear_file();
        file.write("seed: " + to_hex(seed));
        LogFile::getInstance().write("Loaded DHT seed via ADS", "KeyManager::load_or_create", INFO);
    }

    auto [public_key, secret_key] = lt::dht::ed25519_create_keypair(seed);
    pub_ = public_key;
    sec_ = secret_key;
}
