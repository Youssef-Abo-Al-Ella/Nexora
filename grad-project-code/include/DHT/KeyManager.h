#pragma once

#include <array>
#include <optional>
#include <string>

#include <libtorrent/kademlia/ed25519.hpp>

class KeyManager {
public:
    explicit KeyManager(std::optional<std::array<char, 32>> seed_override = std::nullopt);

    lt::dht::public_key pub() const;
    lt::dht::secret_key sec() const;

    std::array<char, 32> pub_bytes() const;

private:
    void load_or_create();

    std::optional<std::array<char, 32>> seed_override_;
    lt::dht::public_key pub_;
    lt::dht::secret_key sec_;
};
