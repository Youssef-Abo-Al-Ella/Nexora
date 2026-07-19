#include <protocol/circuit.h>
#include <protocol/timing_guard.h>
#include <crypto.h>

#include <winsock2.h>
#include <algorithm>
#include <cstring>
#include <random>

#ifndef NDEBUG
#include <log.h>
#endif

namespace protocol {

namespace {

constexpr const char* CIRCUIT_KEY_SALT = "circuit-hop";
constexpr const char* CIRCUIT_KEY_INFO = "layer-key";
constexpr const char* CIRCUIT_IV_INFO = "layer-iv";

std::string derive_hop_secret(const std::string& shared_secret,
                              const char* info,
                              const size_t out_len) {
    return PQIdentity::hkdf_sha256(
        shared_secret,
        CIRCUIT_KEY_SALT,
        info,
        out_len);
}

} // namespace

CircuitManager::CircuitManager(PQIdentity* identity)
    : local_identity(identity) {}

void CircuitManager::set_local_identity(PQIdentity* identity) {
    std::lock_guard lk(mtx);
    local_identity = identity;
}

uint32_t CircuitManager::alloc_id() {
    return next_id++;
}

bool CircuitManager::build_onion_skin(const std::string& peer_public_bundle,
                                      std::string& encrypted_skin,
                                      std::string& aes_key,
                                      std::string& aes_iv) {
    std::string shared_secret;
    if (!PQIdentity::encapsulate_to_bundle(
            peer_public_bundle,
            encrypted_skin,
            shared_secret)) {
        return false;
    }

    aes_key = derive_hop_secret(shared_secret, CIRCUIT_KEY_INFO, AES_KEY_SIZE);
    aes_iv = derive_hop_secret(shared_secret, CIRCUIT_IV_INFO, AES_IV_SIZE);
    return aes_key.size() == AES_KEY_SIZE && aes_iv.size() == AES_IV_SIZE;
}

bool CircuitManager::peel_onion_skin(const std::string& encrypted_skin,
                                     std::string& aes_key,
                                     std::string& aes_iv) {
    if (!local_identity) {
        return false;
    }

    std::string shared_secret;
    if (!local_identity->decapsulate(encrypted_skin, shared_secret)) {
        return false;
    }

    aes_key = derive_hop_secret(shared_secret, CIRCUIT_KEY_INFO, AES_KEY_SIZE);
    aes_iv = derive_hop_secret(shared_secret, CIRCUIT_IV_INFO, AES_IV_SIZE);
    return aes_key.size() == AES_KEY_SIZE && aes_iv.size() == AES_IV_SIZE;
}

std::string CircuitManager::encrypt_layer(const std::string& data,
                                          const std::string& key,
                                          const std::string& /*iv*/) {
    AES_wrapper aes;
    aes.set(key);
    return aes.encrypt(data);
}

std::string CircuitManager::decrypt_layer(const std::string& data,
                                          const std::string& key,
                                          const std::string& /*iv*/) {
    AES_wrapper aes;
    aes.set(key);
    return aes.decrypt(data);
}

uint32_t CircuitManager::prepare_create(const node& first_hop,
                                        std::string& out_skin,
                                        uint32_t parent_inbound_circuit_id) {
    std::lock_guard lk(mtx);

    Circuit c;
    c.circuit_id = alloc_id();
    c.created_at_ms = now_ms();
    c.last_activity_ms = c.created_at_ms;
    c.active = false;
    c.parent_inbound_circuit_id = parent_inbound_circuit_id;

    CircuitHop hop;
    hop.node_id = first_hop.get_id();
    hop.ip = first_hop.get_ip();
    hop.port = first_hop.get_port();

    if (!build_onion_skin(first_hop.get_public_key(), out_skin, hop.aes_key, hop.aes_iv)) {
        return 0;
    }

    c.hops.push_back(hop);
    my_circuits[c.circuit_id] = std::move(c);
    return c.circuit_id;
}

bool CircuitManager::process_created(uint32_t circuit_id,
                                     const std::string& confirmation) {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end() || confirmation.empty()) {
        return false;
    }

    it->second.hops.front().established = true;
    it->second.active = true;
    it->second.last_activity_ms = now_ms();
    return true;
}

std::string CircuitManager::build_extend_plaintext(const node& next_hop,
                                                   const std::string& onion_skin) {
    std::string out;
    out.append(next_hop.get_id().data(), NODE_ID_SIZE);
    const uint32_t ip_n = htonl(next_hop.get_ip());
    const uint16_t port_n = htons(next_hop.get_port());
    const uint16_t skin_len_n = htons(static_cast<uint16_t>(onion_skin.size()));
    out.append(reinterpret_cast<const char*>(&ip_n), sizeof(ip_n));
    out.append(reinterpret_cast<const char*>(&port_n), sizeof(port_n));
    out.append(reinterpret_cast<const char*>(&skin_len_n), sizeof(skin_len_n));
    out += onion_skin;
    return out;
}

bool CircuitManager::parse_extend_plaintext(const std::string& payload,
                                            node& next_hop,
                                            std::string& onion_skin) {
    if (payload.size() < NODE_ID_SIZE + 4 + 2 + 2) {
        return false;
    }

    size_t pos = 0;
    std::array<char, NODE_ID_SIZE> node_id{};
    std::memcpy(node_id.data(), payload.data(), NODE_ID_SIZE);
    pos += NODE_ID_SIZE;

    uint32_t ip_n = 0;
    uint16_t port_n = 0;
    uint16_t skin_len_n = 0;
    std::memcpy(&ip_n, payload.data() + pos, sizeof(ip_n));
    pos += sizeof(ip_n);
    std::memcpy(&port_n, payload.data() + pos, sizeof(port_n));
    pos += sizeof(port_n);
    std::memcpy(&skin_len_n, payload.data() + pos, sizeof(skin_len_n));
    pos += sizeof(skin_len_n);

    const uint16_t skin_len = ntohs(skin_len_n);
    if (pos + skin_len > payload.size()) {
        return false;
    }

    onion_skin = payload.substr(pos, skin_len);
    next_hop.set_node_id(node_id);
    next_hop.set_ip(ntohl(ip_n));
    next_hop.set_port(ntohs(port_n));
    return true;
}

bool CircuitManager::prepare_extend(uint32_t circuit_id,
                                    const node& next_hop,
                                    std::string& out_payload) {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end() || !it->second.active) {
        return false;
    }

    CircuitHop hop;
    hop.node_id = next_hop.get_id();
    hop.ip = next_hop.get_ip();
    hop.port = next_hop.get_port();

    std::string onion_skin;
    if (!build_onion_skin(next_hop.get_public_key(), onion_skin, hop.aes_key, hop.aes_iv)) {
        return false;
    }

    out_payload = build_extend_plaintext(next_hop, onion_skin);
    for (int i = static_cast<int>(it->second.hops.size()) - 1; i >= 0; --i) {
        const auto& existing = it->second.hops[static_cast<size_t>(i)];
        out_payload = encrypt_layer(out_payload, existing.aes_key, existing.aes_iv);
    }

    it->second.hops.push_back(hop);
    it->second.last_activity_ms = now_ms();
    return true;
}

bool CircuitManager::process_extended(uint32_t circuit_id) {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end() || it->second.hops.empty()) {
        return false;
    }

    it->second.hops.back().established = true;
    it->second.active = true;
    it->second.last_activity_ms = now_ms();
    return true;
}

std::string CircuitManager::wrap_cell(uint32_t circuit_id,
                                      const std::string& plaintext) {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end()) {
        return {};
    }

    std::string data = pad_to_block(plaintext, CIRCUIT_CELL_SIZE);
    for (int i = static_cast<int>(it->second.hops.size()) - 1; i >= 0; --i) {
        const auto& hop = it->second.hops[static_cast<size_t>(i)];
        data = encrypt_layer(data, hop.aes_key, hop.aes_iv);
    }
    it->second.last_activity_ms = now_ms();
    return data;
}

std::string CircuitManager::unwrap_cell(uint32_t circuit_id,
                                        const std::string& cell) {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end()) {
        return {};
    }

    std::string data = cell;
    for (const auto& hop : it->second.hops) {
        data = decrypt_layer(data, hop.aes_key, hop.aes_iv);
    }
    return unpad(data);
}

std::string CircuitManager::handle_create(
    uint32_t circuit_id_in,
    const std::string& onion_skin,
    const std::array<char, NODE_ID_SIZE>& from_id,
    uint32_t from_ip, uint16_t from_port) {
    std::string key;
    std::string iv;
    if (!peel_onion_skin(onion_skin, key, iv)) {
        return {};
    }

    std::lock_guard lk(mtx);
    RelayMapping mapping;
    mapping.circuit_id_in = circuit_id_in;
    mapping.circuit_id_out = 0;
    mapping.aes_key = key;
    mapping.aes_iv = iv;
    mapping.prev_hop = from_id;
    mapping.prev_ip = from_ip;
    mapping.prev_port = from_port;
    relay_table[circuit_id_in] = std::move(mapping);
    return sha256::hash("created|" + key + "|" + std::to_string(circuit_id_in));
}

CircuitManager::RelayResult CircuitManager::handle_relay(uint32_t circuit_id,
                                                         const std::string& cell) {
    std::lock_guard lk(mtx);
    RelayResult result;

    auto it = relay_table.find(circuit_id);
    if (it == relay_table.end()) {
        result.is_endpoint = true;
        result.data = cell;
        return result;
    }

    const auto& mapping = it->second;
    result.data = decrypt_layer(cell, mapping.aes_key, mapping.aes_iv);
    result.is_endpoint = (mapping.circuit_id_out == 0);
    if (!result.is_endpoint) {
        result.next_ip = mapping.next_ip;
        result.next_port = mapping.next_port;
        result.next_circuit_id = mapping.circuit_id_out;
    }
    return result;
}

void CircuitManager::destroy(uint32_t circuit_id) {
    std::lock_guard lk(mtx);
    my_circuits.erase(circuit_id);
    relay_table.erase(circuit_id);
}

void CircuitManager::cleanup_expired() {
    std::lock_guard lk(mtx);
    const int64_t now = now_ms();
    for (auto it = my_circuits.begin(); it != my_circuits.end();) {
        if ((now - it->second.created_at_ms) >
            static_cast<int64_t>(CIRCUIT_LIFETIME_SEC) * 1000) {
            it = my_circuits.erase(it);
        } else {
            ++it;
        }
    }
}

bool CircuitManager::is_active(uint32_t circuit_id) const {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    return it != my_circuits.end() && it->second.active;
}

std::vector<node> CircuitManager::select_relays(
    const std::vector<std::pair<node, uint32_t>>& candidates_with_bw,
    size_t count) {
    std::vector<std::pair<node, uint32_t>> filtered;
    for (const auto& [candidate, bandwidth] : candidates_with_bw) {
        if (bandwidth >= MIN_RELAY_BANDWIDTH_KBPS) {
            filtered.push_back({candidate, bandwidth});
        }
    }

    std::sort(filtered.begin(), filtered.end(),
              [](const auto& left, const auto& right) {
                  return left.second > right.second;
              });

    if (filtered.size() > count * 2) {
        auto end = filtered.begin() + static_cast<ptrdiff_t>(count * 2);
        thread_local std::mt19937 rng(std::random_device{}());
        std::shuffle(filtered.begin(), end, rng);
    }

    std::vector<node> result;
    for (size_t i = 0; i < std::min(count, filtered.size()); ++i) {
        result.push_back(filtered[i].first);
    }
    return result;
}

bool CircuitManager::has_relay_mapping(uint32_t circuit_id) const {
    std::lock_guard lk(mtx);
    return relay_table.find(circuit_id) != relay_table.end();
}

bool CircuitManager::get_prev_hop(uint32_t circuit_id,
                                  uint32_t& ip,
                                  uint16_t& port) const {
    std::lock_guard lk(mtx);
    auto it = relay_table.find(circuit_id);
    if (it == relay_table.end()) {
        return false;
    }
    ip = it->second.prev_ip;
    port = it->second.prev_port;
    return ip != 0 && port != 0;
}

bool CircuitManager::get_parent_inbound_circuit(uint32_t circuit_id,
                                                uint32_t& parent_inbound_circuit_id) const {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end()) {
        return false;
    }
    parent_inbound_circuit_id = it->second.parent_inbound_circuit_id;
    return parent_inbound_circuit_id != 0;
}

bool CircuitManager::get_first_hop(uint32_t circuit_id, node& hop) const {
    std::lock_guard lk(mtx);
    auto it = my_circuits.find(circuit_id);
    if (it == my_circuits.end() || it->second.hops.empty()) {
        return false;
    }

    const auto& first = it->second.hops.front();
    hop.set_node_id(first.node_id);
    hop.set_ip(first.ip);
    hop.set_port(first.port);
    return true;
}

bool CircuitManager::attach_outbound_link(uint32_t inbound_circuit_id,
                                          uint32_t outbound_circuit_id) {
    std::lock_guard lk(mtx);
    auto relay_it = relay_table.find(inbound_circuit_id);
    auto circuit_it = my_circuits.find(outbound_circuit_id);
    if (relay_it == relay_table.end() ||
        circuit_it == my_circuits.end() ||
        circuit_it->second.hops.empty()) {
        return false;
    }

    const auto& hop = circuit_it->second.hops.front();
    relay_it->second.circuit_id_out = outbound_circuit_id;
    relay_it->second.next_hop = hop.node_id;
    relay_it->second.next_ip = hop.ip;
    relay_it->second.next_port = hop.port;
    return true;
}

} // namespace protocol
