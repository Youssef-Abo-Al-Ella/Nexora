#pragma once

#include <protocol/constants.h>
#include <node.h>

#include <array>
#include <vector>
#include <string>
#include <cstdint>
#include <unordered_map>
#include <mutex>

class RSA_wrapper;
class AES_wrapper;
class PQIdentity;

namespace protocol {

// ---------------------------------------------------------------------------
// CircuitHop — one relay in a multi-hop onion circuit.
// ---------------------------------------------------------------------------
struct CircuitHop {
    std::array<char, NODE_ID_SIZE> node_id{};
    uint32_t    ip   = 0;
    uint16_t    port = 0;
    std::string aes_key;        // 32-byte per-hop session key
    std::string aes_iv;         // 16-byte per-hop IV
    bool        established = false;
};

// ---------------------------------------------------------------------------
// Circuit — a full onion-routing path owned by the originator.
// ---------------------------------------------------------------------------
struct Circuit {
    uint32_t circuit_id      = 0;
    std::vector<CircuitHop> hops;
    int64_t  created_at_ms   = 0;
    int64_t  last_activity_ms = 0;
    bool     active          = false;
    uint32_t parent_inbound_circuit_id = 0;
};

// ---------------------------------------------------------------------------
// RelayMapping — per-circuit state kept by each relay node.
// ---------------------------------------------------------------------------
struct RelayMapping {
    uint32_t circuit_id_in   = 0;   // ID on the side closer to the originator
    uint32_t circuit_id_out  = 0;   // ID on the side closer to the destination
    std::string aes_key;
    std::string aes_iv;
    std::array<char, NODE_ID_SIZE> prev_hop{};
    std::array<char, NODE_ID_SIZE> next_hop{};
    uint32_t prev_ip = 0;  uint16_t prev_port = 0;
    uint32_t next_ip = 0;  uint16_t next_port = 0;
};

// ---------------------------------------------------------------------------
// CircuitManager — builds, relays, and tears down onion circuits.
//
//  Onion skin creation (for CIRCUIT_CREATE / CIRCUIT_EXTEND):
//    RSA_encrypt( peer_pubkey, random_aes_key || random_iv )
//
//  Data relay (CIRCUIT_RELAY):
//    Originator encrypts in layers: first with hop-N key, then N-1 … 1.
//    Each relay strips one layer of AES and forwards.
//    Replies are encrypted by each relay in reverse.
//
//  Fixed CIRCUIT_CELL_SIZE cells prevent length-based traffic analysis.
// ---------------------------------------------------------------------------
class CircuitManager {
    std::unordered_map<uint32_t, Circuit>      my_circuits;
    std::unordered_map<uint32_t, RelayMapping> relay_table;
    uint32_t next_id = 1;
    PQIdentity* local_identity = nullptr;
    mutable std::mutex mtx;

    // Internal helpers
    bool build_onion_skin(const std::string& peer_public_bundle,
                          std::string& encrypted_skin,
                          std::string& aes_key,
                          std::string& aes_iv);
    bool peel_onion_skin(const std::string& encrypted_skin,
                         std::string& aes_key,
                         std::string& aes_iv);

    std::string encrypt_layer(const std::string& data,
                              const std::string& key,
                              const std::string& iv);
    std::string decrypt_layer(const std::string& data,
                              const std::string& key,
                              const std::string& iv);

    uint32_t alloc_id();

public:
    explicit CircuitManager(PQIdentity* identity = nullptr);
    void set_local_identity(PQIdentity* identity);

    // ---- Originator-side --------------------------------------------------

    // Prepare the first CREATE payload (returns circuit_id, fills out_skin).
    uint32_t prepare_create(const node& first_hop,
                            std::string& out_skin,
                            uint32_t parent_inbound_circuit_id = 0);

    // Process CIRCUIT_CREATED from first hop.
    bool process_created(uint32_t circuit_id,
                         const std::string& confirmation);

    // Prepare EXTEND payload for the next hop (encrypted inside current circuit).
    bool prepare_extend(uint32_t circuit_id,
                        const node& next_hop,
                        std::string& out_payload);

    // Process CIRCUIT_EXTENDED acknowledgement.
    bool process_extended(uint32_t circuit_id);

    // Wrap plaintext into layered-encrypted cell for sending through circuit.
    std::string wrap_cell(uint32_t circuit_id, const std::string& plaintext);

    // Unwrap a returning cell (strip layers in reverse).
    std::string unwrap_cell(uint32_t circuit_id, const std::string& cell);

    // ---- Relay-side -------------------------------------------------------

    // Handle incoming CIRCUIT_CREATE: decrypt skin, create relay mapping.
    // Returns the AES confirmation blob for CIRCUIT_CREATED.
    std::string handle_create(uint32_t circuit_id_in,
                              const std::string& onion_skin,
                              const std::array<char, NODE_ID_SIZE>& from_id,
                              uint32_t from_ip, uint16_t from_port);

    // Handle CIRCUIT_RELAY: decrypt one layer, return (next_ip, next_port,
    // forwarded_data) or empty string if this node is the endpoint.
    struct RelayResult {
        uint32_t    next_ip   = 0;
        uint16_t    next_port = 0;
        uint32_t    next_circuit_id = 0;
        std::string data;
        bool        is_endpoint = false;
    };
    RelayResult handle_relay(uint32_t circuit_id, const std::string& cell);

    // Tear down a circuit (originator or relay).
    void destroy(uint32_t circuit_id);

    // ---- Maintenance ------------------------------------------------------
    void cleanup_expired();
    bool is_active(uint32_t circuit_id) const;

    // Bandwidth-aware relay selection: sort by bandwidth, pick top-N above
    // MIN_RELAY_BANDWIDTH_KBPS.
    static std::vector<node> select_relays(
        const std::vector<std::pair<node, uint32_t>>& candidates_with_bw,
        size_t count);

    bool has_relay_mapping(uint32_t circuit_id) const;
    bool get_prev_hop(uint32_t circuit_id, uint32_t& ip, uint16_t& port) const;
    bool get_parent_inbound_circuit(uint32_t circuit_id,
                                    uint32_t& parent_inbound_circuit_id) const;
    bool get_first_hop(uint32_t circuit_id, node& hop) const;
    bool attach_outbound_link(uint32_t inbound_circuit_id,
                              uint32_t outbound_circuit_id);
    static std::string build_extend_plaintext(const node& next_hop,
                                              const std::string& onion_skin);
    static bool parse_extend_plaintext(const std::string& payload,
                                       node& next_hop,
                                       std::string& onion_skin);
};

} // namespace protocol
