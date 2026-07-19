#pragma once

#include <protocol/constants.h>
#include <protocol/circuit.h>
#include <crypto.h>
#include <node.h>

#include <array>
#include <vector>
#include <string>
#include <cstdint>
#include <mutex>
#include <atomic>

namespace protocol {

// ---------------------------------------------------------------------------
// IntroductionPoint — a node through which clients can reach the hidden node
//  without learning its network identity.
// ---------------------------------------------------------------------------
struct IntroductionPoint {
    std::array<char, NODE_ID_SIZE> node_id{};
    uint32_t ip       = 0;
    uint16_t port     = 0;
    uint32_t circuit_id = 0;      // circuit from HN to this IP
    int64_t  established_at_ms = 0;
    bool     active   = false;
};

// ---------------------------------------------------------------------------
// HiddenNodeManager — manages the dual-identity lifecycle of a hidden node.
//
//  A hidden node possesses *two* post-quantum key bundles:
//    1. Network identity  — visible to the group, rotated on migration.
//    2. Hidden identity   — long-term, never directly associated with any
//                           network address or group membership.
//
//  Protocol flow:
//    1. HN joins a group using its network identity (indistinguishable from
//       any other peer).
//    2. HN builds onion circuits to several Introduction Points (IPs).
//    3. HN publishes a descriptor (IP list + hidden public bundle) to the DHT
//       or shares it out-of-band.
//    4. A client who knows the hidden public bundle:
//         a. Picks a Rendezvous Point (RP).
//         b. Builds a circuit to the RP.
//         c. Sends an INTRODUCE cell through an IP to tell HN about the RP.
//         d. HN builds a circuit to the RP.
//         e. Both circuits meet → bidirectional anonymous channel.
//    5. Data from clients is hybrid-encrypted:
//         shared_secret = ML-KEM(hidden_kem_pub)
//         ciphertext = AES(data, HKDF(shared_secret)) || kem_ciphertext
//       This prevents any relay from reading the payload.
//
//  Position migration:
//    HN can leave its current group, generate a *new* network identity,
//    and rejoin a different group.  Old circuits are torn down; new circuits
//    and IPs are established from the new location.  This breaks any
//    temporal correlation an adversary might build.
//
//  Cover traffic:
//    Periodic dummy cells are sent through every active circuit at
//    COVER_TRAFFIC_INTERVAL_MS to prevent traffic-analysis fingerprinting.
// ---------------------------------------------------------------------------
class HiddenNodeManager {
    PQIdentity   hidden_identity;     // long-term hidden key bundle
    PQIdentity   network_identity;    // visible key bundle (rotated)

    CircuitManager* circuit_mgr = nullptr;

    std::vector<IntroductionPoint> intro_points;
    std::array<char, NODE_ID_SIZE>  hidden_id{};       // SHA256(hidden pub key)
    std::array<char, NODE_ID_SIZE>  current_net_id{};

    bool    hidden_mode            = false;
    int64_t last_cover_ms          = 0;
    int64_t last_migration_ms      = 0;

    std::atomic<bool> running{false};
    mutable std::mutex mtx;
#ifdef DEMO_MODE
    std::vector<node> fake_send_path;
    std::vector<node> fake_return_path;
    std::string fake_traffic_tag;
    uint64_t fake_traffic_sequence = 0;
    bool fake_traffic_active = false;
#endif

    // Compute the hidden_id from the hidden public key.
    void derive_hidden_id();
    void derive_network_id();

public:
    struct IntroduceEnvelope {
        std::string client_temp_public_bundle;
        std::string hidden_service_id_hex;
        std::string rendezvous_id_hex;
        std::string rendezvous_public_bundle;
        uint32_t rendezvous_ip = 0;
        uint16_t rendezvous_port = 0;
        std::string nonce_hex;
        int64_t challenge_timestamp_ms = 0;
        std::string signature;
    };

    explicit HiddenNodeManager(CircuitManager* cm);

    // ---- Mode control -----------------------------------------------------
    void enable_hidden_mode();
    bool is_hidden() const;

    // ---- Introduction points ----------------------------------------------
    bool setup_intro_points(const std::vector<node>& candidates,
                            size_t count = 3);
    void teardown_intro_points();

    // ---- Rendezvous -------------------------------------------------------
    // Handle an INTRODUCE cell arriving through an IP circuit.
    // Returns the circuit_id of the new circuit to the rendezvous point,
    // or 0 on failure.
    uint32_t handle_introduce(const std::string& encrypted_intro,
                              const std::vector<node>& relay_candidates);

    // ---- Position migration -----------------------------------------------
    // Generate a fresh network identity and signal readiness to re-join.
    void rotate_network_identity();
    const PQIdentity& get_network_identity_bundle() const;
    const std::array<char, NODE_ID_SIZE>& get_network_id() const;

    // ---- Cover traffic ----------------------------------------------------
    bool should_send_cover() const;
    std::string generate_cover_cell() const;
#ifdef DEMO_MODE
    bool plan_fake_traffic_paths(const std::vector<node>& candidates,
                                 size_t min_hops = CIRCUIT_MIN_HOPS,
                                 size_t max_hops = CIRCUIT_MAX_HOPS);
    void clear_fake_traffic_paths();
    bool get_fake_traffic_paths(std::vector<node>& send_path,
                                std::vector<node>& return_path) const;
    std::string next_fake_traffic_payload(const std::string& direction);
#endif

    // ---- Hybrid encryption ------------------------------------------------
    // Encrypt data so only the holder of the hidden private key can read it.
    //   output = len(kem_blob) [2B] || kem_blob || aes_ciphertext
    static std::string encrypt_for_hidden(const std::string& data,
                                          const std::string& hidden_public_bundle);
    std::string decrypt_hidden_data(const std::string& blob);
    static std::string build_introduce_envelope(
        const IntroduceEnvelope& intro,
        const PQIdentity& client_temp_identity);
    static bool parse_introduce_envelope(
        const std::string& encoded,
        IntroduceEnvelope& out);
    static bool validate_introduce_envelope(
        const IntroduceEnvelope& intro,
        const std::string& expected_hidden_service_id_hex,
        int64_t now_ms_value);
    static std::string derive_rendezvous_session_key(
        const IntroduceEnvelope& intro,
        const std::string& hidden_service_public_bundle);

    // ---- Descriptor -------------------------------------------------------
    // Published to DHT or shared out-of-band so clients can discover IPs.
    //   "HIDDEN_DESC|<hidden_public_bundle>|<IP1_id>|<IP1_ip>|<IP1_port>|..."
    std::string create_descriptor() const;

    // ---- Bandwidth-aware relay selection ----------------------------------
    static std::vector<node> select_high_bw_relays(
        const std::vector<std::pair<node, uint32_t>>& candidates,
        size_t count);

    void start();
    void stop();
    bool is_running() const;
};

} // namespace protocol
