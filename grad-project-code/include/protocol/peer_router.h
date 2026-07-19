#pragma once

#include <protocol/constants.h>
#include <protocol/message.h>
#include <protocol/group.h>
#include <protocol/invitation.h>
#include <protocol/heartbeat.h>
#include <protocol/gossip.h>
#include <protocol/circuit.h>
#include <protocol/hidden_node.h>

#include <udp_sock.h>
#include <database.h>
#include <crypto.h>
#include <node.h>

#include <array>
#include <string>
#include <cstdint>
#include <atomic>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <cstddef>
#include <deque>

class DHTManager;
class ExeResourceManager;
struct PeerRouterTestAccess;

namespace protocol {

// ---------------------------------------------------------------------------
// PeerRouter — top-level protocol orchestrator.
//
//  Integrates every sub-system (group, invitation, heartbeat, gossip,
//  circuit, hidden-node) and drives the main receive/dispatch loop.
//
//  Lifecycle:
//    1. Construct with references to low-level components.
//    2. bootstrap()          — read initial state from exe resources / DHT.
//    3. create_network() OR join_network()
//    4. run()                — starts background threads; blocks until stop().
//    5. stop()               — graceful shutdown.
// ---------------------------------------------------------------------------
class PeerRouter {
public:
    struct PeerReconnectSnapshot {
        std::string peer_id_hex;
        PeerStatus status = PeerStatus::UNKNOWN;
        int64_t last_probe_ms = 0;
        int64_t last_handshake_ms = 0;
        int64_t last_seen_ms = 0;
        uint32_t probe_failures = 0;
        uint32_t handshake_failures = 0;
    };

    struct ReceivedDataRecord {
        std::string from_id_hex;
        std::string payload;
        int64_t received_at_ms = 0;
    };

private:
    // ---- External components (not owned) ----------------------------------
    sock*               socket    = nullptr;
    database*           db        = nullptr;
    PQIdentity*         identity  = nullptr;
    DHTManager*         dht       = nullptr;
    ExeResourceManager* resources = nullptr;

    // ---- Protocol sub-systems ---------------------------------------------
    GroupManager       group_mgr;
    InvitationManager  invitation_mgr;
    HeartbeatManager   heartbeat_mgr;
    GossipManager      gossip_mgr;
    CircuitManager     circuit_mgr;
    HiddenNodeManager  hidden_mgr;

    struct RuntimeOptions {
        bool cover_traffic_enabled = false;
        uint8_t random_walk_max_hops = static_cast<uint8_t>(RANDOM_WALK_MAX_HOPS);
        uint32_t random_walk_delay_jitter_ms = RANDOM_WALK_DELAY_JITTER_MS;
    } runtime_options;

    // ---- Identity ---------------------------------------------------------
    std::array<char, NODE_ID_SIZE> my_id{};
    uint32_t seq_counter = 0;

    // ---- Session keys (per authenticated peer) ----------------------------
    struct PendingHandshakeState {
        int64_t challenge_timestamp_ms = 0;
        std::string expected_peer_id_hex;
        std::string expected_peer_bundle;
    };

    std::unordered_map<std::string, std::string> session_keys;  // hex(id)→AES key
    std::unordered_map<std::string, std::string> endpoint_session_keys;
    std::unordered_map<std::string, std::string> peer_public_bundles;
    std::unordered_map<std::string, PendingHandshakeState> pending_handshakes;
    std::unordered_map<std::string, int64_t> bootstrap_replay_cache;
    mutable std::mutex session_mtx;
    mutable std::mutex bootstrap_mtx;
    int64_t last_bootstrap_replay_sweep_ms = 0;
    node pending_join_contact;
    bool pending_join_contact_valid = false;
    InvitationToken pending_join_token;
    bool pending_join_token_valid = false;

    // ---- Reconnection / direct hole-punch state ---------------------------
    struct PeerReconnectState {
        PeerStatus status = PeerStatus::UNKNOWN;
        int64_t last_probe_ms = 0;
        int64_t last_handshake_ms = 0;
        int64_t last_seen_ms = 0;
        uint32_t probe_failures = 0;
        uint32_t handshake_failures = 0;
    };
    std::unordered_map<std::string, PeerReconnectState> reconnect_states;
    mutable std::mutex reconnect_mtx;
    int64_t isolated_since_ms = 0;
    uint32_t parent_attempts_while_isolated = 0;

    struct HiddenRendezvousSession {
        std::string client_temp_public_bundle;
        std::string hidden_service_id_hex;
        std::string rendezvous_id_hex;
        std::string session_key;
        int64_t established_at_ms = 0;
    };
    struct PendingHiddenCircuitBuild {
        std::vector<node> path;
        size_t established_hops = 0;
        std::array<char, NODE_ID_SIZE> destination_id{};
    };
    enum class QueuedDatagramKind : uint8_t {
        Transport,
        Bootstrap
    };
    struct QueuedDatagram {
        uint32_t ip = 0;
        uint16_t port = 0;
        Message msg;
        std::string session_key;
        std::string kem_ciphertext;
        std::string shared_secret;
        QueuedDatagramKind kind = QueuedDatagramKind::Transport;
        bool is_cover = false;
    };
    std::unordered_map<std::string, HiddenRendezvousSession> hidden_sessions;
    std::unordered_map<uint32_t, PendingHiddenCircuitBuild> pending_hidden_circuit_builds;
    std::unordered_map<std::string, uint32_t> hidden_circuit_by_destination;
    std::unordered_map<uint32_t, std::deque<std::string>> pending_hidden_payloads;
    mutable std::mutex hidden_session_mtx;
    std::deque<QueuedDatagram> normalized_send_queue;
    mutable std::mutex normalized_send_mtx;
    size_t normalized_cover_peer_cursor = 0;

    // ---- Threading --------------------------------------------------------
    std::atomic<bool> running{false};
    std::mutex send_mtx;
    std::vector<std::thread> workers;
    mutable std::mutex worker_mtx;
    mutable std::mutex inbox_mtx;
    std::deque<ReceivedDataRecord> received_data;
    mutable std::mutex event_mtx;
    std::deque<std::string> recent_events;

    // ---- Internal dispatch ------------------------------------------------
    void dispatch(const Message& msg, uint32_t src_ip, uint16_t src_port);

    // Message handlers
    void on_handshake_init    (const Message& msg, uint32_t ip, uint16_t port);
    void on_handshake_response(const Message& msg, uint32_t ip, uint16_t port);
    void on_heartbeat         (const Message& msg);
    void on_join_request      (const Message& msg, uint32_t ip, uint16_t port);
    void on_join_accept       (const Message& msg);
    void on_member_announce   (const Message& msg);
    void on_slot_query        (const Message& msg, uint32_t ip, uint16_t port);
    void on_slot_response     (const Message& msg);
    void on_election_propose  (const Message& msg);
    void on_election_result   (const Message& msg);
    void on_gossip_sync       (const Message& msg);
    void on_random_walk       (const Message& msg, uint32_t ip, uint16_t port);
    void on_random_walk_response(const Message& msg);
    void on_circuit_create    (const Message& msg, uint32_t ip, uint16_t port);
    void on_circuit_created   (const Message& msg);
    void on_circuit_extend    (const Message& msg, uint32_t ip, uint16_t port);
    void on_circuit_extended  (const Message& msg, uint32_t ip, uint16_t port);
    void on_circuit_relay     (const Message& msg);
    void on_circuit_destroy   (const Message& msg);
    void on_data              (const Message& msg);
    void on_hidden_introduce  (const Message& msg, uint32_t ip, uint16_t port);
    void on_hidden_rendezvous (const Message& msg, uint32_t ip, uint16_t port);
    void on_status_beacon     (const Message& msg, uint32_t ip, uint16_t port);
    void on_punch_sync        (const Message& msg, uint32_t ip, uint16_t port);
    void on_punch_ack         (const Message& msg, uint32_t ip, uint16_t port);
    void on_punch_result      (const Message& msg, uint32_t ip, uint16_t port);

    // Background loops
    void recv_loop();
    void heartbeat_loop();
    void epoch_loop();
    void gossip_loop();
    void transport_normalization_loop();
    void circuit_maint_loop();
    void cover_traffic_loop();
    void reconnect_loop();

    // Reconnection helpers
    void update_local_peer_status();
    void maybe_start_handshake(const std::array<char, NODE_ID_SIZE>& peer_id,
                               uint32_t ip, uint16_t port);
    bool send_punch_sync(const std::array<char, NODE_ID_SIZE>& peer_id,
                         uint32_t ip, uint16_t port,
                         uint8_t scope);
    bool resolve_parent_endpoint(std::array<char, NODE_ID_SIZE>& peer_id,
                                 uint32_t& ip, uint16_t& port) const;
    bool resolve_grandparent_endpoint(std::array<char, NODE_ID_SIZE>& peer_id,
                                      uint32_t& ip, uint16_t& port) const;
    bool is_relation_active(const std::array<char, NODE_ID_SIZE>& peer_id) const;
    bool resolve_endpoint_peer_id(uint32_t ip, uint16_t port,
                                  std::array<char, NODE_ID_SIZE>& peer_id) const;
    bool has_session_key(const std::array<char, NODE_ID_SIZE>& peer_id) const;
    bool has_endpoint_session_for_peer(const node& peer) const;
    std::string make_endpoint_key(uint32_t ip, uint16_t port) const;
    bool lookup_endpoint_session_key(uint32_t ip, uint16_t port,
                                     std::string& session_key) const;
    bool lookup_known_peer_bundle(const std::array<char, NODE_ID_SIZE>& peer_id,
                                  std::string& peer_bundle) const;
    void remember_session(const std::array<char, NODE_ID_SIZE>& peer_id,
                          uint32_t ip, uint16_t port,
                          const std::string& session_key,
                          const std::string& peer_bundle);
    bool derive_bootstrap_keys(const std::string& shared_secret,
                               std::string& encryption_key,
                               std::string& auth_key) const;
    bool derive_transport_keys(const std::string& session_key,
                               std::string& encryption_key,
                               std::string& auth_key) const;
    bool serialize_bootstrap_datagram(const Message& msg,
                                      const std::string& kem_ciphertext,
                                      const std::string& shared_secret,
                                      char* buffer,
                                      size_t buf_size,
                                      size_t& out_len) const;
    bool decrypt_bootstrap_datagram_to_message(const char* buffer,
                                               size_t len,
                                               Message& msg) const;
    bool serialize_encrypted_datagram(const Message& msg,
                                      const std::string& session_key,
                                      char* buffer,
                                      size_t buf_size,
                                      size_t& out_len) const;
    bool decrypt_datagram_to_message(const char* buffer,
                                     size_t len,
                                     const std::string& session_key,
                                     Message& msg) const;
    bool send_bootstrap_datagram(const Message& msg,
                                 uint32_t ip, uint16_t port,
                                 const std::string& kem_ciphertext,
                                 const std::string& shared_secret);
    bool enqueue_transport_message(const Message& msg,
                                   const std::string& session_key,
                                   uint32_t ip,
                                   uint16_t port,
                                   bool is_cover = false);
    bool enqueue_bootstrap_message(const Message& msg,
                                   const std::string& kem_ciphertext,
                                   const std::string& shared_secret,
                                   uint32_t ip,
                                   uint16_t port);
    bool serialize_queued_datagram(const QueuedDatagram& datagram,
                                   char* buffer,
                                   size_t buf_size,
                                   size_t& out_len) const;
    bool process_normalized_egress_once();
    bool build_cover_packet(uint32_t& ip,
                            uint16_t& port,
                            std::string& packet);
    bool send_handshake_init(uint32_t ip, uint16_t port,
                             const std::string& peer_bundle,
                             const std::string& expected_peer_id_hex);
    bool is_bootstrap_challenge_fresh(int64_t challenge_timestamp_ms) const;
    bool accept_bootstrap_replay_marker(const std::string& peer_bundle,
                                        const std::string& nonce,
                                        int64_t challenge_timestamp_ms);
    void start_session_with_peer(const node& peer);

    // Send helpers
    bool send_to(const Message& msg, uint32_t ip, uint16_t port);
    bool send_to_peer(const Message& msg,
                      const std::array<char, NODE_ID_SIZE>& peer_id);
    uint32_t next_seq();
    void ensure_local_identities();
    void record_event(std::string event);
    bool build_circuit_along_path(const std::vector<node>& path,
                                  uint32_t& circuit_id);
    bool build_circuit_to_peer(const node& destination,
                               const std::vector<node>& relay_candidates,
                               uint32_t& circuit_id,
                               size_t preferred_total_hops = CIRCUIT_MIN_HOPS);
#ifdef DEMO_MODE
    bool configure_hidden_fake_traffic_paths();
    bool send_hidden_fake_traffic(const std::vector<node>& path,
                                  const std::string& direction);
#endif
    bool start_next_hidden_extend(uint32_t circuit_id);
    bool flush_hidden_payload_queue(uint32_t circuit_id);

    // Head election driver
    void run_election();

public:
    friend struct ::PeerRouterTestAccess;

    PeerRouter(const std::array<char, NODE_ID_SIZE>& my_node_id,
               sock* sock, database* db, PQIdentity* identity,
               DHTManager* dht = nullptr,
               ExeResourceManager* res = nullptr);
    ~PeerRouter();

    // ---- Lifecycle --------------------------------------------------------
    bool bootstrap();          // read bootstrap info from resources / DHT
    bool create_network();     // become root head of a new network
    bool join_network(const node& contact, const InvitationToken& token);
    void run();                // start event loop (blocks)
    void stop();               // signal shutdown

    // ---- Actions ----------------------------------------------------------
    void enable_hidden_mode();
    void set_cover_traffic_enabled(bool enabled);
    void configure_random_walk(uint8_t max_hops, uint32_t delay_jitter_ms);
    InvitationToken invite_peer(const std::string& invitee_pubkey_hash);
    InvitationToken issue_demo_invite(const std::string& invitee_pubkey_hash);
    bool send_data_to(const std::array<char, NODE_ID_SIZE>& peer_id,
                      const std::string& data);
    bool setup_hidden_intro_points(size_t count = 3);

    // ---- Queries ----------------------------------------------------------
    bool  is_running() const;
    bool  is_head()    const;
    const GroupInfo& get_group_info() const;
    GroupInfo snapshot_group_info() const;
    bool is_cover_traffic_enabled() const;
    bool is_hidden_mode_enabled() const;
    uint8_t get_random_walk_max_hops() const;
    uint32_t get_random_walk_delay_jitter_ms() const;
    std::vector<PeerReconnectSnapshot> snapshot_peer_statuses() const;
    std::vector<ReceivedDataRecord> snapshot_received_data() const;
    std::vector<std::string> snapshot_recent_events() const;
    std::string hidden_descriptor() const;
    std::string hidden_cover_sample() const;
};

} // namespace protocol
