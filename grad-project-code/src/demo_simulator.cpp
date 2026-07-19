#include <demo_simulator.h>

#ifdef DEMO_MODE

#include <crypto.h>
#include <demo_json.h>
#include <protocol/constants.h>
#include <protocol/group.h>
#include <protocol/hidden_service_fixture.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <openssl/hmac.h>

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kRecentMessagesLimit = 64;
constexpr std::size_t kRecentEventsLimit = 128;
constexpr std::size_t kRecentTransfersLimit = 128;
constexpr std::size_t kTrafficHistoryLimit = 220;
constexpr std::uint32_t kDefaultTickIntervalMs = 200;
constexpr std::int64_t kStandbyPlacementDelayMs = 900;
constexpr std::int64_t kSuspectDelayMs = 1400;
constexpr std::int64_t kOfflineDelayMs = 3200;
constexpr std::int64_t kCoverTrafficCadenceMs = 1500;
constexpr std::size_t kPlacementDiscoveryGroupLimit = 16;
constexpr std::size_t kPlacementDiscoveryOfferLimit = 12;
constexpr const char* kDemoWireKeySalt = "demo-simulator-wire";
constexpr const char* kDemoWireEncryptionInfo = "demo-simulator-encryption";
constexpr const char* kDemoWireAuthInfo = "demo-simulator-authentication";

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string timestamp_text() {
    std::time_t current = std::time(nullptr);
    std::tm local_tm{};
#ifdef _WIN32
    localtime_s(&local_tm, &current);
#else
    local_tm = *std::localtime(&current);
#endif
    char buffer[16];
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &local_tm);
    return buffer;
}

std::string timestamp_text(std::int64_t epoch_ms) {
    if (epoch_ms <= 0) {
        return timestamp_text();
    }
    std::time_t current = static_cast<std::time_t>(epoch_ms / 1000);
    std::tm local_tm{};
#ifdef _WIN32
    localtime_s(&local_tm, &current);
#else
    local_tm = *std::localtime(&current);
#endif
    char buffer[16];
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &local_tm);
    return buffer;
}

std::string sanitize_name(std::string value) {
    for (char& ch : value) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (!std::isalnum(c) && ch != '-' && ch != '_') {
            ch = '-';
        }
    }

    while (!value.empty() && (value.front() == '-' || value.front() == '_')) {
        value.erase(value.begin());
    }
    while (!value.empty() && (value.back() == '-' || value.back() == '_')) {
        value.pop_back();
    }
    return value.empty() ? std::string("node") : value;
}

std::string to_ascii_lower(std::string value) {
    for (char& ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

std::string transfer_kind_from_payload(const std::string& payload) {
    const std::size_t separator = payload.find('|');
    const std::string prefix = separator == std::string::npos ? payload : payload.substr(0, separator);
    const std::string lowered = to_ascii_lower(prefix);
    if (lowered.rfind("hidden_", 0) == 0) {
        return "hidden";
    }
    if (lowered == "cover_heartbeat" || lowered == "cover_cell") {
        return "cover";
    }
    if (lowered == "slot_query" || lowered == "slot_response") {
        return "placement";
    }
    if (lowered == "child_group_create" || lowered == "join_request" ||
        lowered == "join_accept" || lowered == "invite") {
        return "control";
    }
    if (lowered.empty()) {
        return "udp";
    }
    return lowered;
}

std::string short_hex(const std::string& value, std::size_t keep = 12U) {
    return value.size() <= keep ? value : value.substr(0U, keep);
}

std::string random_hex(std::size_t bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    thread_local std::mt19937_64 rng(std::random_device{}());

    std::string out;
    out.reserve(bytes * 2U);
    for (std::size_t i = 0; i < bytes; ++i) {
        const std::uint8_t value = static_cast<std::uint8_t>(rng() & 0xffU);
        out.push_back(kHex[(value >> 4U) & 0x0fU]);
        out.push_back(kHex[value & 0x0fU]);
    }
    return out;
}

std::string make_token(const std::string& seed) {
    const std::string hash = sha256::hash(seed);
    return hash.size() >= 64U ? hash.substr(0U, 64U) : hash;
}

bool compute_hmac_bytes(const std::string& key,
                        const std::string& data,
                        std::array<std::uint8_t, protocol::HMAC_SIZE>& out) {
    unsigned int md_len = 0;
    unsigned char md[EVP_MAX_MD_SIZE];
    HMAC(EVP_sha256(),
         key.data(),
         static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()),
         data.size(),
         md,
         &md_len);
    if (md_len < protocol::HMAC_SIZE) {
        return false;
    }
    std::memcpy(out.data(), md, protocol::HMAC_SIZE);
    return true;
}

const std::string& demo_wire_encryption_key() {
    static const std::string key = PQIdentity::hkdf_sha256(
        "demo-simulator-wire",
        kDemoWireKeySalt,
        kDemoWireEncryptionInfo,
        protocol::AES_KEY_SIZE);
    return key;
}

const std::string& demo_wire_auth_key() {
    static const std::string key = PQIdentity::hkdf_sha256(
        "demo-simulator-wire",
        kDemoWireKeySalt,
        kDemoWireAuthInfo,
        protocol::AES_KEY_SIZE);
    return key;
}

bool seal_demo_wire_payload(const std::string& plaintext, std::string& sealed) {
    const std::string& encryption_key = demo_wire_encryption_key();
    const std::string& auth_key = demo_wire_auth_key();
    if (encryption_key.size() != protocol::AES_KEY_SIZE ||
        auth_key.size() != protocol::AES_KEY_SIZE) {
        return false;
    }

    AES_wrapper aes;
    aes.set(encryption_key);
    const std::string ciphertext = aes.encrypt(plaintext);
    if (ciphertext.size() < protocol::AES_IV_SIZE) {
        return false;
    }

    std::array<std::uint8_t, protocol::HMAC_SIZE> hmac{};
    if (!compute_hmac_bytes(auth_key, ciphertext, hmac)) {
        return false;
    }

    sealed = ciphertext;
    sealed.append(reinterpret_cast<const char*>(hmac.data()), hmac.size());
    return true;
}

std::string status_to_string(protocol::PeerStatus status) {
    switch (status) {
    case protocol::PeerStatus::ONLINE: return "ONLINE";
    case protocol::PeerStatus::SUSPECT: return "SUSPECT";
    case protocol::PeerStatus::OFFLINE: return "OFFLINE";
    case protocol::PeerStatus::ISOLATED: return "ISOLATED";
    case protocol::PeerStatus::UNKNOWN:
    default:
        return "UNKNOWN";
    }
}

protocol::PeerStatus parse_status_string(const std::string& value, bool* ok = nullptr) {
    const std::string lowered = [&]() {
        std::string copy = value;
        std::transform(copy.begin(), copy.end(), copy.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        return copy;
    }();

    if (lowered == "online" || lowered == "clear" || lowered == "none") {
        if (ok) *ok = true;
        return protocol::PeerStatus::ONLINE;
    }
    if (lowered == "suspect") {
        if (ok) *ok = true;
        return protocol::PeerStatus::SUSPECT;
    }
    if (lowered == "offline") {
        if (ok) *ok = true;
        return protocol::PeerStatus::OFFLINE;
    }
    if (lowered == "isolated") {
        if (ok) *ok = true;
        return protocol::PeerStatus::ISOLATED;
    }

    if (ok) *ok = false;
    return protocol::PeerStatus::UNKNOWN;
}

bool read_string_arg(const demo::JsonObject& args, const std::string& key, std::string& out) {
    const auto it = args.find(key);
    if (it == args.end() || !it->second.is_string()) {
        return false;
    }
    out = it->second.as_string();
    return true;
}

bool read_bool_arg(const demo::JsonObject& args, const std::string& key, bool& out) {
    const auto it = args.find(key);
    if (it == args.end()) {
        return false;
    }
    if (it->second.is_bool()) {
        out = it->second.as_bool();
        return true;
    }
    if (it->second.is_number()) {
        out = it->second.as_int() != 0;
        return true;
    }
    if (it->second.is_string()) {
        const std::string value = it->second.as_string();
        out = value == "1" || value == "true" || value == "on" || value == "yes";
        return true;
    }
    return false;
}

bool read_int_arg(const demo::JsonObject& args, const std::string& key, std::int64_t& out) {
    const auto it = args.find(key);
    if (it == args.end() || !it->second.is_number()) {
        return false;
    }
    out = it->second.as_int();
    return true;
}

std::vector<std::string> read_string_array_arg(const demo::JsonObject& args, const std::string& key) {
    std::vector<std::string> out;
    const auto it = args.find(key);
    if (it == args.end() || !it->second.is_array()) {
        return out;
    }

    for (const auto& item : it->second.as_array()) {
        if (item.is_string()) {
            out.push_back(item.as_string());
        }
    }
    return out;
}

demo::JsonValue make_response(const std::string& id,
                              bool ok,
                              demo::JsonValue result,
                              const std::string& error = {}) {
    return demo::JsonObject{
        {"id", id},
        {"ok", ok},
        {"result", std::move(result)},
        {"error", error},
    };
}

void push_limited(std::deque<std::string>& queue, std::string value, std::size_t limit) {
    if (queue.size() >= limit) {
        queue.pop_front();
    }
    queue.push_back(std::move(value));
}

template <typename T>
void push_limited(std::deque<T>& queue, T value, std::size_t limit) {
    if (queue.size() >= limit) {
        queue.pop_front();
    }
    queue.push_back(std::move(value));
}

class SimulatedReplicaStore {
public:
    explicit SimulatedReplicaStore(std::filesystem::path work_dir, std::string logical_name)
        : work_dir_(std::move(work_dir)),
          logical_name_(sanitize_name(std::move(logical_name))),
          metadata_resource_name_("ADS_META_" + short_hex(make_token(logical_name_ + "|meta"), 16U)),
          active_stream_("ads_" + logical_name_ + "_00") {
        const std::filesystem::path resources_dir = work_dir_ / "resources";
        const std::filesystem::path ads_hosts_dir = work_dir_ / "ads-hosts";
        std::filesystem::create_directories(resources_dir);
        std::filesystem::create_directories(ads_hosts_dir);

        for (std::size_t i = 0; i < 5U; ++i) {
            std::ostringstream stream_name;
            stream_name << "ads_" << logical_name_ << "_" << std::setw(2) << std::setfill('0') << i;
            ads_streams_.push_back(stream_name.str());

            std::ostringstream host_name;
            host_name << logical_name_ << "_replica_" << std::setw(2) << std::setfill('0') << i << ".bin";
            host_paths_.push_back((ads_hosts_dir / host_name.str()).string());
        }

        write_metadata_file();
        sync_to_all(std::string{});
    }

    demo::JsonValue info_json() const {
        demo::JsonArray hosts;
        for (const auto& path : host_paths_) {
            hosts.emplace_back(path);
        }

        demo::JsonArray streams;
        for (const auto& stream : ads_streams_) {
            streams.emplace_back(stream);
        }

        return demo::JsonObject{
            {"logical_name", logical_name_},
            {"metadata_resource_name", metadata_resource_name_},
            {"host_paths", std::move(hosts)},
            {"ads_streams", std::move(streams)},
            {"active_stream", active_stream_},
            {"initialized", true},
        };
    }

    const std::string& active_stream() const {
        return active_stream_;
    }

    bool write(const std::string& data) {
        canonical_data_ = data;
        return sync_to_all(data);
    }

    std::string read() {
        if (!canonical_data_.empty()) {
            return canonical_data_;
        }
        canonical_data_ = recover_canonical();
        return canonical_data_;
    }

    bool clear() {
        canonical_data_.clear();
        return sync_to_all(std::string{});
    }

    bool recover() {
        canonical_data_ = recover_canonical();
        return sync_to_all(canonical_data_);
    }

    bool corrupt_first_replica() {
        if (host_paths_.empty()) {
            return false;
        }
        return write_file(host_paths_.front(), "corrupted-demo-replica");
    }

private:
    std::filesystem::path work_dir_;
    std::string logical_name_;
    std::string metadata_resource_name_;
    std::string active_stream_;
    std::vector<std::string> host_paths_;
    std::vector<std::string> ads_streams_;
    std::string canonical_data_;

    static bool write_file(const std::string& path, const std::string& data) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        return out.good();
    }

    static std::string read_file(const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return {};
        }
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }

    void write_metadata_file() const {
        const std::filesystem::path metadata_path =
            work_dir_ / "resources" / (metadata_resource_name_ + ".json");
        std::ofstream out(metadata_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return;
        }

        out << "{\n";
        out << "  \"logical_name\": \"" << logical_name_ << "\",\n";
        out << "  \"active_stream\": \"" << active_stream_ << "\",\n";
        out << "  \"replica_count\": " << host_paths_.size() << "\n";
        out << "}\n";
    }

    bool sync_to_all(const std::string& data) {
        bool ok = true;
        for (const auto& path : host_paths_) {
            ok = write_file(path, data) && ok;
        }
        return ok;
    }

    std::string recover_canonical() const {
        std::map<std::string, std::size_t> counts;
        for (const auto& path : host_paths_) {
            const std::string payload = read_file(path);
            counts[payload] += 1U;
        }

        std::size_t best_count = 0U;
        std::string best_payload;
        for (const auto& [payload, count] : counts) {
            if (count > best_count || (count == best_count && payload.size() > best_payload.size())) {
                best_count = count;
                best_payload = payload;
            }
        }
        return best_payload;
    }
};

} // namespace

struct DemoSimulator::Impl {
    struct PeerStatusSnapshot {
        protocol::PeerStatus status = protocol::PeerStatus::UNKNOWN;
        std::int64_t last_probe_ms = 0;
        std::int64_t last_handshake_ms = 0;
        std::int64_t last_seen_ms = 0;
        std::uint32_t probe_failures = 0;
        std::uint32_t handshake_failures = 0;
    };

    struct ReceivedMessage {
        std::string from_id_hex;
        std::string payload;
        std::int64_t received_at_ms = 0;
    };

    struct RecentTransfer {
        std::string kind;
        std::string peer_name;
        std::string payload;
        std::int64_t sent_at_ms = 0;
    };

    struct ControllerTrafficItem {
        std::string kind;
        std::string from_name;
        std::string to_name;
        std::string group_label;
        std::string payload;
        std::int64_t recorded_at_ms = 0;
    };

    struct JoinOffer {
        std::string inviter_node_id_hex;
        std::string inviter_name;
        std::string invitee_public_bundle_hash;
        std::string token_hex;
        std::string inviter_signature_hex;
        std::string contact_ip;
        std::uint16_t contact_port = 0;
        std::string contact_public_key;
        std::string contact_public_bundle_hash;
        std::string group_id_hex;
        std::int64_t created_at_ms = 0;
        std::int64_t expires_at_ms = 0;
    };

    struct SimulatedGroup {
        std::string id_hex;
        std::string label;
        std::string relation = "actual";
        std::string parent_group_id_hex;
        std::string parent_manager_node_id_hex;
        std::uint32_t epoch = 1;
        std::uint8_t level = 0;
        std::uint64_t creation_index = 0;
        std::string head_node_id_hex;
        std::vector<std::string> member_node_ids;
        std::vector<std::string> child_group_ids;
    };

    struct SimulatedNode {
        std::string node_name;
        std::string mode = "idle";
        bool active = true;
        bool auto_group_enabled = false;
        bool cover_traffic_enabled = true;
        bool hidden_mode_enabled = false;
        bool hidden_fake_traffic_enabled = false;
        bool dht_bypass = false;
        bool bypass_timers = false;
        bool pending_recovery_note = false;
        std::optional<protocol::PeerStatus> status_override;
        std::string node_id_hex;
        std::string public_bundle;
        std::string public_bundle_hash;
        std::string dht_id_hex;
        std::uint16_t local_udp_port = 0;
        std::uint16_t control_port = 0;
        std::uint8_t random_walk_max_hops = static_cast<std::uint8_t>(protocol::RANDOM_WALK_MAX_HOPS);
        std::uint32_t random_walk_delay_jitter_ms = protocol::RANDOM_WALK_DELAY_JITTER_MS;
        std::string work_dir;
        std::string log_path;
        std::string resource_workspace;
        std::string resource_image_path;
        std::string public_address;
        std::string current_group_id_hex;
        std::string placement_anchor_node_name;
        std::string last_placement_mode;
        std::string last_placement_group_id_hex;
        std::string last_placement_parent_group_id_hex;
        std::string last_placement_manager_node_id_hex;
        std::string last_placement_note;
        std::string last_selected_offer_type;
        std::string last_selected_offer_group_id_hex;
        std::string last_selected_offer_parent_group_id_hex;
        std::string last_trigger_node_name;
        std::string last_trigger_node_id_hex;
        std::uint64_t last_offer_count = 0;
        std::uint64_t last_existing_offer_count = 0;
        std::uint64_t last_child_offer_count = 0;
        std::uint64_t last_visited_group_count = 0;
        std::uint64_t detail_revision = 0;
        std::int64_t last_selected_offer_level = -1;
        std::int64_t last_transition_ms = 0;
        std::int64_t last_cover_ms = 0;
        std::string hidden_fake_session_tag;
        std::uint64_t hidden_fake_sequence = 0;
        std::size_t cover_peer_cursor = 0U;
        std::vector<std::string> hidden_fake_send_path_node_ids;
        std::vector<std::string> hidden_fake_return_path_node_ids;
        std::deque<ReceivedMessage> recent_messages;
        std::deque<std::string> recent_events;
        std::deque<RecentTransfer> recent_transfers;
        std::unordered_map<std::string, PeerStatusSnapshot> peer_statuses;
        std::unique_ptr<SimulatedReplicaStore> ads;
        SOCKET udp_socket = INVALID_SOCKET;
    };

    struct PlacementResult {
        bool placed = false;
        std::string mode;
        std::string group_id_hex;
        std::string parent_group_id_hex;
        std::string manager_node_id_hex;
        std::string note;
    };

    struct PlacementOffer {
        std::string offer_type;
        std::string target_group_id_hex;
        std::string parent_group_id_hex;
        std::string manager_node_id_hex;
        std::string label;
        std::uint8_t target_level = 0;
        std::uint32_t weight = 1;
    };

    DemoSimulator::ControllerConfig config;
    std::filesystem::path runtime_root;
    mutable std::mutex mutex;
    std::condition_variable cv;
    bool stop_requested = false;
    std::thread logic_thread;
    std::unordered_map<std::string, std::unique_ptr<SimulatedNode>> nodes_by_name;
    std::unordered_map<std::string, SimulatedNode*> nodes_by_id;
    std::unordered_map<std::string, SimulatedGroup> groups_by_id;
    std::unordered_map<std::string, JoinOffer> join_offers;
    std::deque<ControllerTrafficItem> traffic_history;
    std::uint16_t next_control_port = 9101;
    std::uint16_t next_udp_port = 12001;
    std::uint64_t sequence = 1;
    std::uint64_t group_sequence = 1;
    std::uint64_t auto_group_label_sequence = 1;
    bool winsock_ready = false;
    std::mt19937_64 rng{std::random_device{}()};

    explicit Impl(DemoSimulator::ControllerConfig cfg)
        : config(std::move(cfg)) {
        runtime_root = config.runtime_root.empty()
            ? std::filesystem::current_path() / "demo" / "runtime"
            : std::filesystem::path(config.runtime_root);
        std::filesystem::create_directories(runtime_root / "nodes");

        if (config.tick_interval_ms == 0U) {
            config.tick_interval_ms = kDefaultTickIntervalMs;
        }
        if (config.rng_seed != 0U) {
            rng.seed(config.rng_seed);
        }

        WSADATA wsa_data{};
        winsock_ready = (WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);

        logic_thread = std::thread([this]() { logic_loop(); });
    }

    ~Impl() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            stop_requested = true;
        }
        cv.notify_all();
        if (logic_thread.joinable()) {
            logic_thread.join();
        }
        for (auto& [name, node] : nodes_by_name) {
            if (node->udp_socket != INVALID_SOCKET) {
                closesocket(node->udp_socket);
                node->udp_socket = INVALID_SOCKET;
            }
        }
        if (winsock_ready) {
            WSACleanup();
        }
    }

    std::string handle_request_json(const std::string& request_json) {
        demo::JsonValue request;
        std::string error;
        if (!demo::parse(request_json, request, error) || !request.is_object()) {
            return demo::stringify(make_response({}, false, demo::JsonObject{}, error.empty() ? "Invalid request JSON" : error));
        }

        const demo::JsonObject& object = request.as_object();
        const std::string request_id =
            object.contains("id") && object.at("id").is_string() ? object.at("id").as_string() : std::string{};
        const std::string command =
            object.contains("cmd") && object.at("cmd").is_string() ? object.at("cmd").as_string() : std::string{};
        if (command.empty()) {
            return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing cmd"));
        }

        const demo::JsonObject empty_args;
        const demo::JsonObject& args =
            object.contains("args") && object.at("args").is_object() ? object.at("args").as_object() : empty_args;
        const std::string target_node =
            object.contains("node") && object.at("node").is_string() ? object.at("node").as_string() : std::string{};

        try {
            std::lock_guard<std::mutex> lock(mutex);
            maintain_locked(now_ms());

            if (command == "controller_snapshot") {
                return demo::stringify(make_response(request_id, true, controller_snapshot_json_locked()));
            }
            if (command == "controller_summary") {
                return demo::stringify(make_response(request_id, true, controller_summary_json_locked()));
            }
            if (command == "ensure_node") {
                std::string name;
                if (!read_string_arg(args, "name", name) && target_node.empty()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing node name"));
                }
                SimulatedNode& node = ensure_node_locked(target_node.empty() ? name : target_node, args);
                if ((node.bypass_timers || config.bypass_timers) &&
                    node.active && node.auto_group_enabled &&
                    node.current_group_id_hex.empty()) {
                    auto_place_node_locked(node);
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(node)));
            }
            if (command == "reset_all") {
                nodes_by_id.clear();
                nodes_by_name.clear();
                groups_by_id.clear();
                join_offers.clear();
                traffic_history.clear();
                return demo::stringify(make_response(request_id, true, demo::JsonObject{{"status", "reset"}}));
            }
            if (command == "set_runtime_options") {
                bool enabled = false;
                bool bypass_timers_changed = false;
                if (read_bool_arg(args, "bypass_timers", enabled)) {
                    config.bypass_timers = enabled;
                    bypass_timers_changed = true;
                }
                if (read_bool_arg(args, "offline_dht", enabled)) {
                    config.offline_dht = enabled;
                }
                if (read_bool_arg(args, "encrypt_demo_traffic", enabled)) {
                    config.encrypt_demo_traffic = enabled;
                }
                // Update all existing nodes' bypass_timers to match the global setting
                if (bypass_timers_changed) {
                    for (auto& [name, node_ptr] : nodes_by_name) {
                        node_ptr->bypass_timers = config.bypass_timers;
                        if (config.bypass_timers &&
                            node_ptr->active &&
                            node_ptr->auto_group_enabled &&
                            node_ptr->current_group_id_hex.empty()) {
                            auto_place_node_locked(*node_ptr);
                        }
                    }
                }
                maintain_locked(now_ms());
                return demo::stringify(make_response(request_id, true, controller_snapshot_json_locked()));
            }
            if (command == "create_group") {
                std::vector<std::string> node_names = read_string_array_arg(args, "node_names");
                if (node_names.empty()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing node_names"));
                }
                std::string label;
                read_string_arg(args, "label", label);
                std::string parent_group_id;
                read_string_arg(args, "parent_group_id", parent_group_id);
                std::string relation;
                read_string_arg(args, "relation", relation);
                SimulatedGroup& group = create_group_locked(node_names, label, parent_group_id, relation);
                return demo::stringify(make_response(request_id, true, build_group_json_locked(group)));
            }

            SimulatedNode* node = find_node_by_name_locked(target_node);
            if (!node) {
                return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Unknown node"));
            }

            if (command == "snapshot") {
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "create_network") {
                node->active = true;
                node->pending_recovery_note = false;
                if (groups_by_id.empty()) {
                    PlacementResult placement;
                    create_root_group_for_node_locked(*node, placement);
                } else if (node->current_group_id_hex.empty()) {
                    node->mode = "standby";
                    node->last_transition_ms = now_ms();
                    auto_place_node_locked(*node);
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "issue_join_offer") {
                std::string invitee_hash;
                if (!read_string_arg(args, "invitee_public_bundle_hash", invitee_hash)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing invitee_public_bundle_hash"));
                }
                const auto group_it = groups_by_id.find(node->current_group_id_hex);
                if (group_it == groups_by_id.end()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Node is not attached to a group"));
                }
                const JoinOffer offer = issue_join_offer_locked(*node, group_it->second, invitee_hash);
                return demo::stringify(make_response(request_id, true, join_offer_json(offer)));
            }
            if (command == "join_with_offer") {
                const auto result = join_with_offer_locked(*node, args);
                if (!result.first) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, result.second));
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "send_message") {
                std::string peer_id;
                std::string message;
                if (!read_string_arg(args, "peer_id", peer_id) || !read_string_arg(args, "message", message)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing peer_id or message"));
                }
                if (!send_message_locked(*node, peer_id, message)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Failed to send message"));
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "set_cover_traffic") {
                bool enabled = true;
                read_bool_arg(args, "enabled", enabled);
                node->cover_traffic_enabled = enabled;
                record_event_locked(*node, std::string("cover traffic ") + (enabled ? "enabled" : "disabled"));
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "enable_hidden_mode") {
                node->hidden_mode_enabled = true;
                std::string hidden_error;
                if (!plan_hidden_fake_traffic_paths_locked(*node, true, &hidden_error)) {
                    node->hidden_mode_enabled = false;
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, hidden_error));
                }
                record_event_locked(
                    *node,
                    "hidden mode enabled send_hops=" +
                        std::to_string(node->hidden_fake_send_path_node_ids.size()) +
                        " return_hops=" +
                        std::to_string(node->hidden_fake_return_path_node_ids.size()));
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "ads_info") {
                return demo::stringify(make_response(request_id, true, node->ads->info_json()));
            }
            if (command == "ads_read") {
                return demo::stringify(make_response(request_id, true, demo::JsonObject{{"data", node->ads->read()}}));
            }
            if (command == "ads_write") {
                std::string data;
                if (!read_string_arg(args, "data", data)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing data"));
                }
                if (!node->ads->write(data)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Failed to write ADS data"));
                }
                record_event_locked(*node, "ads write replicated to " + std::to_string(5) + " hosts");
                return demo::stringify(make_response(request_id, true, node->ads->info_json()));
            }
            if (command == "ads_clear") {
                if (!node->ads->clear()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Failed to clear ADS data"));
                }
                record_event_locked(*node, "ads store cleared");
                return demo::stringify(make_response(request_id, true, node->ads->info_json()));
            }
            if (command == "ads_recover") {
                if (!node->ads->recover()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Failed to recover ADS data"));
                }
                record_event_locked(*node, "ads recovery completed");
                return demo::stringify(make_response(request_id, true, node->ads->info_json()));
            }
            if (command == "ads_corrupt") {
                if (!node->ads->corrupt_first_replica()) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Failed to corrupt ADS replica"));
                }
                record_event_locked(*node, "ads replica intentionally corrupted");
                return demo::stringify(make_response(request_id, true, node->ads->info_json()));
            }
            if (command == "hidden_descriptor") {
                return demo::stringify(make_response(request_id, true, demo::JsonObject{
                    {"descriptor", build_hidden_descriptor_locked(*node)}
                }));
            }
            if (command == "hidden_cover_sample") {
                return demo::stringify(make_response(request_id, true, demo::JsonObject{
                    {"sample_hex", build_hidden_cover_sample_locked(*node, now_ms())}
                }));
            }
            if (command == "hidden_circuit_trace" || command == "circuit_self_test") {
                node->hidden_mode_enabled = true;
                demo::JsonObject report;
                std::string error;
                const bool ok = build_hidden_circuit_trace_locked(*node, report, error);
                record_event_locked(
                    *node,
                    ok ? "hidden circuit trace established intro and rendezvous paths"
                       : "hidden circuit trace needs more peers");
                return demo::stringify(make_response(
                    request_id,
                    ok,
                    std::move(report),
                    ok ? std::string{} : error));
            }
            if (command == "inject_status") {
                std::string value;
                if (!read_string_arg(args, "status", value)) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Missing status"));
                }
                bool parsed = false;
                const protocol::PeerStatus status = parse_status_string(value, &parsed);
                if (!parsed) {
                    return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Unsupported status"));
                }
                if (status == protocol::PeerStatus::ONLINE) {
                    node->status_override.reset();
                    record_event_locked(*node, "status injection cleared");
                } else {
                    node->status_override = status;
                    record_event_locked(*node, "status injected: " + status_to_string(status));
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "set_bypass_timers") {
                bool enabled = false;
                read_bool_arg(args, "enabled", enabled);
                node->bypass_timers = enabled;
                record_event_locked(*node, std::string("timer bypass ") + (enabled ? "enabled" : "disabled"));
                if (enabled && node->active && node->auto_group_enabled && node->current_group_id_hex.empty()) {
                    auto_place_node_locked(*node);
                }
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "set_dht_bypass") {
                bool enabled = false;
                read_bool_arg(args, "enabled", enabled);
                node->dht_bypass = enabled;
                record_event_locked(*node, std::string("dht bypass ") + (enabled ? "enabled" : "disabled"));
                return demo::stringify(make_response(request_id, true, build_node_snapshot_json_locked(*node)));
            }
            if (command == "shutdown") {
                node->active = false;
                node->status_override.reset();
                node->last_transition_ms = now_ms();
                record_event_locked(*node, "node stopped");
                return demo::stringify(make_response(request_id, true, demo::JsonObject{{"status", "shutting_down"}}));
            }

            return demo::stringify(make_response(request_id, false, demo::JsonObject{}, "Unknown command"));
        } catch (const std::exception& ex) {
            return demo::stringify(make_response(request_id, false, demo::JsonObject{}, ex.what()));
        }
    }

    std::string controller_snapshot_json() const {
        std::lock_guard<std::mutex> lock(mutex);
        const_cast<Impl*>(this)->maintain_locked(now_ms());
        return demo::stringify(controller_snapshot_json_locked());
    }

private:
    void logic_loop() {
        std::unique_lock<std::mutex> lock(mutex);
        while (!stop_requested) {
            cv.wait_for(lock, std::chrono::milliseconds(config.tick_interval_ms));
            if (stop_requested) {
                break;
            }
            maintain_locked(now_ms());
        }
    }

    static std::string trim_or_default(const std::string& value, const std::string& fallback) {
        return value.empty() ? fallback : value;
    }

    std::string make_node_log_line(const std::string& message) const {
        return "[" + timestamp_text() + "] " + message + "\n";
    }

    void append_log_line(const SimulatedNode& node, const std::string& message) const {
        if (node.log_path.empty()) {
            return;
        }
        std::ofstream out(node.log_path, std::ios::binary | std::ios::app);
        if (!out) {
            return;
        }
        out << make_node_log_line(message);
    }

    void touch_node_detail_locked(SimulatedNode& node) {
        ++node.detail_revision;
    }

    void record_controller_traffic_locked(const std::string& kind,
                                          const SimulatedNode& sender,
                                          const SimulatedNode& receiver,
                                          const std::string& payload,
                                          std::int64_t recorded_at_ms) {
        push_limited(
            traffic_history,
            ControllerTrafficItem{
                kind,
                sender.node_name,
                receiver.node_name,
                group_label_for_locked(sender.current_group_id_hex),
                payload,
                recorded_at_ms,
            },
            kTrafficHistoryLimit);
    }

    void record_event_locked(SimulatedNode& node, const std::string& message) {
        push_limited(node.recent_events, "[" + timestamp_text() + "] " + message, kRecentEventsLimit);
        touch_node_detail_locked(node);
        append_log_line(node, message);
    }

    void record_transfer_locked(SimulatedNode& sender,
                                const SimulatedNode& receiver,
                                const std::string& payload,
                                std::int64_t sent_at_ms) {
        push_limited(
            sender.recent_transfers,
            RecentTransfer{
                transfer_kind_from_payload(payload),
                receiver.node_name,
                payload,
                sent_at_ms,
            },
            kRecentTransfersLimit);
        touch_node_detail_locked(sender);
    }

    const SimulatedNode* find_node_by_bundle_hash_locked(const std::string& bundle_hash) const {
        for (const auto& [name, node] : nodes_by_name) {
            if (node->public_bundle_hash == bundle_hash) {
                return node.get();
            }
        }
        return nullptr;
    }

    bool ensure_node_socket_locked(SimulatedNode& node) {
        if (!winsock_ready) {
            return false;
        }
        if (node.udp_socket != INVALID_SOCKET) {
            return true;
        }

        SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) {
            return false;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(node.local_udp_port);
        inet_pton(AF_INET, config.host.c_str(), &addr.sin_addr);

        const int enable = 1;
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&enable), sizeof(enable));
        if (bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
            closesocket(sock);
            return false;
        }

        node.udp_socket = sock;
        return true;
    }

    bool emit_udp_datagram_locked(SimulatedNode& sender,
                                  const SimulatedNode& receiver,
                                  const std::string& payload) {
        if (!sender.active || !receiver.active) {
            return false;
        }
        if (!ensure_node_socket_locked(sender)) {
            return false;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(receiver.local_udp_port);
        inet_pton(AF_INET, config.host.c_str(), &addr.sin_addr);

        std::string wire_payload;
        if (config.encrypt_demo_traffic) {
            if (!seal_demo_wire_payload(payload, wire_payload)) {
                return false;
            }
        } else {
            wire_payload = payload;
        }

        const int sent = sendto(
            sender.udp_socket,
            wire_payload.data(),
            static_cast<int>(wire_payload.size()),
            0,
            reinterpret_cast<const sockaddr*>(&addr),
            sizeof(addr));
        if (sent == static_cast<int>(wire_payload.size())) {
            const std::int64_t sent_at_ms = now_ms();
            record_transfer_locked(sender, receiver, payload, sent_at_ms);
            record_controller_traffic_locked(
                transfer_kind_from_payload(payload),
                sender,
                receiver,
                payload,
                sent_at_ms);
            return true;
        }
        return false;
    }

    std::size_t active_member_count_locked(const SimulatedGroup& group) const {
        std::size_t count = 0U;
        for (const std::string& member_id_hex : group.member_node_ids) {
            const SimulatedNode* member = find_node_by_id_locked(member_id_hex);
            if (member && member->active) {
                ++count;
            }
        }
        return count;
    }

    bool group_has_active_members_locked(const SimulatedGroup& group) const {
        return active_member_count_locked(group) > 0U;
    }

    SimulatedNode* select_parent_manager_locked(const SimulatedGroup& parent_group) {
        for (const std::string& member_id_hex : parent_group.member_node_ids) {
            if (member_id_hex == parent_group.head_node_id_hex) {
                continue;
            }
            SimulatedNode* candidate = const_cast<SimulatedNode*>(find_node_by_id_locked(member_id_hex));
            if (candidate && candidate->active) {
                return candidate;
            }
        }
        return nullptr;
    }

    std::vector<std::string> active_child_group_ids_locked(const SimulatedGroup& group) const {
        std::vector<std::string> active_children;
        active_children.reserve(group.child_group_ids.size());
        for (const std::string& child_group_id_hex : group.child_group_ids) {
            const auto it = groups_by_id.find(child_group_id_hex);
            if (it != groups_by_id.end() && group_has_active_members_locked(it->second)) {
                active_children.push_back(child_group_id_hex);
            }
        }
        return active_children;
    }

    void update_node_placement_locked(SimulatedNode& node, const PlacementResult& placement) {
        node.last_placement_mode = placement.mode;
        node.last_placement_group_id_hex = placement.group_id_hex;
        node.last_placement_parent_group_id_hex = placement.parent_group_id_hex;
        node.last_placement_manager_node_id_hex = placement.manager_node_id_hex;
        node.last_placement_note = placement.note;
        if (!placement.placed) {
            node.last_selected_offer_type.clear();
            node.last_selected_offer_group_id_hex.clear();
            node.last_selected_offer_parent_group_id_hex.clear();
            node.last_selected_offer_level = -1;
        }
        touch_node_detail_locked(node);
    }

    SimulatedNode* find_node_by_name_locked(const std::string& raw_name) {
        if (raw_name.empty()) {
            return nullptr;
        }
        const std::string name = sanitize_name(raw_name);
        const auto it = nodes_by_name.find(name);
        return it == nodes_by_name.end() ? nullptr : it->second.get();
    }

    const SimulatedNode* find_node_by_id_locked(const std::string& node_id_hex) const {
        const auto it = nodes_by_id.find(node_id_hex);
        return it == nodes_by_id.end() ? nullptr : it->second;
    }

    std::string default_work_dir_for(const std::string& node_name) const {
        return (runtime_root / "nodes" / node_name).string();
    }

    SimulatedNode& ensure_node_locked(const std::string& raw_name, const demo::JsonObject& args) {
        const std::string node_name = sanitize_name(raw_name);
        auto it = nodes_by_name.find(node_name);
        if (it != nodes_by_name.end()) {
            SimulatedNode& existing = *it->second;
            bool enabled = existing.auto_group_enabled;
            if (read_bool_arg(args, "auto_group_enabled", enabled)) {
                existing.auto_group_enabled = enabled;
            }
            std::string anchor_name;
            if (read_string_arg(args, "anchor_node", anchor_name)) {
                existing.placement_anchor_node_name = sanitize_name(anchor_name);
            }
            if (!existing.active) {
                existing.active = true;
                existing.pending_recovery_note = true;
                existing.last_transition_ms = now_ms();
                record_event_locked(existing, "node resumed");
            }

            enabled = false;
            if (read_bool_arg(args, "cover_traffic_enabled", enabled)) {
                existing.cover_traffic_enabled = enabled;
            }
            if (read_bool_arg(args, "hidden_mode", enabled)) {
                existing.hidden_mode_enabled = enabled;
            }
            if (read_bool_arg(args, "dht_bypass", enabled)) {
                existing.dht_bypass = enabled;
            }
            if (read_bool_arg(args, "bypass_timers", enabled)) {
                existing.bypass_timers = enabled;
            }
            if (existing.active && existing.current_group_id_hex.empty() && existing.auto_group_enabled) {
                existing.mode = "standby";
            }
            ensure_node_socket_locked(existing);
            return existing;
        }

        auto node = std::make_unique<SimulatedNode>();
        node->node_name = node_name;
        node->work_dir = default_work_dir_for(node_name);
        node->resource_workspace = (std::filesystem::path(node->work_dir) / "resources").string();
        node->log_path = (std::filesystem::path(node->work_dir) / (node_name + ".log")).string();

        std::string text;
        if (read_string_arg(args, "work_dir", text)) {
            node->work_dir = text;
            node->resource_workspace = (std::filesystem::path(node->work_dir) / "resources").string();
        }
        if (read_string_arg(args, "log_file", text)) {
            node->log_path = text;
        }
        if (read_string_arg(args, "resource_image_path", text) || read_string_arg(args, "resource_image", text)) {
            node->resource_image_path = text;
        }

        std::filesystem::create_directories(node->work_dir);
        std::filesystem::create_directories(node->resource_workspace);
        std::filesystem::create_directories(std::filesystem::path(node->work_dir) / "ads-hosts");

        std::int64_t numeric = 0;
        if (read_int_arg(args, "control_port", numeric) && numeric > 0 && numeric <= 65535) {
            node->control_port = static_cast<std::uint16_t>(numeric);
        } else {
            node->control_port = next_control_port++;
        }

        node->local_udp_port = next_udp_port++;
        node->public_bundle = "SIM_PUBLIC_BUNDLE|" + node_name + "|" + random_hex(24U);
        node->public_bundle_hash = make_token(node->public_bundle);
        node->node_id_hex = node->public_bundle_hash;
        node->dht_id_hex = make_token(node->node_id_hex + "|dht");
        node->public_address = config.host + ":" + std::to_string(node->local_udp_port);
        node->last_transition_ms = now_ms();
        node->last_cover_ms = node->last_transition_ms;

        if (read_string_arg(args, "anchor_node", text)) {
            node->placement_anchor_node_name = sanitize_name(text);
        }

        bool enabled = false;
        if (read_bool_arg(args, "auto_group_enabled", enabled)) {
            node->auto_group_enabled = enabled;
        }
        if (read_bool_arg(args, "cover_traffic_enabled", enabled)) {
            node->cover_traffic_enabled = enabled;
        }
        if (read_bool_arg(args, "hidden_mode", enabled)) {
            node->hidden_mode_enabled = enabled;
        }
        node->dht_bypass = config.offline_dht;
        if (read_bool_arg(args, "dht_bypass", enabled)) {
            node->dht_bypass = enabled;
        }
        node->bypass_timers = config.bypass_timers;
        if (read_bool_arg(args, "bypass_timers", enabled)) {
            node->bypass_timers = enabled;
        }

        if (read_int_arg(args, "random_walk_max_hops", numeric) && numeric > 0 && numeric <= 255) {
            node->random_walk_max_hops = static_cast<std::uint8_t>(numeric);
        }
        if (read_int_arg(args, "random_walk_delay_jitter_ms", numeric) && numeric > 0) {
            node->random_walk_delay_jitter_ms = static_cast<std::uint32_t>(numeric);
        }
        if (node->auto_group_enabled) {
            node->mode = "standby";
        }

        node->ads = std::make_unique<SimulatedReplicaStore>(node->work_dir, node_name);
        ensure_node_socket_locked(*node);
        append_log_line(*node, "node initialized");

        SimulatedNode& ref = *node;
        nodes_by_id[ref.node_id_hex] = &ref;
        nodes_by_name.emplace(node_name, std::move(node));
        return ref;
    }

    void remove_node_from_group_locked(const std::string& node_id_hex, const std::string& group_id_hex) {
        auto group_it = groups_by_id.find(group_id_hex);
        if (group_it == groups_by_id.end()) {
            return;
        }

        auto& members = group_it->second.member_node_ids;
        members.erase(std::remove(members.begin(), members.end(), node_id_hex), members.end());
        if (group_it->second.head_node_id_hex == node_id_hex) {
            group_it->second.head_node_id_hex = members.empty() ? std::string{} : members.front();
        }

        if (members.empty()) {
            const std::string parent_group_id = group_it->second.parent_group_id_hex;
            if (!parent_group_id.empty()) {
                auto parent_it = groups_by_id.find(parent_group_id);
                if (parent_it != groups_by_id.end()) {
                    auto& children = parent_it->second.child_group_ids;
                    children.erase(std::remove(children.begin(), children.end(), group_id_hex), children.end());
                }
            }
            groups_by_id.erase(group_it);
        }
    }

    SimulatedGroup& create_group_locked(const std::vector<std::string>& raw_node_names,
                                        const std::string& requested_label,
                                        const std::string& parent_group_id_hex,
                                        const std::string& requested_relation,
                                        const std::string& parent_manager_node_id_hex = {}) {
        const std::string label = requested_label.empty() ? "Group" : requested_label;
        const std::string relation = requested_relation.empty() ? "actual" : requested_relation;

        std::vector<SimulatedNode*> members;
        members.reserve(raw_node_names.size());
        for (const std::string& raw_name : raw_node_names) {
            demo::JsonObject empty_args;
            SimulatedNode& node = ensure_node_locked(raw_name, empty_args);
            members.push_back(&node);
        }

        const std::string group_id_hex = make_token(label + "|" + std::to_string(group_sequence++) + "|" + random_hex(6U));
        SimulatedGroup group;
        group.id_hex = group_id_hex;
        group.label = label;
        group.relation = relation;
        group.parent_group_id_hex = parent_group_id_hex;
        group.parent_manager_node_id_hex = parent_manager_node_id_hex;
        group.level = parent_group_id_hex.empty() ? 0U : 1U;
        group.epoch = 1U;
        group.creation_index = group_sequence;

        for (SimulatedNode* member : members) {
            if (!member->current_group_id_hex.empty()) {
                remove_node_from_group_locked(member->node_id_hex, member->current_group_id_hex);
            }
            member->current_group_id_hex = group_id_hex;
            member->active = true;
            group.member_node_ids.push_back(member->node_id_hex);
        }

        if (!group.member_node_ids.empty()) {
            group.head_node_id_hex = group.member_node_ids.front();
        }

        groups_by_id[group.id_hex] = std::move(group);
        SimulatedGroup& stored = groups_by_id[group_id_hex];

        if (!stored.parent_group_id_hex.empty()) {
            auto parent_it = groups_by_id.find(stored.parent_group_id_hex);
            if (parent_it != groups_by_id.end()) {
                parent_it->second.child_group_ids.push_back(stored.id_hex);
                stored.level = static_cast<std::uint8_t>(parent_it->second.level + 1U);
            }
        }

        for (SimulatedNode* member : members) {
            record_event_locked(*member, "attached to " + stored.label + " group=" + short_hex(stored.id_hex, 16U));
        }

        return stored;
    }

    JoinOffer issue_join_offer_locked(const SimulatedNode& inviter,
                                      const SimulatedGroup& group,
                                      const std::string& invitee_hash) {
        JoinOffer offer;
        offer.inviter_node_id_hex = inviter.node_id_hex;
        offer.inviter_name = inviter.node_name;
        offer.invitee_public_bundle_hash = invitee_hash;
        offer.group_id_hex = group.id_hex;
        offer.created_at_ms = now_ms();
        offer.expires_at_ms = offer.created_at_ms + 60000;
        offer.contact_ip = config.host;
        offer.contact_port = inviter.local_udp_port;
        offer.contact_public_key = inviter.public_bundle;
        offer.contact_public_bundle_hash = inviter.public_bundle_hash;
        offer.token_hex = make_token(inviter.node_id_hex + "|" + invitee_hash + "|" + std::to_string(sequence++));
        offer.inviter_signature_hex = make_token(offer.token_hex + "|" + inviter.public_bundle_hash).substr(0U, 64U);
        join_offers[offer.token_hex] = offer;
        if (const SimulatedNode* invitee = find_node_by_bundle_hash_locked(invitee_hash)) {
            emit_udp_datagram_locked(
                *const_cast<SimulatedNode*>(&inviter),
                *invitee,
                "INVITE|" + offer.token_hex + "|" + group.id_hex);
        }
        return offer;
    }

    std::pair<bool, std::string> join_with_offer_locked(SimulatedNode& node, const demo::JsonObject& args) {
        std::string token_hex;
        std::string inviter_id_hex;
        std::string invitee_hash;
        if (!read_string_arg(args, "token_hex", token_hex) ||
            !read_string_arg(args, "inviter_id", inviter_id_hex)) {
            return {false, "Incomplete join offer"};
        }

        invitee_hash = node.public_bundle_hash;
        const auto offer_it = join_offers.find(token_hex);
        if (offer_it == join_offers.end()) {
            return {false, "Unknown join offer"};
        }
        const JoinOffer& offer = offer_it->second;
        if (offer.inviter_node_id_hex != inviter_id_hex) {
            return {false, "Join offer inviter mismatch"};
        }
        if (offer.invitee_public_bundle_hash != invitee_hash) {
            return {false, "Join offer was issued for a different node"};
        }
        if (offer.expires_at_ms < now_ms()) {
            return {false, "Join offer expired"};
        }

        auto group_it = groups_by_id.find(offer.group_id_hex);
        if (group_it == groups_by_id.end()) {
            return {false, "Target group no longer exists"};
        }
        if (const SimulatedNode* inviter = find_node_by_id_locked(offer.inviter_node_id_hex)) {
            emit_udp_datagram_locked(
                node,
                *inviter,
                "JOIN_REQUEST|" + token_hex + "|" + node.node_id_hex);
        }
        if (group_it->second.member_node_ids.size() >= protocol::MAX_GROUP_SIZE) {
            if (const SimulatedNode* inviter = find_node_by_id_locked(offer.inviter_node_id_hex)) {
                record_event_locked(*const_cast<SimulatedNode*>(inviter), "group-full when " + node.node_name + " attempted to join");
            }
            return {false, "Target group is full"};
        }

        if (!node.current_group_id_hex.empty()) {
            remove_node_from_group_locked(node.node_id_hex, node.current_group_id_hex);
        }

        node.mode = "join";
        node.active = true;
        node.pending_recovery_note = true;
        node.current_group_id_hex = group_it->second.id_hex;
        node.last_transition_ms = now_ms();
        group_it->second.member_node_ids.push_back(node.node_id_hex);
        group_it->second.epoch += 1U;
        update_node_placement_locked(node, PlacementResult{
            true,
            "manual_join",
            group_it->second.id_hex,
            group_it->second.parent_group_id_hex,
            group_it->second.parent_manager_node_id_hex,
            "manual invitation join"
        });

        if (const SimulatedNode* inviter = find_node_by_id_locked(offer.inviter_node_id_hex)) {
            emit_udp_datagram_locked(
                *const_cast<SimulatedNode*>(inviter),
                node,
                "JOIN_ACCEPT|" + group_it->second.id_hex + "|" + std::to_string(group_it->second.epoch));
            record_event_locked(*const_cast<SimulatedNode*>(inviter), node.node_name + " joined group");
        }
        record_event_locked(node, "joined group " + short_hex(group_it->second.id_hex, 16U));
        return {true, {}};
    }

    std::string next_auto_group_label_locked() {
        std::ostringstream label;
        label << "Auto Group " << std::setw(2) << std::setfill('0') << auto_group_label_sequence++;
        return label.str();
    }

    bool attach_node_to_existing_group_locked(SimulatedNode& node,
                                              SimulatedGroup& group,
                                              PlacementResult& placement) {
        if (group.member_node_ids.size() >= protocol::MAX_GROUP_SIZE) {
            return false;
        }

        if (!node.current_group_id_hex.empty()) {
            remove_node_from_group_locked(node.node_id_hex, node.current_group_id_hex);
        }

        SimulatedNode* inviter = nullptr;
        if (!group.head_node_id_hex.empty()) {
            inviter = const_cast<SimulatedNode*>(find_node_by_id_locked(group.head_node_id_hex));
        }
        if (!inviter) {
            for (const std::string& member_id_hex : group.member_node_ids) {
                inviter = const_cast<SimulatedNode*>(find_node_by_id_locked(member_id_hex));
                if (inviter && inviter->active) {
                    break;
                }
            }
        }

        node.current_group_id_hex = group.id_hex;
        node.active = true;
        node.pending_recovery_note = true;
        node.last_transition_ms = now_ms();
        node.mode = "join";

        group.member_node_ids.push_back(node.node_id_hex);
        group.epoch += 1U;
        if (group.head_node_id_hex.empty()) {
            group.head_node_id_hex = node.node_id_hex;
        }

        if (inviter) {
            emit_udp_datagram_locked(node, *inviter, "JOIN_REQUEST|auto|" + node.node_id_hex);
            emit_udp_datagram_locked(*inviter, node, "JOIN_ACCEPT|" + group.id_hex + "|" + std::to_string(group.epoch));
            record_event_locked(*inviter, "placed " + node.node_name + " into " + group.label);
        }

        placement.placed = true;
        placement.mode = "same_group";
        placement.group_id_hex = group.id_hex;
        placement.parent_group_id_hex = group.parent_group_id_hex;
        placement.manager_node_id_hex = group.parent_manager_node_id_hex;
        placement.note = "joined existing group " + group.label;
        update_node_placement_locked(node, placement);
        record_event_locked(node, "placed into " + group.label + " group=" + short_hex(group.id_hex, 16U));
        return true;
    }

    bool create_child_group_for_node_locked(SimulatedNode& node,
                                            SimulatedGroup& parent_group,
                                            PlacementResult& placement) {
        if (parent_group.child_group_ids.size() >= protocol::MAX_CHILD_GROUPS_PER_PARENT) {
            return false;
        }

        SimulatedNode* manager = select_parent_manager_locked(parent_group);
        if (!manager) {
            placement.note = "parent group " + parent_group.label + " has no eligible non-head manager";
            return false;
        }

        SimulatedGroup& created = create_group_locked(
            {node.node_name},
            next_auto_group_label_locked(),
            parent_group.id_hex,
            "auto-child",
            manager->node_id_hex);

        node.pending_recovery_note = true;
        node.mode = "create";
        placement.placed = true;
        placement.mode = "created_child_group";
        placement.group_id_hex = created.id_hex;
        placement.parent_group_id_hex = parent_group.id_hex;
        placement.manager_node_id_hex = manager->node_id_hex;
        placement.note = "created child group under " + parent_group.label;
        update_node_placement_locked(node, placement);

        emit_udp_datagram_locked(*manager, node, "CHILD_GROUP_CREATE|" + created.id_hex + "|" + parent_group.id_hex);
        record_event_locked(*manager, "managing child group " + created.label + " for " + node.node_name);
        record_event_locked(node, "created child group " + created.label + " under " + parent_group.label);
        return true;
    }

    void create_root_group_for_node_locked(SimulatedNode& node, PlacementResult& placement) {
        SimulatedGroup& created = create_group_locked({node.node_name}, "Primary Group", {}, "actual");
        node.pending_recovery_note = false;
        node.mode = "create";
        placement.placed = true;
        placement.mode = "created_root";
        placement.group_id_hex = created.id_hex;
        placement.parent_group_id_hex.clear();
        placement.manager_node_id_hex.clear();
        placement.note = "created root group";
        update_node_placement_locked(node, placement);
        record_event_locked(node, "created network group=" + short_hex(created.id_hex, 16U));
    }

    SimulatedNode* select_live_trigger_locked(const SimulatedNode& joining_node) {
        if (!joining_node.placement_anchor_node_name.empty()) {
            SimulatedNode* anchor = find_node_by_name_locked(joining_node.placement_anchor_node_name);
            if (anchor && anchor->active && !anchor->current_group_id_hex.empty()) {
                return anchor;
            }
        }

        std::vector<SimulatedNode*> live_nodes;
        live_nodes.reserve(nodes_by_name.size());
        for (auto& [name, node_ptr] : nodes_by_name) {
            SimulatedNode* candidate = node_ptr.get();
            if (!candidate->active || candidate->node_id_hex == joining_node.node_id_hex) {
                continue;
            }
            if (candidate->current_group_id_hex.empty()) {
                continue;
            }
            live_nodes.push_back(candidate);
        }
        if (live_nodes.empty()) {
            return nullptr;
        }

        std::uniform_int_distribution<std::size_t> dist(0U, live_nodes.size() - 1U);
        return live_nodes[dist(rng)];
    }

    void collect_branch_offer_locked(SimulatedNode& node,
                                     const SimulatedGroup& branch,
                                     std::vector<PlacementOffer>& offers) {
        if (!group_has_active_members_locked(branch) || offers.size() >= kPlacementDiscoveryOfferLimit) {
            return;
        }

        SimulatedNode* branch_head = const_cast<SimulatedNode*>(find_node_by_id_locked(branch.head_node_id_hex));
        if (branch_head) {
            emit_udp_datagram_locked(node, *branch_head, "SLOT_QUERY|" + node.node_id_hex + "|" + branch.id_hex);
        }

        if (branch.member_node_ids.size() < protocol::MAX_GROUP_SIZE &&
            offers.size() < kPlacementDiscoveryOfferLimit) {
            offers.push_back(PlacementOffer{
                "existing_group",
                branch.id_hex,
                branch.parent_group_id_hex,
                branch.parent_manager_node_id_hex,
                branch.label,
                branch.level,
                1U,
            });
        }

        if (branch.child_group_ids.size() < protocol::MAX_CHILD_GROUPS_PER_PARENT &&
            offers.size() < kPlacementDiscoveryOfferLimit) {
            if (SimulatedNode* manager = select_parent_manager_locked(branch)) {
                offers.push_back(PlacementOffer{
                    "create_child_group",
                    {},
                    branch.id_hex,
                    manager->node_id_hex,
                    branch.label,
                    static_cast<std::uint8_t>(branch.level + 1U),
                    1U,
                });
            }
        }
    }

    std::vector<std::string> adjacent_live_group_ids_locked(const SimulatedGroup& group) {
        std::vector<std::string> adjacent;
        adjacent.reserve(1U + group.child_group_ids.size() + protocol::MAX_CHILD_GROUPS_PER_PARENT);

        if (!group.parent_group_id_hex.empty()) {
            const auto parent_it = groups_by_id.find(group.parent_group_id_hex);
            if (parent_it != groups_by_id.end() && group_has_active_members_locked(parent_it->second)) {
                std::vector<std::string> siblings = active_child_group_ids_locked(parent_it->second);
                std::shuffle(siblings.begin(), siblings.end(), rng);
                for (const std::string& sibling_group_id_hex : siblings) {
                    if (sibling_group_id_hex != group.id_hex) {
                        adjacent.push_back(sibling_group_id_hex);
                    }
                }
                adjacent.push_back(parent_it->second.id_hex);
            }
        }

        std::vector<std::string> child_group_ids = active_child_group_ids_locked(group);
        std::shuffle(child_group_ids.begin(), child_group_ids.end(), rng);
        adjacent.insert(adjacent.end(), child_group_ids.begin(), child_group_ids.end());
        return adjacent;
    }

    void discover_offers_from_trigger_locked(SimulatedNode& joining_node,
                                             const SimulatedNode& trigger_node,
                                             std::vector<PlacementOffer>& offers,
                                             std::size_t& visited_group_count) {
        visited_group_count = 0U;
        if (trigger_node.current_group_id_hex.empty()) {
            return;
        }

        std::vector<std::string> frontier{trigger_node.current_group_id_hex};
        std::unordered_set<std::string> frontier_set{trigger_node.current_group_id_hex};
        std::unordered_set<std::string> visited;

        while (!frontier.empty() &&
               visited.size() < kPlacementDiscoveryGroupLimit &&
               offers.size() < kPlacementDiscoveryOfferLimit) {
            std::uniform_int_distribution<std::size_t> dist(0U, frontier.size() - 1U);
            const std::size_t index = dist(rng);
            const std::string group_id_hex = frontier[index];
            frontier[index] = frontier.back();
            frontier.pop_back();
            frontier_set.erase(group_id_hex);

            if (!visited.emplace(group_id_hex).second) {
                continue;
            }

            const auto group_it = groups_by_id.find(group_id_hex);
            if (group_it == groups_by_id.end() || !group_has_active_members_locked(group_it->second)) {
                continue;
            }

            const std::size_t offer_count_before = offers.size();
            collect_branch_offer_locked(joining_node, group_it->second, offers);
            if (visited.size() == 1U && offers.size() > offer_count_before) {
                visited_group_count = visited.size();
                return;
            }

            std::vector<std::string> adjacent = adjacent_live_group_ids_locked(group_it->second);
            for (const std::string& adjacent_group_id_hex : adjacent) {
                if (visited.find(adjacent_group_id_hex) != visited.end() ||
                    frontier_set.find(adjacent_group_id_hex) != frontier_set.end()) {
                    continue;
                }
                frontier.push_back(adjacent_group_id_hex);
                frontier_set.insert(adjacent_group_id_hex);
            }
        }

        visited_group_count = visited.size();
    }

    void emit_offer_responses_locked(SimulatedNode& node, const std::vector<PlacementOffer>& offers) {
        for (const PlacementOffer& offer : offers) {
            std::string responder_id;
            if (offer.offer_type == "existing_group") {
                const auto group_it = groups_by_id.find(offer.target_group_id_hex);
                if (group_it == groups_by_id.end()) {
                    continue;
                }
                responder_id = group_it->second.head_node_id_hex;
            } else {
                responder_id = offer.manager_node_id_hex;
            }
            if (responder_id.empty()) {
                continue;
            }
            SimulatedNode* responder = const_cast<SimulatedNode*>(find_node_by_id_locked(responder_id));
            if (!responder) {
                continue;
            }
            const std::string payload = offer.offer_type == "existing_group"
                ? "SLOT_RESPONSE|existing_group|" + offer.target_group_id_hex
                : "SLOT_RESPONSE|create_child_group|" + offer.parent_group_id_hex;
            emit_udp_datagram_locked(*responder, node, payload);
        }
    }

    const PlacementOffer* select_offer_locked(const std::vector<PlacementOffer>& offers) {
        if (offers.empty()) {
            return nullptr;
        }

        std::vector<const PlacementOffer*> existing_group_offers;
        std::vector<const PlacementOffer*> child_group_offers;
        existing_group_offers.reserve(offers.size());
        child_group_offers.reserve(offers.size());
        for (const PlacementOffer& offer : offers) {
            if (offer.offer_type == "existing_group") {
                existing_group_offers.push_back(&offer);
            } else if (offer.offer_type == "create_child_group") {
                child_group_offers.push_back(&offer);
            }
        }

        const std::vector<const PlacementOffer*>& selected_pool =
            !existing_group_offers.empty() ? existing_group_offers : child_group_offers;
        if (selected_pool.empty()) {
            return nullptr;
        }

        std::uniform_int_distribution<std::size_t> dist(0U, selected_pool.size() - 1U);
        return selected_pool[dist(rng)];
    }

    bool commit_offer_locked(SimulatedNode& node,
                             const PlacementOffer& offer,
                             PlacementResult& placement) {
        node.last_selected_offer_type = offer.offer_type;
        node.last_selected_offer_group_id_hex = offer.target_group_id_hex;
        node.last_selected_offer_parent_group_id_hex = offer.parent_group_id_hex;
        node.last_selected_offer_level = offer.target_level;

        if (offer.offer_type == "existing_group") {
            auto group_it = groups_by_id.find(offer.target_group_id_hex);
            if (group_it == groups_by_id.end()) {
                return false;
            }
            return attach_node_to_existing_group_locked(node, group_it->second, placement);
        }

        auto parent_it = groups_by_id.find(offer.parent_group_id_hex);
        if (parent_it == groups_by_id.end()) {
            return false;
        }
        return create_child_group_for_node_locked(node, parent_it->second, placement);
    }

    void auto_place_node_locked(SimulatedNode& node) {
        if (!node.active || !node.auto_group_enabled || !node.current_group_id_hex.empty()) {
            return;
        }

        node.last_selected_offer_type.clear();
        node.last_selected_offer_group_id_hex.clear();
        node.last_selected_offer_parent_group_id_hex.clear();
        node.last_trigger_node_name.clear();
        node.last_trigger_node_id_hex.clear();
        node.last_offer_count = 0;
        node.last_existing_offer_count = 0;
        node.last_child_offer_count = 0;
        node.last_visited_group_count = 0;
        node.last_selected_offer_level = -1;

        PlacementResult placement;
        if (groups_by_id.empty()) {
            create_root_group_for_node_locked(node, placement);
            node.placement_anchor_node_name.clear();
            return;
        }

        bool has_active_groups = false;
        for (const auto& [group_id_hex, group] : groups_by_id) {
            if (group_has_active_members_locked(group)) {
                has_active_groups = true;
                break;
            }
        }
        if (!has_active_groups) {
            create_root_group_for_node_locked(node, placement);
            node.placement_anchor_node_name.clear();
            return;
        }

        SimulatedNode* trigger_node = select_live_trigger_locked(node);
        if (!trigger_node) {
            update_node_placement_locked(node, placement);
            node.mode = "standby";
            record_event_locked(node, "placement deferred: no active live trigger available");
            return;
        }

        node.last_trigger_node_name = trigger_node->node_name;
        node.last_trigger_node_id_hex = trigger_node->node_id_hex;

        std::vector<PlacementOffer> offers;
        std::size_t visited_group_count = 0U;
        discover_offers_from_trigger_locked(node, *trigger_node, offers, visited_group_count);
        node.last_offer_count = static_cast<std::uint64_t>(offers.size());
        node.last_visited_group_count = static_cast<std::uint64_t>(visited_group_count);
        for (const PlacementOffer& offer : offers) {
            if (offer.offer_type == "existing_group") {
                ++node.last_existing_offer_count;
            } else if (offer.offer_type == "create_child_group") {
                ++node.last_child_offer_count;
            }
        }
        emit_offer_responses_locked(node, offers);

        if (const PlacementOffer* selected_offer = select_offer_locked(offers)) {
            if (commit_offer_locked(node, *selected_offer, placement)) {
                node.placement_anchor_node_name.clear();
                return;
            }
        }

        update_node_placement_locked(node, placement);
        node.mode = "standby";
        record_event_locked(node, placement.note.empty() ? "placement deferred: no eligible branch accepted the node" : placement.note);
    }

    SimulatedNode* next_cover_target_locked(SimulatedNode& node) {
        std::vector<SimulatedNode*> active_peers;
        for (const std::string& peer_id_hex : expected_peers_locked(node)) {
            SimulatedNode* candidate = const_cast<SimulatedNode*>(find_node_by_id_locked(peer_id_hex));
            if (candidate && candidate->active) {
                active_peers.push_back(candidate);
            }
        }
        if (active_peers.empty()) {
            return nullptr;
        }
        const std::size_t index = node.cover_peer_cursor % active_peers.size();
        node.cover_peer_cursor = (index + 1U) % active_peers.size();
        return active_peers[index];
    }

    bool send_message_locked(SimulatedNode& sender, const std::string& peer_id_hex, const std::string& message) {
        if (!sender.active) {
            return false;
        }
        auto peer_it = nodes_by_id.find(peer_id_hex);
        if (peer_it == nodes_by_id.end()) {
            return false;
        }

        SimulatedNode& receiver = *peer_it->second;
        if (!receiver.active) {
            record_event_locked(sender, "message delivery deferred to offline peer " + receiver.node_name);
            return false;
        }

        const std::int64_t timestamp = now_ms();
        emit_udp_datagram_locked(sender, receiver, "DATA|" + sender.node_id_hex + "|" + receiver.node_id_hex + "|" + message);
        push_limited(receiver.recent_messages, ReceivedMessage{sender.node_id_hex, message, timestamp}, kRecentMessagesLimit);
        touch_node_detail_locked(receiver);
        record_event_locked(sender, "sent data to " + receiver.node_name + " bytes=" + std::to_string(message.size()));
        record_event_locked(receiver, "received data from " + sender.node_name);
        return true;
    }

    std::size_t count_alive_group_peers_locked(const SimulatedNode& node) const {
        const auto group_it = groups_by_id.find(node.current_group_id_hex);
        if (group_it == groups_by_id.end()) {
            return 0U;
        }

        std::size_t count = 0U;
        for (const std::string& peer_id_hex : group_it->second.member_node_ids) {
            if (peer_id_hex == node.node_id_hex) {
                continue;
            }
            const SimulatedNode* peer = find_node_by_id_locked(peer_id_hex);
            if (peer && peer->active) {
                ++count;
            }
        }
        return count;
    }

    std::vector<SimulatedNode*> collect_hidden_candidates_locked(const SimulatedNode& node) const {
        std::vector<SimulatedNode*> candidates;
        std::unordered_set<std::string> seen;
        const auto append = [&](const std::string& peer_id_hex) {
            if (peer_id_hex.empty() || peer_id_hex == node.node_id_hex || !seen.insert(peer_id_hex).second) {
                return;
            }
            SimulatedNode* candidate = const_cast<SimulatedNode*>(find_node_by_id_locked(peer_id_hex));
            if (candidate && candidate->active) {
                candidates.push_back(candidate);
            }
        };

        const auto group_it = groups_by_id.find(node.current_group_id_hex);
        if (group_it != groups_by_id.end()) {
            for (const std::string& peer_id_hex : group_it->second.member_node_ids) {
                append(peer_id_hex);
            }
        }
        for (const std::string& peer_id_hex : expected_peers_locked(node)) {
            append(peer_id_hex);
        }

        std::sort(candidates.begin(), candidates.end(), [](const SimulatedNode* lhs, const SimulatedNode* rhs) {
            return lhs->node_name < rhs->node_name;
        });
        return candidates;
    }

    bool hidden_fake_path_is_valid_locked(const SimulatedNode& service,
                                          const std::vector<std::string>& path_node_ids) const {
        if (path_node_ids.size() < 3U || path_node_ids.size() > 7U) {
            return false;
        }

        std::unordered_set<std::string> seen;
        for (const std::string& node_id_hex : path_node_ids) {
            if (node_id_hex.empty() ||
                node_id_hex == service.node_id_hex ||
                !seen.insert(node_id_hex).second) {
                return false;
            }

            const SimulatedNode* hop = find_node_by_id_locked(node_id_hex);
            if (!hop || !hop->active) {
                return false;
            }
        }
        return true;
    }

    bool plan_hidden_fake_traffic_paths_locked(SimulatedNode& service,
                                               bool force_rebuild,
                                               std::string* error = nullptr) {
        if (!force_rebuild &&
            service.hidden_fake_traffic_enabled &&
            hidden_fake_path_is_valid_locked(service, service.hidden_fake_send_path_node_ids) &&
            hidden_fake_path_is_valid_locked(service, service.hidden_fake_return_path_node_ids)) {
            return true;
        }

        std::vector<SimulatedNode*> candidates = collect_hidden_candidates_locked(service);
        if (candidates.size() < 6U) {
            service.hidden_fake_traffic_enabled = false;
            service.hidden_fake_send_path_node_ids.clear();
            service.hidden_fake_return_path_node_ids.clear();
            service.hidden_fake_session_tag.clear();
            if (error) {
                *error = "Need at least 6 live nodes to build hidden send and return paths";
            }
            return false;
        }

        std::shuffle(candidates.begin(), candidates.end(), rng);
        const std::size_t usable_nodes = std::min<std::size_t>(candidates.size(), 14U);
        std::uniform_int_distribution<std::size_t> send_dist(
            3U,
            std::min<std::size_t>(7U, usable_nodes - 3U));
        const std::size_t send_hops = send_dist(rng);
        std::uniform_int_distribution<std::size_t> return_dist(
            3U,
            std::min<std::size_t>(7U, usable_nodes - send_hops));
        const std::size_t return_hops = return_dist(rng);

        service.hidden_fake_send_path_node_ids.clear();
        service.hidden_fake_return_path_node_ids.clear();
        service.hidden_fake_send_path_node_ids.reserve(send_hops);
        service.hidden_fake_return_path_node_ids.reserve(return_hops);
        for (std::size_t index = 0; index < send_hops; ++index) {
            service.hidden_fake_send_path_node_ids.push_back(candidates[index]->node_id_hex);
        }
        for (std::size_t index = 0; index < return_hops; ++index) {
            service.hidden_fake_return_path_node_ids.push_back(
                candidates[send_hops + index]->node_id_hex);
        }

        service.hidden_fake_session_tag =
            short_hex(make_token(service.node_id_hex + "|hidden-node-fake-traffic|" +
                                 std::to_string(now_ms()) + "|" +
                                 std::to_string(service.detail_revision)),
                      16U);
        service.hidden_fake_sequence = 0;
        service.hidden_fake_traffic_enabled = true;
        touch_node_detail_locked(service);
        return true;
    }

    demo::JsonValue build_hidden_hop_json_locked(const SimulatedNode& node,
                                                 const std::string& role) const {
        return demo::JsonObject{
            {"name", node.node_name},
            {"node_id", node.node_id_hex},
            {"role", role},
            {"endpoint", node.public_address},
        };
    }

    demo::JsonValue build_hidden_fake_path_json_locked(
        const SimulatedNode& service,
        const std::vector<std::string>& path_node_ids,
        bool outbound) const {
        demo::JsonArray path;
        if (outbound) {
            path.emplace_back(build_hidden_hop_json_locked(service, "hidden-service"));
        }

        for (std::size_t index = 0; index < path_node_ids.size(); ++index) {
            const SimulatedNode* hop = find_node_by_id_locked(path_node_ids[index]);
            if (!hop) {
                continue;
            }

            std::string role = "relay";
            if (outbound && index + 1U == path_node_ids.size()) {
                role = "send-exit";
            } else if (!outbound && index == 0U) {
                role = "return-entry";
            }
            path.emplace_back(build_hidden_hop_json_locked(*hop, role));
        }

        if (!outbound) {
            path.emplace_back(build_hidden_hop_json_locked(service, "hidden-service"));
        }
        return path;
    }

    bool emit_hidden_fake_traffic_locked(SimulatedNode& service,
                                         const std::vector<std::string>& path_node_ids,
                                         const std::string& direction,
                                         std::int64_t timestamp_ms) {
        if (!hidden_fake_path_is_valid_locked(service, path_node_ids)) {
            return false;
        }

        const std::uint64_t sequence = ++service.hidden_fake_sequence;
        SimulatedNode* sender = &service;
        std::size_t hop_index = 0U;
        if (direction == "return") {
            sender = const_cast<SimulatedNode*>(find_node_by_id_locked(path_node_ids.front()));
            if (!sender) {
                return false;
            }
            hop_index = 1U;
        }

        const std::string base_payload =
            "HIDDEN_NODE_FAKE_TRAFFIC|" + direction +
            "|session=" + service.hidden_fake_session_tag +
            "|seq=" + std::to_string(sequence) +
            "|hops=" + std::to_string(path_node_ids.size());

        if (direction == "send") {
            for (std::size_t index = 0; index < path_node_ids.size(); ++index) {
                SimulatedNode* receiver = const_cast<SimulatedNode*>(
                    find_node_by_id_locked(path_node_ids[index]));
                if (!receiver) {
                    return false;
                }
                emit_udp_datagram_locked(
                    *sender,
                    *receiver,
                    base_payload + "|hop=" + std::to_string(index + 1U) + "/" +
                        std::to_string(path_node_ids.size()));
                sender = receiver;
            }
            return true;
        }

        for (; hop_index < path_node_ids.size(); ++hop_index) {
            SimulatedNode* receiver = const_cast<SimulatedNode*>(
                find_node_by_id_locked(path_node_ids[hop_index]));
            if (!receiver) {
                return false;
            }
            emit_udp_datagram_locked(
                *sender,
                *receiver,
                base_payload + "|hop=" + std::to_string(hop_index) + "/" +
                    std::to_string(path_node_ids.size()));
            sender = receiver;
        }

        emit_udp_datagram_locked(
            *sender,
            service,
            base_payload + "|hop=" + std::to_string(path_node_ids.size()) + "/" +
                std::to_string(path_node_ids.size()));
        push_limited(
            service.recent_messages,
            ReceivedMessage{sender->node_id_hex, base_payload, timestamp_ms},
            kRecentMessagesLimit);
        touch_node_detail_locked(service);
        return true;
    }

    bool build_hidden_circuit_trace_locked(SimulatedNode& service,
                                           demo::JsonObject& out,
                                           std::string& error) {
        if (!service.hidden_mode_enabled) {
            error = "Hidden mode is not enabled on this node";
            return false;
        }

        std::vector<SimulatedNode*> candidates = collect_hidden_candidates_locked(service);
        if (candidates.size() < 5U) {
            error = "Need at least 6 live nodes to build hidden intro/rendezvous paths";
            return false;
        }

        SimulatedNode* client = candidates[0];
        SimulatedNode* intro_a = candidates[1];
        SimulatedNode* intro_b = candidates[2];
        SimulatedNode* rendezvous = candidates[3];
        SimulatedNode* service_relay = candidates[4];
        SimulatedNode* client_relay = candidates.size() > 5U ? candidates[5] : intro_b;
        SimulatedNode* rendezvous_relay = candidates.size() > 6U ? candidates[6] : intro_b;

        const std::int64_t timestamp = now_ms();
        plan_hidden_fake_traffic_paths_locked(service, false, nullptr);
        const std::string descriptor = build_hidden_descriptor_locked(service);
        const std::string service_id = protocol::hidden_service_fixture::service_id_hex();
        const std::string hidden_bundle = protocol::hidden_service_fixture::public_bundle();
        const std::string client_temp_bundle =
            "TEMP_BUNDLE|" + short_hex(make_token(client->node_id_hex + "|temp-client"), 32U);
        const std::string client_temp_id =
            short_hex(sha256::hash(client->node_id_hex + "|" + service.node_id_hex + "|temp-id"), 64U);
        const std::string nonce_hex =
            short_hex(make_token(client_temp_id + "|" + service_id + "|" + std::to_string(timestamp)), 32U);
        const std::string challenge_status = "validated";
        const std::string session_key =
            short_hex(sha256::hash(client_temp_bundle + "|" + hidden_bundle + "|" +
                                   rendezvous->node_id_hex + "|" + nonce_hex + "|" +
                                   std::to_string(timestamp)),
                      48U);
        const std::string payload =
            "hidden-payload:" + short_hex(make_token(client->node_id_hex + "|payload"), 24U);

        emit_udp_datagram_locked(service, *service_relay, "HIDDEN_CREATE|intro|" + intro_a->node_id_hex);
        emit_udp_datagram_locked(*service_relay, *intro_a, "HIDDEN_EXTEND|intro|" + intro_a->node_id_hex);
        emit_udp_datagram_locked(service, *service_relay, "HIDDEN_CREATE|intro|" + intro_b->node_id_hex);
        emit_udp_datagram_locked(*service_relay, *intro_b, "HIDDEN_EXTEND|intro|" + intro_b->node_id_hex);
        emit_udp_datagram_locked(*client, *client_relay, "HIDDEN_CREATE|rp|" + rendezvous->node_id_hex);
        emit_udp_datagram_locked(*client_relay, *rendezvous_relay, "HIDDEN_EXTEND|rp|" + rendezvous->node_id_hex);
        emit_udp_datagram_locked(*rendezvous_relay, *rendezvous, "HIDDEN_EXTENDED|rp|" + rendezvous->node_id_hex);
        emit_udp_datagram_locked(*client, *client_relay, "HIDDEN_INTRODUCE|" + client_temp_id + "|" + nonce_hex);
        emit_udp_datagram_locked(*client_relay, *intro_a, "HIDDEN_INTRODUCE|" + client_temp_id + "|" + nonce_hex);
        emit_udp_datagram_locked(*intro_a, *service_relay, "HIDDEN_RENDEZVOUS|" + rendezvous->node_id_hex + "|" + challenge_status);
        emit_udp_datagram_locked(*service_relay, service, "HIDDEN_RENDEZVOUS|" + rendezvous->node_id_hex + "|" + challenge_status);
        emit_udp_datagram_locked(service, *service_relay, "HIDDEN_CREATE|service-rp|" + rendezvous->node_id_hex);
        emit_udp_datagram_locked(*service_relay, *rendezvous, "HIDDEN_EXTEND|service-rp|" + rendezvous->node_id_hex);
        emit_udp_datagram_locked(*client_relay, *rendezvous, "HIDDEN_DATA|" + payload);
        emit_udp_datagram_locked(*rendezvous, *service_relay, "HIDDEN_RELAY|" + payload);
        emit_udp_datagram_locked(*service_relay, service, "HIDDEN_DATA|" + payload);

        push_limited(service.recent_messages,
                     ReceivedMessage{client_temp_id, payload, timestamp},
                     kRecentMessagesLimit);
        record_event_locked(service, "hidden circuit trace built via intro " + intro_a->node_name +
                                     " and rendezvous " + rendezvous->node_name);
        record_event_locked(*client, "hidden client temp identity " + client_temp_id);
        touch_node_detail_locked(service);
        touch_node_detail_locked(*client);

        demo::JsonArray intro_points;
        intro_points.emplace_back(build_hidden_hop_json_locked(*intro_a, "intro"));
        intro_points.emplace_back(build_hidden_hop_json_locked(*intro_b, "intro"));

        demo::JsonArray client_intro_path;
        client_intro_path.emplace_back(build_hidden_hop_json_locked(*client, "client"));
        client_intro_path.emplace_back(build_hidden_hop_json_locked(*client_relay, "relay"));
        client_intro_path.emplace_back(build_hidden_hop_json_locked(*intro_a, "intro"));

        demo::JsonArray client_rendezvous_path;
        client_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*client, "client"));
        client_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*client_relay, "relay"));
        client_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*rendezvous_relay, "relay"));
        client_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*rendezvous, "rendezvous"));

        demo::JsonArray service_rendezvous_path;
        service_rendezvous_path.emplace_back(build_hidden_hop_json_locked(service, "hidden-service"));
        service_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*service_relay, "relay"));
        service_rendezvous_path.emplace_back(build_hidden_hop_json_locked(*rendezvous, "rendezvous"));

        demo::JsonArray relay_trace;
        relay_trace.emplace_back("service visible identity established intro circuit to " + intro_a->node_name);
        relay_trace.emplace_back("service visible identity established intro circuit to " + intro_b->node_name);
        relay_trace.emplace_back("client temp identity " + client_temp_id + " created rendezvous circuit");
        relay_trace.emplace_back("intro point " + intro_a->node_name + " forwarded signed introduce metadata");
        relay_trace.emplace_back("hidden service validated challenge nonce " + nonce_hex);
        relay_trace.emplace_back("hidden service established rendezvous circuit to " + rendezvous->node_name);
        relay_trace.emplace_back("payload relayed through rendezvous without DATA|sender|receiver direct delivery");

        out = demo::JsonObject{
            {"service_id", service_id},
            {"service_public_bundle_hash", sha256::hash(hidden_bundle)},
            {"service_visible_network_id", service.node_id_hex},
            {"descriptor", descriptor},
            {"descriptor_length", static_cast<std::int64_t>(descriptor.size())},
            {"client_name", client->node_name},
            {"client_temp_id", client_temp_id},
            {"client_temp_public_bundle", client_temp_bundle},
            {"challenge_nonce", nonce_hex},
            {"challenge_timestamp_ms", timestamp},
            {"challenge_status", challenge_status},
            {"rendezvous_session_key", session_key},
            {"payload", payload},
            {"intro_points", std::move(intro_points)},
            {"rendezvous_point", build_hidden_hop_json_locked(*rendezvous, "rendezvous")},
            {"client_intro_path", std::move(client_intro_path)},
            {"client_rendezvous_path", std::move(client_rendezvous_path)},
            {"service_rendezvous_path", std::move(service_rendezvous_path)},
            {"hidden_fake_send_path", build_hidden_fake_path_json_locked(
                service,
                service.hidden_fake_send_path_node_ids,
                true)},
            {"hidden_fake_return_path", build_hidden_fake_path_json_locked(
                service,
                service.hidden_fake_return_path_node_ids,
                false)},
            {"relay_trace", std::move(relay_trace)},
            {"cover_traffic_separate", true},
        };
        return true;
    }

    protocol::PeerStatus effective_status_locked(const SimulatedNode& viewer,
                                                 const SimulatedNode& subject,
                                                 std::int64_t now) const {
        if (subject.status_override.has_value()) {
            return *subject.status_override;
        }

        if (subject.active) {
            return protocol::PeerStatus::ONLINE;
        }

        if (viewer.bypass_timers || subject.bypass_timers || config.bypass_timers) {
            return protocol::PeerStatus::OFFLINE;
        }

        const std::int64_t down_for_ms = now - subject.last_transition_ms;
        if (down_for_ms < kSuspectDelayMs) {
            return protocol::PeerStatus::SUSPECT;
        }
        if (down_for_ms < kOfflineDelayMs) {
            return protocol::PeerStatus::OFFLINE;
        }
        return protocol::PeerStatus::OFFLINE;
    }

    std::vector<std::string> expected_peers_locked(const SimulatedNode& node) const {
        std::vector<std::string> expected;
        const auto group_it = groups_by_id.find(node.current_group_id_hex);
        if (group_it == groups_by_id.end()) {
            return expected;
        }

        for (const std::string& peer_id_hex : group_it->second.member_node_ids) {
            if (peer_id_hex != node.node_id_hex) {
                expected.push_back(peer_id_hex);
            }
        }

        const auto append_unique = [&](const std::string& peer_id_hex) {
            if (!peer_id_hex.empty() &&
                peer_id_hex != node.node_id_hex &&
                std::find(expected.begin(), expected.end(), peer_id_hex) == expected.end()) {
                expected.push_back(peer_id_hex);
            }
        };
        const auto append_head = [&](const std::string& group_id_hex) {
            auto it = groups_by_id.find(group_id_hex);
            if (it != groups_by_id.end() && !it->second.head_node_id_hex.empty()) {
                append_unique(it->second.head_node_id_hex);
            }
        };

        append_unique(group_it->second.parent_manager_node_id_hex);
        append_head(group_it->second.parent_group_id_hex);
        auto parent_it = groups_by_id.find(group_it->second.parent_group_id_hex);
        if (parent_it != groups_by_id.end()) {
            append_unique(parent_it->second.parent_manager_node_id_hex);
            append_head(parent_it->second.parent_group_id_hex);
        }
        return expected;
    }

    std::string group_label_for_locked(const std::string& group_id_hex) const {
        const auto it = groups_by_id.find(group_id_hex);
        return it == groups_by_id.end() ? std::string{} : it->second.label;
    }

    std::string build_hidden_descriptor_locked(const SimulatedNode& node) const {
        if (!node.hidden_mode_enabled) {
            return {};
        }

        std::ostringstream ss;
        ss << "HIDDEN_DESC|" << protocol::hidden_service_fixture::service_id_hex();
        ss << "|" << protocol::hidden_service_fixture::public_bundle();
        std::size_t intro_count = 0U;
        for (const SimulatedNode* peer : collect_hidden_candidates_locked(node)) {
            ss << "|" << peer->node_id_hex << "|" << config.host << "|" << peer->local_udp_port;
            if (++intro_count >= 2U) {
                break;
            }
        }
        return ss.str();
    }

    std::string build_hidden_cover_sample_locked(const SimulatedNode& node, std::int64_t timestamp_ms) const {
        return short_hex(make_token(node.node_id_hex + "|cover|" + std::to_string(timestamp_ms)), 64U);
    }

    demo::JsonValue build_member_json_locked(const SimulatedNode& viewer,
                                             const SimulatedNode& member,
                                             std::int64_t current_ms) const {
        const protocol::PeerStatus status = effective_status_locked(viewer, member, current_ms);
        return demo::JsonObject{
            {"node_id", member.node_id_hex},
            {"endpoint", member.public_address},
            {"public_bundle_hash", member.public_bundle_hash},
            {"is_alive", member.active},
            {"epoch_active", member.active},
            {"bandwidth_kbps", static_cast<std::int64_t>(512)},
            {"status", status_to_string(status)},
            {"display_name", member.node_name},
        };
    }

    demo::JsonValue build_group_json_locked(const SimulatedGroup& group) const {
        demo::JsonArray members;
        demo::JsonArray child_groups;
        for (const std::string& node_id_hex : group.member_node_ids) {
            if (const SimulatedNode* node = find_node_by_id_locked(node_id_hex)) {
                members.emplace_back(demo::JsonObject{
                    {"name", node->node_name},
                    {"node_id", node->node_id_hex},
                });
            }
        }

        std::string head_name;
        if (const SimulatedNode* head = find_node_by_id_locked(group.head_node_id_hex)) {
            head_name = head->node_name;
        }
        std::string parent_manager_name;
        if (const SimulatedNode* manager = find_node_by_id_locked(group.parent_manager_node_id_hex)) {
            parent_manager_name = manager->node_name;
        }
        for (const std::string& child_group_id_hex : group.child_group_ids) {
            const auto child_it = groups_by_id.find(child_group_id_hex);
            if (child_it == groups_by_id.end()) {
                continue;
            }
            std::string child_head_name;
            if (const SimulatedNode* child_head = find_node_by_id_locked(child_it->second.head_node_id_hex)) {
                child_head_name = child_head->node_name;
            }
            std::string child_manager_name;
            if (const SimulatedNode* child_manager = find_node_by_id_locked(child_it->second.parent_manager_node_id_hex)) {
                child_manager_name = child_manager->node_name;
            }
            child_groups.emplace_back(demo::JsonObject{
                {"group_id", child_it->second.id_hex},
                {"label", child_it->second.label},
                {"head_node_id", child_it->second.head_node_id_hex},
                {"head_name", child_head_name},
                {"manager_node_id", child_it->second.parent_manager_node_id_hex},
                {"manager_name", child_manager_name},
            });
        }

        return demo::JsonObject{
            {"group_id", group.id_hex},
            {"label", group.label},
            {"relation", group.relation},
            {"parent_group_id", group.parent_group_id_hex},
            {"parent_label", group_label_for_locked(group.parent_group_id_hex)},
            {"parent_manager_node_id", group.parent_manager_node_id_hex},
            {"parent_manager_name", parent_manager_name},
            {"head_node_id", group.head_node_id_hex},
            {"head_name", head_name},
            {"epoch", static_cast<std::int64_t>(group.epoch)},
            {"level", static_cast<std::int64_t>(group.level)},
            {"member_count", static_cast<std::int64_t>(group.member_node_ids.size())},
            {"capacity", static_cast<std::int64_t>(protocol::MAX_GROUP_SIZE)},
            {"full", group.member_node_ids.size() >= protocol::MAX_GROUP_SIZE},
            {"child_group_count", static_cast<std::int64_t>(group.child_group_ids.size())},
            {"child_group_limit", static_cast<std::int64_t>(protocol::MAX_CHILD_GROUPS_PER_PARENT)},
            {"members", std::move(members)},
            {"child_groups", std::move(child_groups)},
        };
    }

    demo::JsonValue build_traffic_item_json_locked(const ControllerTrafficItem& item) const {
        return demo::JsonObject{
            {"time", timestamp_text(item.recorded_at_ms)},
            {"kind", item.kind},
            {"from", item.from_name},
            {"to", item.to_name},
            {"group", item.group_label},
            {"payload", item.payload},
            {"recorded_at_ms", item.recorded_at_ms},
        };
    }

    demo::JsonValue build_node_summary_json_locked(const SimulatedNode& node) const {
        const auto group_it = groups_by_id.find(node.current_group_id_hex);
        std::string group_label;
        std::string parent_group_id;
        std::string parent_group_label;
        std::string parent_manager_name;
        bool is_head = false;

        if (group_it != groups_by_id.end()) {
            group_label = group_it->second.label;
            parent_group_id = group_it->second.parent_group_id_hex;
            parent_group_label = group_label_for_locked(parent_group_id);
            if (const SimulatedNode* manager = find_node_by_id_locked(group_it->second.parent_manager_node_id_hex)) {
                parent_manager_name = manager->node_name;
            }
            is_head = group_it->second.head_node_id_hex == node.node_id_hex;
        }

        const bool dht_running = node.active && !node.dht_bypass;
        const std::string runtime_state =
            node.active
                ? (node.current_group_id_hex.empty()
                    ? (node.auto_group_enabled ? "standby" : "ready")
                    : "running")
                : "stopped";

        return demo::JsonObject{
            {"node_name", node.node_name},
            {"state", runtime_state},
            {"mode", node.mode},
            {"node_id", node.node_id_hex},
            {"group_id", node.current_group_id_hex},
            {"group_label", group_label},
            {"logical_group_name", group_label},
            {"parent_group_id", parent_group_id},
            {"parent_group_label", parent_group_label},
            {"parent_manager_name", parent_manager_name},
            {"head", is_head},
            {"local_udp_port", static_cast<std::int64_t>(node.local_udp_port)},
            {"dht_running", dht_running},
            {"public_address", node.public_address},
            {"cover_traffic_enabled", node.cover_traffic_enabled},
            {"hidden_mode_enabled", node.hidden_mode_enabled},
            {"hidden_fake_traffic_enabled", node.hidden_fake_traffic_enabled},
            {"hidden_fake_send_hops", static_cast<std::int64_t>(node.hidden_fake_send_path_node_ids.size())},
            {"hidden_fake_return_hops", static_cast<std::int64_t>(node.hidden_fake_return_path_node_ids.size())},
            {"bypass_timers", node.bypass_timers},
            {"ads", demo::JsonObject{{"active_stream", node.ads->active_stream()}}},
            {"placement_mode", node.last_placement_mode},
            {"placement_note", node.last_placement_note},
            {"placement_offer_type", node.last_selected_offer_type},
            {"placement_offer_count", static_cast<std::int64_t>(node.last_offer_count)},
            {"placement_selected_level", node.last_selected_offer_level},
            {"placement_trigger_node_name", node.last_trigger_node_name},
            {"placement_trigger_node_id", node.last_trigger_node_id_hex},
            {"placement_visited_group_count", static_cast<std::int64_t>(node.last_visited_group_count)},
            {"placement_existing_offer_count", static_cast<std::int64_t>(node.last_existing_offer_count)},
            {"placement_child_offer_count", static_cast<std::int64_t>(node.last_child_offer_count)},
            {"detail_revision", static_cast<std::int64_t>(node.detail_revision)},
        };
    }

    demo::JsonValue build_node_snapshot_json_locked(const SimulatedNode& node) const {
        const std::int64_t current_ms = now_ms();

        demo::JsonArray members;
        demo::JsonArray peer_statuses;
        demo::JsonArray recent_messages;
        demo::JsonArray recent_events;
        demo::JsonArray recent_transfers;
        demo::JsonArray expected_peers_json;
        demo::JsonArray expected_peer_names_json;
        demo::JsonArray child_groups_json;
        demo::JsonValue hidden_fake_send_path = demo::JsonArray{};
        demo::JsonValue hidden_fake_return_path = demo::JsonArray{};

        const auto group_it = groups_by_id.find(node.current_group_id_hex);
        std::string group_label;
        std::string parent_group_id;
        std::string parent_group_label;
        std::string parent_manager_node_id;
        std::string parent_manager_name;
        std::string grandparent_group_id;
        std::string grandparent_group_label;
        std::uint32_t epoch = 0U;
        bool is_head = false;

        if (group_it != groups_by_id.end()) {
            group_label = group_it->second.label;
            parent_group_id = group_it->second.parent_group_id_hex;
            parent_group_label = group_label_for_locked(parent_group_id);
            parent_manager_node_id = group_it->second.parent_manager_node_id_hex;
            if (const SimulatedNode* manager = find_node_by_id_locked(parent_manager_node_id)) {
                parent_manager_name = manager->node_name;
            }
            epoch = group_it->second.epoch;
            is_head = group_it->second.head_node_id_hex == node.node_id_hex;

            const auto parent_it = groups_by_id.find(parent_group_id);
            if (parent_it != groups_by_id.end()) {
                grandparent_group_id = parent_it->second.parent_group_id_hex;
                grandparent_group_label = group_label_for_locked(grandparent_group_id);
            }

            for (const std::string& member_id_hex : group_it->second.member_node_ids) {
                if (const SimulatedNode* member = find_node_by_id_locked(member_id_hex)) {
                    members.emplace_back(build_member_json_locked(node, *member, current_ms));
                }
            }
            for (const std::string& child_group_id_hex : group_it->second.child_group_ids) {
                const auto child_it = groups_by_id.find(child_group_id_hex);
                if (child_it != groups_by_id.end()) {
                    child_groups_json.emplace_back(build_group_json_locked(child_it->second));
                }
            }
        }

        for (const auto& [peer_id_hex, snapshot] : node.peer_statuses) {
            peer_statuses.emplace_back(demo::JsonObject{
                {"peer_id", peer_id_hex},
                {"status", static_cast<std::int64_t>(snapshot.status)},
                {"last_probe_ms", snapshot.last_probe_ms},
                {"last_handshake_ms", snapshot.last_handshake_ms},
                {"last_seen_ms", snapshot.last_seen_ms},
                {"probe_failures", static_cast<std::int64_t>(snapshot.probe_failures)},
                {"handshake_failures", static_cast<std::int64_t>(snapshot.handshake_failures)},
            });
        }

        for (const auto& message : node.recent_messages) {
            recent_messages.emplace_back(demo::JsonObject{
                {"from_id", message.from_id_hex},
                {"payload", message.payload},
                {"received_at_ms", message.received_at_ms},
            });
        }
        for (const auto& event : node.recent_events) {
            recent_events.emplace_back(event);
        }
        for (const auto& transfer : node.recent_transfers) {
            recent_transfers.emplace_back(demo::JsonObject{
                {"kind", transfer.kind},
                {"peer_name", transfer.peer_name},
                {"payload", transfer.payload},
                {"sent_at_ms", transfer.sent_at_ms},
            });
        }
        for (const std::string& peer_id_hex : expected_peers_locked(node)) {
            expected_peers_json.emplace_back(peer_id_hex);
            if (const SimulatedNode* peer = find_node_by_id_locked(peer_id_hex)) {
                expected_peer_names_json.emplace_back(peer->node_name);
            }
        }

        const protocol::PeerStatus own_status = effective_status_locked(node, node, current_ms);
        const bool dht_running = node.active && !node.dht_bypass;
        const std::string public_address = node.public_address;
        const std::string runtime_state =
            node.active
                ? (node.current_group_id_hex.empty()
                    ? (node.auto_group_enabled ? "standby" : "ready")
                    : "running")
                : "stopped";
        hidden_fake_send_path = build_hidden_fake_path_json_locked(
            node,
            node.hidden_fake_send_path_node_ids,
            true);
        hidden_fake_return_path = build_hidden_fake_path_json_locked(
            node,
            node.hidden_fake_return_path_node_ids,
            false);

        return demo::JsonObject{
            {"node_name", node.node_name},
            {"state", runtime_state},
            {"mode", node.mode},
            {"node_id", node.node_id_hex},
            {"public_bundle", node.public_bundle},
            {"public_bundle_hash", node.public_bundle_hash},
            {"auto_group_enabled", node.auto_group_enabled},
            {"local_udp_port", static_cast<std::int64_t>(node.local_udp_port)},
            {"head", is_head},
            {"cover_traffic_enabled", node.cover_traffic_enabled},
            {"hidden_mode_enabled", node.hidden_mode_enabled},
            {"hidden_fake_traffic_enabled", node.hidden_fake_traffic_enabled},
            {"hidden_fake_session_tag", node.hidden_fake_session_tag},
            {"hidden_fake_send_hops", static_cast<std::int64_t>(node.hidden_fake_send_path_node_ids.size())},
            {"hidden_fake_return_hops", static_cast<std::int64_t>(node.hidden_fake_return_path_node_ids.size())},
            {"hidden_fake_send_path", std::move(hidden_fake_send_path)},
            {"hidden_fake_return_path", std::move(hidden_fake_return_path)},
            {"bypass_timers", node.bypass_timers},
            {"random_walk_max_hops", static_cast<std::int64_t>(node.random_walk_max_hops)},
            {"random_walk_delay_jitter_ms", static_cast<std::int64_t>(node.random_walk_delay_jitter_ms)},
            {"group_id", node.current_group_id_hex},
            {"group_label", group_label},
            {"logical_group_name", group_label},
            {"group_epoch", static_cast<std::int64_t>(epoch)},
            {"parent_group_id", parent_group_id},
            {"parent_group_label", parent_group_label},
            {"parent_manager_node_id", parent_manager_node_id},
            {"parent_manager_name", parent_manager_name},
            {"grandparent_group_id", grandparent_group_id},
            {"grandparent_group_label", grandparent_group_label},
            {"status", status_to_string(own_status)},
            {"members", std::move(members)},
            {"child_groups", std::move(child_groups_json)},
            {"peer_statuses", std::move(peer_statuses)},
            {"recent_messages", std::move(recent_messages)},
            {"recent_events", std::move(recent_events)},
            {"recent_transfers", std::move(recent_transfers)},
            {"expected_peers", std::move(expected_peers_json)},
            {"expected_peer_names", std::move(expected_peer_names_json)},
            {"dht_id", node.dht_id_hex},
            {"dht_running", dht_running},
            {"dht_public_ip", dht_running ? config.host : std::string{}},
            {"dht_announced_port", static_cast<std::int64_t>(dht_running ? node.local_udp_port : 0)},
            {"nat_traversal_enabled", node.active},
            {"nat_traversal_possible", true},
            {"public_address", public_address},
            {"ads", node.ads->info_json()},
            {"log_path", node.log_path},
            {"work_dir", node.work_dir},
            {"resource_workspace", node.resource_workspace},
            {"resource_image_path", node.resource_image_path},
            {"placement_mode", node.last_placement_mode},
            {"placement_group_id", node.last_placement_group_id_hex},
            {"placement_parent_group_id", node.last_placement_parent_group_id_hex},
            {"placement_manager_node_id", node.last_placement_manager_node_id_hex},
            {"placement_note", node.last_placement_note},
            {"placement_offer_type", node.last_selected_offer_type},
            {"placement_offer_count", static_cast<std::int64_t>(node.last_offer_count)},
            {"placement_selected_level", node.last_selected_offer_level},
            {"placement_selected_group_id", node.last_selected_offer_group_id_hex},
            {"placement_selected_parent_group_id", node.last_selected_offer_parent_group_id_hex},
            {"placement_trigger_node_name", node.last_trigger_node_name},
            {"placement_trigger_node_id", node.last_trigger_node_id_hex},
            {"placement_visited_group_count", static_cast<std::int64_t>(node.last_visited_group_count)},
            {"placement_existing_offer_count", static_cast<std::int64_t>(node.last_existing_offer_count)},
            {"placement_child_offer_count", static_cast<std::int64_t>(node.last_child_offer_count)},
            {"detail_revision", static_cast<std::int64_t>(node.detail_revision)},
            {"control_port", static_cast<std::int64_t>(node.control_port)},
        };
    }

    demo::JsonValue join_offer_json(const JoinOffer& offer) const {
        return demo::JsonObject{
            {"token_hex", offer.token_hex},
            {"inviter_id", offer.inviter_node_id_hex},
            {"created_at_ms", offer.created_at_ms},
            {"expires_at_ms", offer.expires_at_ms},
            {"inviter_signature_hex", offer.inviter_signature_hex},
            {"contact_ip", offer.contact_ip},
            {"contact_port", static_cast<std::int64_t>(offer.contact_port)},
            {"contact_public_key", offer.contact_public_key},
            {"contact_public_bundle_hash", offer.contact_public_bundle_hash},
        };
    }

    demo::JsonValue controller_snapshot_json_locked() const {
        demo::JsonArray nodes;
        demo::JsonArray groups;
        demo::JsonArray traffic;

        std::vector<const SimulatedNode*> ordered_nodes;
        ordered_nodes.reserve(nodes_by_name.size());
        for (const auto& [name, node] : nodes_by_name) {
            ordered_nodes.push_back(node.get());
        }
        std::sort(ordered_nodes.begin(), ordered_nodes.end(), [](const SimulatedNode* left, const SimulatedNode* right) {
            return left->node_name < right->node_name;
        });
        for (const SimulatedNode* node : ordered_nodes) {
            nodes.emplace_back(build_node_snapshot_json_locked(*node));
        }

        std::vector<const SimulatedGroup*> ordered_groups;
        ordered_groups.reserve(groups_by_id.size());
        for (const auto& [group_id, group] : groups_by_id) {
            ordered_groups.push_back(&group);
        }
        std::sort(ordered_groups.begin(), ordered_groups.end(), [](const SimulatedGroup* left, const SimulatedGroup* right) {
            if (left->level != right->level) {
                return left->level < right->level;
            }
            return left->label < right->label;
        });
        for (const SimulatedGroup* group : ordered_groups) {
            groups.emplace_back(build_group_json_locked(*group));
        }
        for (const ControllerTrafficItem& item : traffic_history) {
            traffic.emplace_back(build_traffic_item_json_locked(item));
        }

        return demo::JsonObject{
            {"nodes", std::move(nodes)},
            {"groups", std::move(groups)},
            {"traffic", std::move(traffic)},
            {"runtime_root", runtime_root.string()},
            {"host", config.host},
            {"offline_dht", config.offline_dht},
            {"bypass_timers", config.bypass_timers},
            {"encrypt_demo_traffic", config.encrypt_demo_traffic},
            {"rng_seed", static_cast<std::int64_t>(config.rng_seed)},
        };
    }

    demo::JsonValue controller_summary_json_locked() const {
        demo::JsonArray nodes;
        demo::JsonArray groups;
        demo::JsonArray traffic;

        std::vector<const SimulatedNode*> ordered_nodes;
        ordered_nodes.reserve(nodes_by_name.size());
        for (const auto& [name, node] : nodes_by_name) {
            ordered_nodes.push_back(node.get());
        }
        std::sort(ordered_nodes.begin(), ordered_nodes.end(), [](const SimulatedNode* left, const SimulatedNode* right) {
            return left->node_name < right->node_name;
        });
        for (const SimulatedNode* node : ordered_nodes) {
            nodes.emplace_back(build_node_summary_json_locked(*node));
        }

        std::vector<const SimulatedGroup*> ordered_groups;
        ordered_groups.reserve(groups_by_id.size());
        for (const auto& [group_id, group] : groups_by_id) {
            ordered_groups.push_back(&group);
        }
        std::sort(ordered_groups.begin(), ordered_groups.end(), [](const SimulatedGroup* left, const SimulatedGroup* right) {
            if (left->level != right->level) {
                return left->level < right->level;
            }
            return left->label < right->label;
        });
        for (const SimulatedGroup* group : ordered_groups) {
            groups.emplace_back(build_group_json_locked(*group));
        }

        for (const ControllerTrafficItem& item : traffic_history) {
            traffic.emplace_back(build_traffic_item_json_locked(item));
        }

        return demo::JsonObject{
            {"nodes", std::move(nodes)},
            {"groups", std::move(groups)},
            {"traffic", std::move(traffic)},
            {"runtime_root", runtime_root.string()},
            {"host", config.host},
            {"offline_dht", config.offline_dht},
            {"bypass_timers", config.bypass_timers},
            {"encrypt_demo_traffic", config.encrypt_demo_traffic},
            {"rng_seed", static_cast<std::int64_t>(config.rng_seed)},
        };
    }

    void maintain_locked(std::int64_t current_ms) {
        for (auto& [group_id_hex, group] : groups_by_id) {
            if (group.parent_group_id_hex.empty()) {
                group.parent_manager_node_id_hex.clear();
                group.level = 0U;
                continue;
            }
            const auto parent_it = groups_by_id.find(group.parent_group_id_hex);
            if (parent_it == groups_by_id.end()) {
                group.parent_group_id_hex.clear();
                group.parent_manager_node_id_hex.clear();
                group.level = 0U;
                continue;
            }
            group.level = static_cast<std::uint8_t>(parent_it->second.level + 1U);
            const SimulatedNode* manager = find_node_by_id_locked(group.parent_manager_node_id_hex);
            const bool manager_valid =
                manager &&
                manager->active &&
                manager->current_group_id_hex == parent_it->second.id_hex &&
                manager->node_id_hex != group.head_node_id_hex &&
                manager->node_id_hex != parent_it->second.head_node_id_hex;
            if (!manager_valid) {
                if (SimulatedNode* replacement = select_parent_manager_locked(parent_it->second)) {
                    group.parent_manager_node_id_hex = replacement->node_id_hex;
                }
            }
        }

        for (auto& [name, node_ptr] : nodes_by_name) {
            SimulatedNode& node = *node_ptr;

            if (!node.current_group_id_hex.empty() && groups_by_id.find(node.current_group_id_hex) == groups_by_id.end()) {
                node.current_group_id_hex.clear();
                if (node.active && node.auto_group_enabled) {
                    node.mode = "standby";
                    record_event_locked(node, "previous group disappeared, returning to standby");
                }
            }

            if (node.pending_recovery_note && node.active) {
                std::string recovery_note = "recovered and reattached";
                const auto group_it = groups_by_id.find(node.current_group_id_hex);
                if (group_it != groups_by_id.end() && !group_it->second.parent_group_id_hex.empty()) {
                    const auto parent_it = groups_by_id.find(group_it->second.parent_group_id_hex);
                    if (parent_it != groups_by_id.end() && !parent_it->second.head_node_id_hex.empty()) {
                        recovery_note += " via parent";
                        if (!parent_it->second.parent_group_id_hex.empty()) {
                            recovery_note += " and grandparent";
                        }
                    }
                }
                record_event_locked(node, recovery_note);
                node.pending_recovery_note = false;
            }

            if (node.active && node.auto_group_enabled && node.current_group_id_hex.empty()) {
                const bool bypass_allowed = node.bypass_timers || config.bypass_timers;
                const bool delay_elapsed = current_ms - node.last_transition_ms >= kStandbyPlacementDelayMs;
                if (bypass_allowed || delay_elapsed) {
                    auto_place_node_locked(node);
                }
            }

            if (node.active && node.cover_traffic_enabled &&
                current_ms - node.last_cover_ms >= static_cast<std::int64_t>(kCoverTrafficCadenceMs)) {
                node.last_cover_ms = current_ms;
                SimulatedNode* cover_target = next_cover_target_locked(node);
                if (node.hidden_mode_enabled) {
                    if (!node.hidden_fake_traffic_enabled) {
                        plan_hidden_fake_traffic_paths_locked(node, false, nullptr);
                    }
                    if (node.hidden_fake_traffic_enabled) {
                        emit_hidden_fake_traffic_locked(
                            node,
                            node.hidden_fake_send_path_node_ids,
                            "send",
                            current_ms);
                        emit_hidden_fake_traffic_locked(
                            node,
                            node.hidden_fake_return_path_node_ids,
                            "return",
                            current_ms);
                    }
                } else {
                    if (cover_target) {
                        emit_udp_datagram_locked(node, *cover_target, "COVER_HEARTBEAT|" + node.node_id_hex);
                    }
                    record_event_locked(
                        node,
                        cover_target ? "cover traffic heartbeat -> " + cover_target->node_name : "cover traffic heartbeat");
                }
            }
        }

        for (auto& [name, viewer_ptr] : nodes_by_name) {
            SimulatedNode& viewer = *viewer_ptr;
            viewer.peer_statuses.clear();
            for (const std::string& peer_id_hex : expected_peers_locked(viewer)) {
                const SimulatedNode* peer = find_node_by_id_locked(peer_id_hex);
                if (!peer) {
                    continue;
                }

                const protocol::PeerStatus status = effective_status_locked(viewer, *peer, current_ms);
                PeerStatusSnapshot snapshot;
                snapshot.status = status;
                snapshot.last_probe_ms = current_ms;
                snapshot.last_handshake_ms = current_ms;
                snapshot.last_seen_ms = peer->active ? current_ms : peer->last_transition_ms;
                if (status != protocol::PeerStatus::ONLINE) {
                    snapshot.probe_failures = 1;
                    snapshot.handshake_failures = 1;
                }
                viewer.peer_statuses.emplace(peer_id_hex, snapshot);
            }
        }
    }
};

DemoSimulator::DemoSimulator(ControllerConfig config)
    : impl_(std::make_unique<Impl>(std::move(config))) {
}

DemoSimulator::~DemoSimulator() = default;

DemoSimulator::ControllerConfig DemoSimulator::parse_config_json(const std::string& json_text) {
    ControllerConfig config;
    demo::JsonValue root;
    std::string error;
    if (!demo::parse(json_text, root, error) || !root.is_object()) {
        return config;
    }

    const demo::JsonObject& object = root.as_object();
    auto string_field = [&](const std::string& key, std::string& target) {
        auto it = object.find(key);
        if (it != object.end() && it->second.is_string()) {
            target = it->second.as_string();
        }
    };
    auto bool_field = [&](const std::string& key, bool& target) {
        auto it = object.find(key);
        if (it != object.end()) {
            if (it->second.is_bool()) {
                target = it->second.as_bool();
            } else if (it->second.is_number()) {
                target = it->second.as_int() != 0;
            }
        }
    };
    auto int_field = [&](const std::string& key, std::uint32_t& target) {
        auto it = object.find(key);
        if (it != object.end() && it->second.is_number()) {
            target = static_cast<std::uint32_t>(std::max<std::int64_t>(it->second.as_int(), 1));
        }
    };
    auto int64_field = [&](const std::string& key, std::uint64_t& target) {
        auto it = object.find(key);
        if (it != object.end() && it->second.is_number()) {
            target = static_cast<std::uint64_t>(std::max<std::int64_t>(it->second.as_int(), 0));
        }
    };

    string_field("runtime_root", config.runtime_root);
    string_field("host", config.host);
    bool_field("offline_dht", config.offline_dht);
    bool_field("bypass_timers", config.bypass_timers);
    bool_field("encrypt_demo_traffic", config.encrypt_demo_traffic);
    int_field("tick_interval_ms", config.tick_interval_ms);
    int64_field("rng_seed", config.rng_seed);
    return config;
}

std::string DemoSimulator::handle_request_json(const std::string& request_json) {
    return impl_->handle_request_json(request_json);
}

std::string DemoSimulator::controller_snapshot_json() const {
    return impl_->controller_snapshot_json();
}

#endif
