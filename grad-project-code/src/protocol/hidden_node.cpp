#include <protocol/hidden_node.h>
#include <protocol/hidden_service_fixture.h>
#include <protocol/timing_guard.h>
#include <crypto.h>

#include <winsock2.h>
#include <openssl/rand.h>
#include <algorithm>
#include <cstring>
#include <sstream>
#ifdef DEMO_MODE
#include <unordered_set>
#endif

#ifndef NDEBUG
#include <log.h>
#endif

namespace protocol {

namespace {

std::string append_len_prefixed(std::string& out, const std::string& value) {
    out += std::to_string(value.size());
    out.push_back(':');
    out += value;
    return out;
}

std::string build_hidden_transcript(std::initializer_list<std::string> parts) {
    std::string out;
    for (const auto& part : parts) {
        append_len_prefixed(out, part);
    }
    return out;
}

#ifdef DEMO_MODE
size_t random_range_inclusive(size_t min_value, size_t max_value) {
    if (max_value <= min_value) {
        return min_value;
    }

    const std::string bytes = random_bytes(sizeof(uint64_t));
    uint64_t value = 0;
    std::memcpy(&value,
                bytes.data(),
                std::min(bytes.size(), sizeof(value)));
    return min_value + static_cast<size_t>(value % (max_value - min_value + 1));
}

void secure_shuffle_nodes(std::vector<node>& values) {
    if (values.size() < 2U) {
        return;
    }

    for (size_t i = values.size(); i > 1U; --i) {
        const size_t swap_index = random_range_inclusive(0U, i - 1U);
        std::swap(values[i - 1U], values[swap_index]);
    }
}
#endif

const std::string& hidden_service_signature_private_pem() {
    static const std::string value = R"PEM(-----BEGIN PRIVATE KEY-----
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
fc6IhiiFzuGlaCJHNq+mHmbw
-----END PRIVATE KEY-----
)PEM";
    return value;
}

const std::string& hidden_service_kem_private_pem() {
    static const std::string value = R"PEM(-----BEGIN PRIVATE KEY-----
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
J5c=
-----END PRIVATE KEY-----
)PEM";
    return value;
}

const std::string& hidden_service_private_bundle() {
    static const std::string value = PQIdentity::build_private_bundle(
        hidden_service_signature_private_pem(),
        hidden_service_kem_private_pem());
    return value;
}

} // namespace

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------
HiddenNodeManager::HiddenNodeManager(CircuitManager* cm)
    : circuit_mgr(cm) {}

void HiddenNodeManager::derive_hidden_id() {
    const std::string bundle = hidden_identity.serialize_public_bundle();
    std::string hash = PQIdentity::bundle_hash(bundle);
    hex_to_id(hash, hidden_id);
}

void HiddenNodeManager::derive_network_id() {
    const std::string bundle = network_identity.serialize_public_bundle();
    std::string hash = PQIdentity::bundle_hash(bundle);
    hex_to_id(hash, current_net_id);
}

// ---------------------------------------------------------------------------
// Mode control
// ---------------------------------------------------------------------------
void HiddenNodeManager::enable_hidden_mode() {
    std::lock_guard lk(mtx);
    if (hidden_mode) return;

    // The hidden service identity is fixed and known to the whole overlay.
    if (!hidden_identity.load_private_bundle(hidden_service_private_bundle())) {
        hidden_identity.generate();
    }
    derive_hidden_id();

    // Generate initial network identity (the one the group sees)
    network_identity.generate();
    derive_network_id();

    hidden_mode = true;

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Hidden mode enabled.  HID=" + id_to_hex(hidden_id),
        "HiddenNodeManager::enable_hidden_mode", INFO);
#endif
}

bool HiddenNodeManager::is_hidden() const { return hidden_mode; }

// ---------------------------------------------------------------------------
// Introduction points
// ---------------------------------------------------------------------------
bool HiddenNodeManager::setup_intro_points(
    const std::vector<node>& candidates, size_t count) {
    std::lock_guard lk(mtx);
    if (!circuit_mgr) return false;

    teardown_intro_points();

    size_t established = 0;
    for (const auto& c : candidates) {
        if (established >= count) break;

        std::string skin;
        uint32_t cid = circuit_mgr->prepare_create(c, skin);
        if (cid == 0) continue;

        IntroductionPoint ip;
        ip.node_id          = c.get_id();
        ip.ip               = c.get_ip();
        ip.port             = c.get_port();
        ip.circuit_id       = cid;
        ip.established_at_ms = now_ms();
        ip.active           = true;
        intro_points.push_back(ip);
        ++established;
    }

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Established " + std::to_string(established) + " intro points",
        "HiddenNodeManager::setup_intro_points", INFO);
#endif
    return established > 0;
}

void HiddenNodeManager::teardown_intro_points() {
    // Destroy circuits to all IPs
    for (auto& ip : intro_points) {
        if (circuit_mgr && ip.active)
            circuit_mgr->destroy(ip.circuit_id);
        ip.active = false;
    }
    intro_points.clear();
}

// ---------------------------------------------------------------------------
// Rendezvous — handle INTRODUCE cell from a client.
//
//  encrypted_intro = encrypt_for_hidden( rp_id || rp_ip || rp_port ||
//                                         client_aes_key )
//
//  HN decrypts, builds a circuit to the rendezvous point, and returns the
//  new circuit_id.
// ---------------------------------------------------------------------------
uint32_t HiddenNodeManager::handle_introduce(
    const std::string& encrypted_intro,
    const std::vector<node>& relay_candidates) {
    if (!circuit_mgr || relay_candidates.empty()) return 0;

    IntroduceEnvelope intro;
    std::string decoded = encrypted_intro;
    if (!parse_introduce_envelope(decoded, intro)) {
        decoded = decrypt_hidden_data(encrypted_intro);
        if (!parse_introduce_envelope(decoded, intro)) {
            return 0;
        }
    }
    if (!validate_introduce_envelope(
            intro,
            hidden_service_fixture::service_id_hex(),
            now_ms())) {
        return 0;
    }
    if (intro.rendezvous_ip == 0 || intro.rendezvous_port == 0) {
        return 0;
    }

    std::array<char, NODE_ID_SIZE> rp_id{};
    if (!hex_to_id(intro.rendezvous_id_hex, rp_id)) {
        return 0;
    }

    node rp;
    rp.set_ip(intro.rendezvous_ip);
    rp.set_port(intro.rendezvous_port);
    rp.set_node_id(rp_id);
    rp.set_public_key(intro.rendezvous_public_bundle);

    std::string skin;
    uint32_t cid = circuit_mgr->prepare_create(rp, skin);

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Rendezvous circuit " + std::to_string(cid) +
        " to RP " + id_to_hex(rp_id),
        "HiddenNodeManager::handle_introduce", INFO);
#endif
    return cid;
}

// ---------------------------------------------------------------------------
// Position migration — generate a fresh network identity.
// ---------------------------------------------------------------------------
void HiddenNodeManager::rotate_network_identity() {
    std::lock_guard lk(mtx);
    teardown_intro_points();
    network_identity.generate();
    derive_network_id();
    last_migration_ms = now_ms();

#ifndef NDEBUG
    LogFile::getInstance().write(
        "Network identity rotated",
        "HiddenNodeManager::rotate_network_identity", INFO);
#endif
}

const PQIdentity& HiddenNodeManager::get_network_identity_bundle() const {
    return network_identity;
}

const std::array<char, NODE_ID_SIZE>&
HiddenNodeManager::get_network_id() const {
    return current_net_id;
}

// ---------------------------------------------------------------------------
// Cover traffic
// ---------------------------------------------------------------------------
bool HiddenNodeManager::should_send_cover() const {
    return (now_ms() - last_cover_ms) >=
           static_cast<int64_t>(COVER_TRAFFIC_INTERVAL_MS);
}

std::string HiddenNodeManager::generate_cover_cell() const {
    // Fixed-size random cell — indistinguishable from real data cells.
    return random_bytes(CIRCUIT_CELL_SIZE);
}

#ifdef DEMO_MODE
bool HiddenNodeManager::plan_fake_traffic_paths(
    const std::vector<node>& candidates,
    size_t min_hops,
    size_t max_hops) {
    std::lock_guard lk(mtx);
    if (!hidden_mode) {
        return false;
    }

    min_hops = std::max<size_t>(min_hops, CIRCUIT_MIN_HOPS);
    max_hops = std::max<size_t>(min_hops, max_hops);
    max_hops = std::min<size_t>(max_hops, CIRCUIT_MAX_HOPS);

    std::vector<node> eligible;
    std::unordered_set<std::string> seen_ids;
    eligible.reserve(candidates.size());
    for (const auto& candidate : candidates) {
        if (candidate.get_ip() == 0 || candidate.get_port() == 0 ||
            candidate.get_public_key().empty()) {
            continue;
        }

        const std::string candidate_id_hex = id_to_hex(candidate.get_id());
        if (candidate_id_hex.empty() ||
            candidate.get_id() == current_net_id ||
            !seen_ids.insert(candidate_id_hex).second) {
            continue;
        }
        eligible.push_back(candidate);
    }

    if (eligible.size() < (min_hops * 2U)) {
        fake_send_path.clear();
        fake_return_path.clear();
        fake_traffic_active = false;
        return false;
    }

    secure_shuffle_nodes(eligible);
    const size_t usable_nodes = std::min(eligible.size(), max_hops * 2U);
    const size_t send_hops =
        random_range_inclusive(min_hops, std::min(max_hops, usable_nodes - min_hops));
    const size_t return_hops =
        random_range_inclusive(min_hops, std::min(max_hops, usable_nodes - send_hops));
    if (send_hops < min_hops || return_hops < min_hops ||
        (send_hops + return_hops) > usable_nodes) {
        fake_send_path.clear();
        fake_return_path.clear();
        fake_traffic_active = false;
        return false;
    }

    fake_send_path.assign(eligible.begin(), eligible.begin() + static_cast<std::ptrdiff_t>(send_hops));
    fake_return_path.assign(eligible.begin() + static_cast<std::ptrdiff_t>(send_hops),
                            eligible.begin() + static_cast<std::ptrdiff_t>(send_hops + return_hops));
    fake_traffic_tag = sha256::hash(
        hidden_identity.serialize_public_bundle() + std::to_string(now_ms())).substr(0U, 16U);
    fake_traffic_sequence = 0;
    fake_traffic_active = true;
    return true;
}

void HiddenNodeManager::clear_fake_traffic_paths() {
    std::lock_guard lk(mtx);
    fake_send_path.clear();
    fake_return_path.clear();
    fake_traffic_tag.clear();
    fake_traffic_sequence = 0;
    fake_traffic_active = false;
}

bool HiddenNodeManager::get_fake_traffic_paths(std::vector<node>& send_path,
                                               std::vector<node>& return_path) const {
    std::lock_guard lk(mtx);
    if (!fake_traffic_active || fake_send_path.empty() || fake_return_path.empty()) {
        return false;
    }

    send_path = fake_send_path;
    return_path = fake_return_path;
    return true;
}

std::string HiddenNodeManager::next_fake_traffic_payload(const std::string& direction) {
    std::lock_guard lk(mtx);
    ++fake_traffic_sequence;
    last_cover_ms = now_ms();
    return "hidden_node_fake_traffic|" + direction +
           "|tag=" + fake_traffic_tag +
           "|seq=" + std::to_string(fake_traffic_sequence);
}
#endif

// ---------------------------------------------------------------------------
// Hybrid encryption for hidden node:
//   output = kem_blob_len(2B) || kem_blob || aes_ciphertext
//
//   kem_blob = ML-KEM encapsulation to hidden public bundle
//   aes_ciphertext = AES-256-CTR( data, HKDF(shared_secret) )  (IV prepended)
// ---------------------------------------------------------------------------
std::string HiddenNodeManager::encrypt_for_hidden(
    const std::string& data, const std::string& hidden_public_bundle) {
    std::string kem_blob;
    std::string shared_secret;
    if (!PQIdentity::encapsulate_to_bundle(hidden_public_bundle, kem_blob, shared_secret)) {
        return {};
    }

    const std::string aes_key = PQIdentity::hkdf_sha256(
        shared_secret, "hidden-node", "hidden-data", AES_KEY_SIZE);
    if (aes_key.empty()) {
        return {};
    }

    // AES-encrypt the data
    AES_wrapper aes;
    aes.set(aes_key);
    std::string ct = aes.encrypt(data);
    if (ct.empty()) return {};

    // Assemble
    uint16_t kem_len = static_cast<uint16_t>(kem_blob.size());
    uint16_t kem_len_n = htons(kem_len);
    std::string out;
    out.append(reinterpret_cast<const char*>(&kem_len_n), 2);
    out += kem_blob;
    out += ct;
    return out;
}

std::string HiddenNodeManager::decrypt_hidden_data(const std::string& blob) {
    if (blob.size() < 2) return {};

    uint16_t kem_len_n;
    std::memcpy(&kem_len_n, blob.data(), 2);
    uint16_t kem_len = ntohs(kem_len_n);

    if (blob.size() < 2u + kem_len) return {};

    std::string kem_blob = blob.substr(2, kem_len);
    std::string aes_ct   = blob.substr(2 + kem_len);

    std::string shared_secret;
    if (!hidden_identity.decapsulate(kem_blob, shared_secret)) {
        return {};
    }

    std::string aes_key = PQIdentity::hkdf_sha256(
        shared_secret, "hidden-node", "hidden-data", AES_KEY_SIZE);
    if (aes_key.size() != AES_KEY_SIZE) return {};

    // Decrypt data
    AES_wrapper aes;
    aes.set(aes_key);
    return aes.decrypt(aes_ct);
}

std::string HiddenNodeManager::build_introduce_envelope(
    const IntroduceEnvelope& intro,
    const PQIdentity& client_temp_identity) {
    const std::string transcript = build_hidden_transcript({
        "HINTRO",
        intro.client_temp_public_bundle,
        intro.hidden_service_id_hex,
        intro.rendezvous_id_hex,
        intro.rendezvous_public_bundle,
        std::to_string(intro.rendezvous_ip),
        std::to_string(intro.rendezvous_port),
        intro.nonce_hex,
        std::to_string(intro.challenge_timestamp_ms)
    });

    std::string encoded = "HINTRO|";
    append_len_prefixed(encoded, intro.client_temp_public_bundle);
    append_len_prefixed(encoded, intro.hidden_service_id_hex);
    append_len_prefixed(encoded, intro.rendezvous_id_hex);
    append_len_prefixed(encoded, intro.rendezvous_public_bundle);
    append_len_prefixed(encoded, std::to_string(intro.rendezvous_ip));
    append_len_prefixed(encoded, std::to_string(intro.rendezvous_port));
    append_len_prefixed(encoded, intro.nonce_hex);
    append_len_prefixed(encoded, std::to_string(intro.challenge_timestamp_ms));
    append_len_prefixed(encoded, client_temp_identity.sign_message(transcript));
    return encoded;
}

std::string read_len_prefixed_field(const std::string& input, size_t& pos) {
    if (pos >= input.size()) {
        return {};
    }

    size_t sep = input.find(':', pos);
    if (sep == std::string::npos) {
        return {};
    }

    const size_t len = static_cast<size_t>(std::stoul(input.substr(pos, sep - pos)));
    pos = sep + 1;
    if (pos + len > input.size()) {
        return {};
    }
    std::string value = input.substr(pos, len);
    pos += len;
    return value;
}

bool HiddenNodeManager::parse_introduce_envelope(
    const std::string& encoded,
    IntroduceEnvelope& out) {
    if (encoded.rfind("HINTRO|", 0) != 0) {
        return false;
    }

    size_t pos = 7;
    out.client_temp_public_bundle = read_len_prefixed_field(encoded, pos);
    out.hidden_service_id_hex = read_len_prefixed_field(encoded, pos);
    out.rendezvous_id_hex = read_len_prefixed_field(encoded, pos);
    out.rendezvous_public_bundle = read_len_prefixed_field(encoded, pos);
    const std::string rp_ip = read_len_prefixed_field(encoded, pos);
    const std::string rp_port = read_len_prefixed_field(encoded, pos);
    out.nonce_hex = read_len_prefixed_field(encoded, pos);
    const std::string ts = read_len_prefixed_field(encoded, pos);
    out.signature = read_len_prefixed_field(encoded, pos);
    if (out.client_temp_public_bundle.empty() ||
        out.hidden_service_id_hex.empty() ||
        out.rendezvous_id_hex.empty() ||
        out.rendezvous_public_bundle.empty() ||
        rp_ip.empty() ||
        rp_port.empty() ||
        out.nonce_hex.empty() ||
        ts.empty() ||
        out.signature.empty()) {
        return false;
    }
    out.rendezvous_ip = static_cast<uint32_t>(std::stoul(rp_ip));
    out.rendezvous_port = static_cast<uint16_t>(std::stoul(rp_port));
    out.challenge_timestamp_ms = std::stoll(ts);
    return pos == encoded.size();
}

bool HiddenNodeManager::validate_introduce_envelope(
    const IntroduceEnvelope& intro,
    const std::string& expected_hidden_service_id_hex,
    const int64_t now_ms_value) {
    if (intro.hidden_service_id_hex != expected_hidden_service_id_hex) {
        return false;
    }
    if (intro.rendezvous_ip == 0 || intro.rendezvous_port == 0) {
        return false;
    }

    const int64_t age_ms = now_ms_value - intro.challenge_timestamp_ms;
    const int64_t window_ms =
        static_cast<int64_t>(BOOTSTRAP_CHALLENGE_WINDOW_SEC) * 1000;
    if (age_ms < -window_ms || age_ms > window_ms) {
        return false;
    }

    const std::string transcript = build_hidden_transcript({
        "HINTRO",
        intro.client_temp_public_bundle,
        intro.hidden_service_id_hex,
        intro.rendezvous_id_hex,
        intro.rendezvous_public_bundle,
        std::to_string(intro.rendezvous_ip),
        std::to_string(intro.rendezvous_port),
        intro.nonce_hex,
        std::to_string(intro.challenge_timestamp_ms)
    });
    return PQIdentity::verify_message(
        transcript,
        intro.signature,
        intro.client_temp_public_bundle);
}

std::string HiddenNodeManager::derive_rendezvous_session_key(
    const IntroduceEnvelope& intro,
    const std::string& hidden_service_public_bundle) {
    const std::string transcript = build_hidden_transcript({
        "HSESS",
        intro.client_temp_public_bundle,
        hidden_service_public_bundle,
        intro.hidden_service_id_hex,
        intro.rendezvous_id_hex,
        intro.rendezvous_public_bundle,
        std::to_string(intro.rendezvous_ip),
        std::to_string(intro.rendezvous_port),
        intro.nonce_hex,
        std::to_string(intro.challenge_timestamp_ms)
    });
    const std::string secret = sha256::hash(transcript);
    return PQIdentity::hkdf_sha256(
        secret,
        intro.nonce_hex,
        "hidden-rendezvous-session",
        AES_KEY_SIZE);
}

// ---------------------------------------------------------------------------
// Descriptor
// ---------------------------------------------------------------------------
std::string HiddenNodeManager::create_descriptor() const {
    std::lock_guard lk(mtx);
    std::ostringstream ss;
    ss << "HIDDEN_DESC|";
    ss << hidden_identity.serialize_public_bundle();
    for (const auto& ip : intro_points) {
        if (!ip.active) continue;
        ss << "|" << id_to_hex(ip.node_id)
           << "|" << ip.ip
           << "|" << ip.port;
    }
    return ss.str();
}

// ---------------------------------------------------------------------------
// Bandwidth-aware relay selection (delegates to CircuitManager)
// ---------------------------------------------------------------------------
std::vector<node> HiddenNodeManager::select_high_bw_relays(
    const std::vector<std::pair<node, uint32_t>>& candidates,
    size_t count) {
    return CircuitManager::select_relays(candidates, count);
}

void HiddenNodeManager::start()       { running = true;  }
void HiddenNodeManager::stop()        { running = false; }
bool HiddenNodeManager::is_running() const { return running.load(); }

} // namespace protocol
