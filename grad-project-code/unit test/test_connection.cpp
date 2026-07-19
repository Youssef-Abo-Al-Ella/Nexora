#include <DHT/DHTManager.h>

#include <crypto.h>
#include <resources.h>
#include <udp_sock.h>
#include <utils.h>
#include <DHT/KeyManager.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <limits>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr char kBootstrapResource[] = "TEST_CONNECTION_BOOTSTRAP";
constexpr char kBootstrapKey[] = "test_connection_bootstrap_key_32";
constexpr std::chrono::minutes kConnectionWindow{ 5 };
static_assert(sizeof(kBootstrapKey) - 1 == 32, "bootstrap key must be 32 bytes");

struct BootstrapInfo {
    std::array<char, 32> host_dht_id{};
    std::array<char, 32> child_dht_id{};
    std::string lookup_salt;
    std::string host_endpoint;
    std::string rsa_public_key;
    std::array<char, 32> child_seed{};
};

std::string generate_lookup_salt() {
    const auto salt_seed = lt::dht::ed25519_create_seed();
    return to_hex(salt_seed);
}

std::string trim_token(std::string text) {
    const auto is_trim_char = [](char c) {
        return c == '\0' || c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };

    size_t begin = 0;
    while (begin < text.size() && is_trim_char(text[begin])) {
        ++begin;
    }

    size_t end = text.size();
    while (end > begin && is_trim_char(text[end - 1])) {
        --end;
    }

    return text.substr(begin, end - begin);
}

std::string endpoint_to_string(unsigned int ip, unsigned short port) {
    in_addr addr{};
    addr.s_addr = ip;

    char ip_buf[INET_ADDRSTRLEN] = { 0 };
    inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf));
    return std::string(ip_buf) + ":" + std::to_string(ntohs(port));
}

bool parse_endpoint(const std::string& endpoint, ip_info& peer) {
    const size_t colon = endpoint.find(':');
    if (colon == std::string::npos) {
        return false;
    }

    const std::string ip_text = endpoint.substr(0, colon);
    const std::string port_text = endpoint.substr(colon + 1);

    int parsed_port = 0;
    try {
        parsed_port = std::stoi(port_text);
    }
    catch (...) {
        return false;
    }

    if (parsed_port <= 0 || parsed_port > 65535) {
        return false;
    }

    in_addr addr{};
    if (inet_pton(AF_INET, ip_text.c_str(), &addr) != 1) {
        return false;
    }

    peer.ip = addr.s_addr;
    peer.port = static_cast<unsigned short>(htons(static_cast<unsigned short>(parsed_port)));
    return true;
}

std::optional<std::string> normalize_record_endpoint(const DHTManager::DHTRecord& record) {
    const std::string endpoint = record.ip + ":" + std::to_string(record.port);
    ip_info probe{};
    if (parse_endpoint(endpoint, probe)) {
        return endpoint;
    }

    if (record.ip.empty() || !std::all_of(record.ip.begin(), record.ip.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        return std::nullopt;
    }

    unsigned long ip_raw = 0;
    try {
        ip_raw = std::stoul(record.ip);
    }
    catch (...) {
        return std::nullopt;
    }

    in_addr addr{};
    char ip_buf[INET_ADDRSTRLEN] = { 0 };

    // Try network-order interpretation first.
    addr.s_addr = ip_raw;
    if (inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf)) != nullptr) {
        const std::string normalized = std::string(ip_buf) + ":" + std::to_string(record.port);
        if (parse_endpoint(normalized, probe)) {
            return normalized;
        }
    }

    // Fallback for host-order encoded numeric IPs.
    addr.s_addr = htonl(ip_raw);
    if (inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf)) != nullptr) {
        const std::string normalized = std::string(ip_buf) + ":" + std::to_string(record.port);
        if (parse_endpoint(normalized, probe)) {
            return normalized;
        }
    }

    return std::nullopt;
}

std::string serialize_bootstrap(const BootstrapInfo& info) {
    std::ostringstream out;
    out << "version=1\n"
        << "host_dht_id=" << to_hex(info.host_dht_id) << "\n"
        << "child_dht_id=" << to_hex(info.child_dht_id) << "\n"
        << "lookup_salt_len=" << info.lookup_salt.size() << "\n"
        << info.lookup_salt << "\n"
        << "host_endpoint_len=" << info.host_endpoint.size() << "\n"
        << info.host_endpoint << "\n"
        << "rsa_public_key_len=" << info.rsa_public_key.size() << "\n"
        << info.rsa_public_key << "\n"
        << "child_seed_hex=" << to_hex(info.child_seed) << "\n";
    return out.str();
}

bool read_length_prefixed_block(const std::string& blob,
                                const std::string& marker,
                                size_t& pos,
                                std::string& out) {
    const size_t marker_pos = blob.find(marker, pos);
    if (marker_pos == std::string::npos) {
        return false;
    }

    const size_t value_start = marker_pos + marker.size();
    const size_t len_end = blob.find('\n', value_start);
    if (len_end == std::string::npos) {
        return false;
    }

    size_t len = 0;
    try {
        len = static_cast<size_t>(std::stoul(blob.substr(value_start, len_end - value_start)));
    }
    catch (...) {
        return false;
    }

    const size_t data_start = len_end + 1;
    if (data_start + len > blob.size()) {
        return false;
    }

    out.assign(blob.data() + data_start, len);
    pos = data_start + len;
    if (pos < blob.size() && blob[pos] == '\n') {
        ++pos;
    }
    return true;
}

bool parse_bootstrap(const std::string& blob, BootstrapInfo& info) {
    size_t pos = 0;
    while (pos < blob.size() && (blob[pos] == '\0' || blob[pos] == '\r' || blob[pos] == '\n' || blob[pos] == ' ' || blob[pos] == '\t')) {
        ++pos;
    }

    if (blob.compare(pos, std::string("version=1\n").size(), "version=1\n") != 0) {
        return false;
    }

    pos += std::string("version=1\n").size();

    const std::string id_marker = "host_dht_id=";
    const size_t id_pos = blob.find(id_marker, pos);
    if (id_pos == std::string::npos) {
        return false;
    }
    const size_t id_end = blob.find('\n', id_pos);
    if (id_end == std::string::npos) {
        return false;
    }
    const std::string id_hex = trim_token(blob.substr(id_pos + id_marker.size(), id_end - (id_pos + id_marker.size())));
    std::vector<char> id_bytes;
    if (!from_hex(id_hex, id_bytes) || id_bytes.size() != info.host_dht_id.size()) {
        return false;
    }
    std::copy(id_bytes.begin(), id_bytes.end(), info.host_dht_id.begin());

    pos = id_end + 1;
    const std::string child_id_marker = "child_dht_id=";
    const size_t child_id_pos = blob.find(child_id_marker, pos);
    if (child_id_pos == std::string::npos) {
        return false;
    }
    const size_t child_id_end = blob.find('\n', child_id_pos);
    if (child_id_end == std::string::npos) {
        return false;
    }
    const std::string child_id_hex = trim_token(blob.substr(child_id_pos + child_id_marker.size(), child_id_end - (child_id_pos + child_id_marker.size())));
    std::vector<char> child_id_bytes;
    if (!from_hex(child_id_hex, child_id_bytes) || child_id_bytes.size() != info.child_dht_id.size()) {
        return false;
    }
    std::copy(child_id_bytes.begin(), child_id_bytes.end(), info.child_dht_id.begin());

    pos = child_id_end + 1;
    std::string lookup_salt;
    if (!read_length_prefixed_block(blob, "lookup_salt_len=", pos, lookup_salt)) {
        return false;
    }
    info.lookup_salt = trim_token(lookup_salt);

    std::string endpoint;
    if (!read_length_prefixed_block(blob, "host_endpoint_len=", pos, endpoint)) {
        return false;
    }
    info.host_endpoint = endpoint;

    std::string rsa_pem;
    if (!read_length_prefixed_block(blob, "rsa_public_key_len=", pos, rsa_pem)) {
        return false;
    }
    info.rsa_public_key = rsa_pem;

    const std::string seed_marker = "child_seed_hex=";
    const size_t seed_pos = blob.find(seed_marker, pos);
    if (seed_pos == std::string::npos) {
        return false;
    }
    size_t seed_end = blob.find('\n', seed_pos);
    if (seed_end == std::string::npos) {
        seed_end = blob.size();
    }
    const std::string seed_hex = trim_token(blob.substr(seed_pos + seed_marker.size(), seed_end - (seed_pos + seed_marker.size())));
    std::vector<char> seed_bytes;
    if (!from_hex(seed_hex, seed_bytes) || seed_bytes.size() != info.child_seed.size()) {
        return false;
    }

    std::copy(seed_bytes.begin(), seed_bytes.end(), info.child_seed.begin());
    return true;
}

std::string default_peer_endpoint(const BootstrapInfo& info) {
    return info.host_endpoint;
}

void run_chat_loop(udp_sock& socket, ip_info peer_info) {
    char hello_buffer[BUFFER_SIZE] = { 0 };
    strncpy_s(hello_buffer, "TEST_CONNECTION_HELLO", _TRUNCATE);
    socket.send_data(hello_buffer, strnlen_s(hello_buffer, BUFFER_SIZE),
                     static_cast<unsigned int>(peer_info.ip),
                     static_cast<unsigned int>(peer_info.port));

    std::atomic<bool> running{ true };
    std::thread receiver([&]() {
        while (running.load()) {
            char recv_buffer[BUFFER_SIZE] = { 0 };
            unsigned int from_ip = 0;
            unsigned short from_port = 0;
            if (socket.recv_data(recv_buffer, &from_ip, &from_port)) {
                std::cout << "\n[peer " << endpoint_to_string(from_ip, from_port) << "] " << recv_buffer << "\n> ";
                std::cout.flush();
            }
            else {
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
            }
        }
    });

    std::cout << "Type messages and press Enter. Type /exit to quit.\n";
    for (;;) {
        std::cout << "> ";
        std::string message;
        if (!std::getline(std::cin, message)) {
            break;
        }

        if (message == "/exit") {
            break;
        }

        if (message.empty()) {
            continue;
        }

        char send_buffer[BUFFER_SIZE] = { 0 };
        strncpy_s(send_buffer, message.c_str(), _TRUNCATE);
        socket.send_data(send_buffer, strnlen_s(send_buffer, BUFFER_SIZE),
                         static_cast<unsigned int>(peer_info.ip),
                         static_cast<unsigned int>(peer_info.port));
    }

    running.store(false);
    if (receiver.joinable()) {
        receiver.join();
    }
}

int run_stage_copy(const std::string& target_exe) {
    auto& socket = udp_sock::get_instance();
    socket.enable_nat_traversal();

    unsigned public_ip = 0;
    unsigned short public_port = 0;
    const std::string public_endpoint = socket.get_public_address(&public_ip, &public_port);

    std::array<char, 32> host_seed = lt::dht::ed25519_create_seed();
    std::array<char, 32> child_seed = lt::dht::ed25519_create_seed();

    DHTManager manager(host_seed);
    KeyManager child_key_manager(child_seed);
    manager.start();

    constexpr int local_port = 6881;
    manager.nat_map(local_port);
    manager.announce();

    RSA_wrapper rsa;
    rsa.generate_rsa_key(2048);

    AES_wrapper aes;
    aes.set(std::string(kBootstrapKey, sizeof(kBootstrapKey) - 1));

    BootstrapInfo info{};
    info.host_dht_id = manager.get_id();
    info.child_dht_id = child_key_manager.pub_bytes();
    info.lookup_salt = generate_lookup_salt();
    info.host_endpoint = public_endpoint;
    info.rsa_public_key = rsa.pem_encode_key(rsa.get_pub_key(), true);
    info.child_seed = child_seed;

    ExeResourceManager resources;
    resources.set_aes_wrapper(&aes);
    const std::string payload = serialize_bootstrap(info);
    if (!resources.add_resource(kBootstrapResource, payload, false, target_exe)) {
        std::cerr << "Failed to stage bootstrap resource into copied exe\n";
        manager.stop();
        return 1;
    }

    std::cout << "Host DHT id: " << to_hex(info.host_dht_id) << "\n";
    std::cout << "Host endpoint: " << info.host_endpoint << "\n";
    std::cout << "Run the copied exe to read the bootstrap payload and continue.\n\n\n";

    std::cout << "Press Enter to start the chat";
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    std::cin.get();

    std::mutex result_mutex;
    std::condition_variable result_cv;
    std::optional<ip_info> peer;
    bool finished = false;

    const auto run_lookup = [&](std::chrono::seconds wait_budget) {
        {
            std::lock_guard<std::mutex> lock(result_mutex);
            finished = false;
        }

        manager.find(
            info.child_dht_id,
            [&](const DHTManager::DHTRecord& record) {
                std::cout << "Found peer record: " << record.ip << ":" << record.port << "\n";
                const auto normalized = normalize_record_endpoint(record);
                if (!normalized.has_value()) {
                    std::cout << "Ignoring malformed peer endpoint from DHT record\n";
                    return;
                }

                ip_info parsed_peer{};
                if (!parse_endpoint(*normalized, parsed_peer)) {
                    return;
                }

                {
                    std::lock_guard<std::mutex> lock(result_mutex);
                    peer = parsed_peer;
                }
                result_cv.notify_one();
            },
            [&]() {
                std::cout << "Find request finished\n";
                {
                    std::lock_guard<std::mutex> lock(result_mutex);
                    finished = true;
                }
                result_cv.notify_one();
            }
        );

        std::unique_lock<std::mutex> lock(result_mutex);
        result_cv.wait_for(lock, wait_budget, [&]() {
            return peer.has_value() || finished;
        });
        return peer.has_value();
    };

    std::cout << "Waiting for child endpoint via DHT. Start the copied exe now...\n";
    const auto deadline = std::chrono::steady_clock::now() + kConnectionWindow;
    while (!peer.has_value() && std::chrono::steady_clock::now() < deadline) {
        run_lookup(std::chrono::seconds(16));
    }

    if (!peer.has_value()) {
        std::cerr << "Did not receive child endpoint from DHT within timeout\n";
        manager.stop();
        return 1;
    }

    std::cout << "Punching NAT to child endpoint ...\n";
    socket.traverse_nat(*peer);
    run_chat_loop(socket, *peer);

    manager.stop();
    return 0;
}

int run_copy_mode() {
    AES_wrapper aes;
    aes.set(std::string(kBootstrapKey, sizeof(kBootstrapKey) - 1));

    ExeResourceManager resources;
    resources.set_aes_wrapper(&aes);
    std::string payload = resources.get_resource(kBootstrapResource, false);
    if (payload.empty()) {
        // Compatibility path for older staged copies that may have been encrypted.
        payload = resources.get_resource(kBootstrapResource, true);
    }
    if (payload.empty()) {
        std::cerr << "Bootstrap resource not found in this exe\n";
        return 1;
    }

    BootstrapInfo info{};
    if (!parse_bootstrap(payload, info)) {
        std::cerr << "Bootstrap resource is malformed\n";
        return 1;
    }

    std::cout << "Loaded bootstrap for host endpoint " << info.host_endpoint << "\n";
    std::cout << "Host DHT id: " << to_hex(info.host_dht_id) << "\n";

    auto& socket = udp_sock::get_instance();
    socket.enable_nat_traversal();

    DHTManager manager(info.child_seed);
    manager.start();
    constexpr int local_port = 6881;
    manager.nat_map(local_port);
    manager.announce();

    std::mutex result_mutex;
    std::condition_variable result_cv;
    std::optional<std::string> discovered_host_endpoint;
    bool finished = false;

    const auto run_lookup = [&](std::chrono::seconds wait_budget) {
        {
            std::lock_guard<std::mutex> lock(result_mutex);
            finished = false;
        }

        manager.find(
            info.host_dht_id,
            [&](const DHTManager::DHTRecord& record) {
                std::cout << "Found host record: " << record.ip << ":" << record.port << "\n";
                const auto normalized = normalize_record_endpoint(record);
                if (!normalized.has_value()) {
                    std::cout << "Ignoring malformed host endpoint from DHT record\n";
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(result_mutex);
                    discovered_host_endpoint = *normalized;
                }
                result_cv.notify_one();
            },
            [&]() {
                std::cout << "Find request finished\n";
                {
                    std::lock_guard<std::mutex> lock(result_mutex);
                    finished = true;
                }
                result_cv.notify_one();
            }
        );

        std::unique_lock<std::mutex> lock(result_mutex);
        result_cv.wait_for(lock, wait_budget, [&]() {
            return discovered_host_endpoint.has_value() || finished;
        });
        return discovered_host_endpoint.has_value();
    };

    const auto deadline = std::chrono::steady_clock::now() + kConnectionWindow;
    while (!discovered_host_endpoint.has_value() && std::chrono::steady_clock::now() < deadline) {
        run_lookup(std::chrono::seconds(16));
    }

    const std::string endpoint = discovered_host_endpoint.value_or(default_peer_endpoint(info));
    std::cout << "Using host endpoint: " << endpoint << "\n";

    ip_info peer{};
    if (!parse_endpoint(endpoint, peer)) {
        std::cerr << "Invalid endpoint format. Expected ip:port\n";
        manager.stop();
        return 1;
    }

    std::cout << "Punching NAT to " << endpoint << " ...\n";
    socket.traverse_nat(peer);
    run_chat_loop(socket, peer);

    manager.stop();
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    std::cout << "1 for parent, 2 for child :";
    char choise;
    std::cin >> choise;
    if (choise == '1') {
        return run_stage_copy("");
    }

    return run_copy_mode();
}
