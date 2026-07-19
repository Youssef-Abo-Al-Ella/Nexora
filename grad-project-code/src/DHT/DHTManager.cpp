#include <winsock2.h>
#include <ws2tcpip.h>
#include <ctime>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <optional>
#include <vector>

#include <DHT/DHTManager.h>

#include <iostream>
#include <libtorrent/alert_types.hpp>
#include <libtorrent/bencode.hpp>
#include <libtorrent/kademlia/item.hpp>
#include <udp_sock.h>
#include <log.h>

#pragma comment(lib, "ws2_32.lib")

namespace {
constexpr std::chrono::seconds kFindTimeout{ 15 };
constexpr std::chrono::seconds kCleanupInterval{ 1 };
constexpr std::time_t kRecordMaxAgeSeconds = 300;

template <typename ByteContainer>
std::string bytes_to_hex(const ByteContainer& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto value : bytes) {
        const auto byte = static_cast<unsigned char>(value);
        out.push_back(kHex[(byte >> 4) & 0x0F]);
        out.push_back(kHex[byte & 0x0F]);
    }
    return out;
}

std::string request_key(const std::array<char, 32>& id, const std::string& salt) {
    return bytes_to_hex(id) + "|" + bytes_to_hex(salt);
}

std::string alert_key(const std::array<char, 32>& key, const std::string& salt) {
    return bytes_to_hex(key) + "|" + bytes_to_hex(salt);
}

std::optional<std::string> normalize_ipv4_text(const std::string& ip_text) {
    in_addr addr{};
    if (inet_pton(AF_INET, ip_text.c_str(), &addr) == 1) {
        return ip_text;
    }

    if (ip_text.empty() || !std::all_of(ip_text.begin(), ip_text.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        return std::nullopt;
    }

    unsigned long ip_raw = 0;
    try {
        ip_raw = std::stoul(ip_text);
    }
    catch (...) {
        return std::nullopt;
    }

    addr.s_addr = ip_raw;
    char ip_buf[INET_ADDRSTRLEN] = { 0 };
    if (inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf)) == nullptr) {
        return std::nullopt;
    }

    return std::string(ip_buf);
}

bool parse_public_endpoint(const std::string& endpoint, std::string& ip_out, int& port_out) {
    const size_t sep = endpoint.find(':');
    if (sep == std::string::npos) {
        return false;
    }

    std::string ip = endpoint.substr(0, sep);
    int port = 0;
    try {
        port = std::stoi(endpoint.substr(sep + 1));
    }
    catch (...) {
        return false;
    }

    if (port < 1 || port > 65535) {
        return false;
    }

    const auto normalized_ip = normalize_ipv4_text(ip);
    if (!normalized_ip.has_value()) {
        return false;
    }

    ip_out = *normalized_ip;
    port_out = port;
    return true;
}

std::optional<DHTManager::DHTRecord> parse_record(const std::string& value) {
    const size_t ip_pos = value.find("ip:");
    const size_t port_pos = value.find("|port:");
    const size_t ts_pos = value.find("|ts:");

    if (ip_pos != 0 || port_pos == std::string::npos || ts_pos == std::string::npos || port_pos <= 3 || ts_pos <= port_pos + 6) {
        return std::nullopt;
    }

    DHTManager::DHTRecord record{};
    record.ip = value.substr(3, port_pos - 3);
    if (record.ip.empty()) {
        return std::nullopt;
    }

    const auto normalized_ip = normalize_ipv4_text(record.ip);
    if (!normalized_ip.has_value()) {
        return std::nullopt;
    }
    record.ip = *normalized_ip;

    const std::string port_text = value.substr(port_pos + 6, ts_pos - (port_pos + 6));
    const std::string ts_text = value.substr(ts_pos + 4);
    if (port_text.empty() || ts_text.empty()) {
        return std::nullopt;
    }

    int parsed_port = 0;
    try {
        parsed_port = std::stoi(port_text);
    }
    catch (...) {
        return std::nullopt;
    }

    if (parsed_port < 1 || parsed_port > 65535) {
        return std::nullopt;
    }

    std::time_t parsed_timestamp = 0;
    try {
        parsed_timestamp = static_cast<std::time_t>(std::stoll(ts_text));
    }
    catch (...) {
        return std::nullopt;
    }

    record.port = static_cast<std::uint16_t>(parsed_port);
    record.timestamp = parsed_timestamp;

    const std::time_t now = std::time(nullptr);
    if (now > record.timestamp && (now - record.timestamp) > kRecordMaxAgeSeconds) {
        return std::nullopt;
    }

    return record;
}

std::optional<std::string> decode_bencoded_string(const std::string& raw) {
    const size_t colon = raw.find(':');
    if (colon == std::string::npos || colon == 0) {
        return std::nullopt;
    }

    if (!std::all_of(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(colon), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        return std::nullopt;
    }

    size_t len = 0;
    try {
        len = static_cast<size_t>(std::stoul(raw.substr(0, colon)));
    }
    catch (...) {
        return std::nullopt;
    }

    const size_t data_start = colon + 1;
    if (data_start + len > raw.size()) {
        return std::nullopt;
    }

    return raw.substr(data_start, len);
}

std::optional<std::string> extract_payload(const lt::entry& item) {
    if (item.type() == lt::entry::string_t) {
        return item.string();
    }

    if (item.type() == lt::entry::preformatted_t) {
        const auto& bytes = item.preformatted();
        if (bytes.empty()) {
            return std::nullopt;
        }

        const std::string raw(bytes.begin(), bytes.end());
        if (auto decoded = decode_bencoded_string(raw); decoded.has_value()) {
            return decoded;
        }

        return raw;
    }

    return std::nullopt;
}
}

DHTManager::DHTManager(std::optional<std::array<char, 32>> seed_override)
    : session_(std::make_unique<LibtorrentSession>()),
    keys_(std::make_unique<KeyManager>(std::move(seed_override))),
    alerts_(std::make_unique<AlertDispatcher>(session_->get())),
    netmon_(std::make_unique<NetworkMonitor>()) {
}

DHTManager::~DHTManager() {
    stop();
}

void DHTManager::start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
        return;
    }

    alerts_->add_handler([this](lt::alert* alert) {
        if (!running_.load()) {
            return;
        }

        if (auto* p = lt::alert_cast<lt::dht_put_alert>(alert)) {
            LogFile::getInstance().write("DHT put success: " + p->message(), "DHTManager::start.alert", INFO);
        }
        else if (auto* g = lt::alert_cast<lt::dht_immutable_item_alert>(alert)) {
            LogFile::getInstance().write("DHT get result (immutable): " + g->message(), "DHTManager::start.alert", INFO);
        }
        else if (auto* g = lt::alert_cast<lt::dht_mutable_item_alert>(alert)) {
            LogFile::getInstance().write("DHT get result (mutable): " + g->message(), "DHTManager::start.alert", INFO);

            const auto payload = extract_payload(g->item);
            if (!payload.has_value()) {
                if (g->item.type() != lt::entry::undefined_t) {
                    LogFile::getInstance().write("DHT lookup payload type mismatch for key", "DHTManager::start.alert", LERROR);
                }
                return;
            }

            auto parsed = parse_record(*payload);
            if (!parsed) {
                LogFile::getInstance().write("DHT lookup parse failed: " + *payload, "DHTManager::start.alert", LERROR);
                return;
            }

            const std::string key = alert_key(g->key, g->salt);
            const std::string endpoint_key = parsed->ip + ":" + std::to_string(parsed->port);

            ResultCallback on_result;
            {
                std::lock_guard<std::mutex> lock(callbacks_mutex_);
                auto it = pending_.find(key);
                if (it == pending_.end() || it->second.completed || !it->second.on_result) {
                    return;
                }

                const auto inserted = it->second.seen.insert(endpoint_key).second;
                if (!inserted) {
                    return;
                }

                on_result = it->second.on_result;
            }

            if (!on_result) {
                return;
            }

            on_result(*parsed);
        }
        else if (auto* m = lt::alert_cast<lt::portmap_alert>(alert)) {
            LogFile::getInstance().write("NAT mapping success: external UDP port " + std::to_string(m->external_port), "DHTManager::start.alert", INFO);
        }
        else if (auto* e = lt::alert_cast<lt::portmap_error_alert>(alert)) {
            LogFile::getInstance().write("NAT mapping failure: " + e->message(), "DHTManager::start.alert", LERROR);
        }
    });

    alerts_->start();

    cleanup_thread_ = std::thread(&DHTManager::cleanup_loop, this);

    netmon_->set_callback([this]() {
        if (!running_.load()) {
            return;
        }

        on_network_change();
    });
    netmon_->start();
}

void DHTManager::stop() {
    if (!running_.exchange(false)) {
        return;
    }

    cleanup_cv_.notify_all();
    if (cleanup_thread_.joinable()) {
        cleanup_thread_.join();
    }

    std::vector<DoneCallback> done_callbacks;
    {
        std::lock_guard<std::mutex> lock(callbacks_mutex_);
        done_callbacks.reserve(pending_.size());
        for (auto& it : pending_) {
            if (!it.second.completed && it.second.on_done) {
                it.second.completed = true;
                done_callbacks.push_back(std::move(it.second.on_done));
            }
        }
        pending_.clear();
    }

    for (auto& on_done : done_callbacks) {
        on_done();
    }

    netmon_->stop();
    alerts_->stop();
    session_->stop();
}

void DHTManager::announce() {
    if (!running_.load()) {
        return;
    }

    std::string public_ip;
    int port_int = 0;

    // Prefer the actual public endpoint of the UDP chat socket, since peers
    // use that socket for traversal and messaging.
    {
        udp_sock& socket = udp_sock::get_instance();
        const std::string endpoint = socket.get_public_address();
        if (parse_public_endpoint(endpoint, public_ip, port_int)) {
            std::lock_guard<std::mutex> lock(state_mutex_);
            current_public_ip_ = public_ip;
            announced_port_ = port_int;
        }
    }

    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (public_ip.empty()) {
            public_ip = current_public_ip_;
        }
        if (port_int <= 0) {
            port_int = announced_port_;
        }
    }

    if (public_ip.empty() || port_int <= 0) {
        const std::string value = fetch_public_ip();
        if (!parse_public_endpoint(value, public_ip, port_int)) {
            return;
        }

        if (port_int < 1 || port_int > 65535) {
            return;
        }

        std::lock_guard<std::mutex> lock(state_mutex_);
        current_public_ip_ = public_ip;
        announced_port_ = port_int;
    }

    if (port_int < 1 || port_int > 65535) return;
    const std::uint16_t port = static_cast<std::uint16_t>(port_int);

    const std::time_t now = std::time(nullptr);

    const std::string record =
        "ip:" + public_ip +
        "|port:" + std::to_string(port) +
        "|ts:" + std::to_string(now);

    session_->get().dht_put_item(
        keys_->pub_bytes(),
        [this, record](lt::entry& item,
            std::array<char, 64>& sig,
            std::int64_t& seq,
            const std::string& salt)
        {
            item = record;

            std::vector<char> encoded;
            lt::bencode(std::back_inserter(encoded), item);

            const lt::dht::sequence_number next_seq(seq + 1);

            const auto signature = lt::dht::sign_mutable_item(
                lt::span<char const>(encoded.data(), encoded.size()),
                lt::span<char const>(salt.data(), salt.size()),
                next_seq,
                keys_->pub(),
                keys_->sec());

            sig = signature.bytes;
            seq = next_seq.value;
        }
    );
}

void DHTManager::find(const std::array<char, 32>& id,
                      ResultCallback on_result,
                      DoneCallback on_done,
                      const std::string& salt) {
    if (!running_.load()) {
        if (on_done) {
            on_done();
        }
        return;
    }

    const std::string key = request_key(id, salt);

    DoneCallback replaced_done;
    {
        std::lock_guard<std::mutex> lock(callbacks_mutex_);
        auto it = pending_.find(key);
        if (it != pending_.end()) {
            if (!it->second.completed) {
                it->second.completed = true;
                replaced_done = std::move(it->second.on_done);
            }
            it->second = PendingRequest{
                std::move(on_result),
                std::move(on_done),
                std::chrono::steady_clock::now(),
                {},
                false
            };
        }
        else {
            pending_.emplace(key, PendingRequest{
                std::move(on_result),
                std::move(on_done),
                std::chrono::steady_clock::now(),
                {},
                false
            });
        }
    }

    if (replaced_done) {
        replaced_done();
    }

    LogFile::getInstance().write("Issuing async DHT find request", "DHTManager::find", INFO);

    session_->get().dht_get_item(id, salt);
}

void DHTManager::cleanup_loop() {
    while (running_.load()) {
        std::unique_lock<std::mutex> lock(cleanup_cv_mutex_);
        cleanup_cv_.wait_for(lock, kCleanupInterval, [this]() {
            return !running_.load();
        });
        lock.unlock();

        if (!running_.load()) {
            break;
        }

        expire_pending_requests();
    }
}

void DHTManager::expire_pending_requests() {
    const auto now = std::chrono::steady_clock::now();
    std::vector<DoneCallback> expired;

    {
        std::lock_guard<std::mutex> lock(callbacks_mutex_);
        for (auto it = pending_.begin(); it != pending_.end();) {
            if ((now - it->second.start) > kFindTimeout) {
                if (!it->second.completed && it->second.on_done) {
                    it->second.completed = true;
                    expired.push_back(std::move(it->second.on_done));
                }
                it = pending_.erase(it);
            }
            else {
                ++it;
            }
        }
    }

    for (auto& on_done : expired) {
        on_done();
    }
}

bool DHTManager::nat_map(unsigned short port) 
{


    const int mapped_port = session_->setup_nat(port);
    if (mapped_port < 0) {
#ifndef NDEBUG
        LogFile::getInstance().write("Failed to setup NAT mapping for the modem", "DHTManager::announce", LERROR);
#endif // !NDEBUG
		return false;
    }
    const std::string value = fetch_public_ip();
    const auto sep = value.find(':');
    if (sep == std::string::npos) {
        return false;
    }
    std::string public_ip = value.substr(0, sep);
    const auto normalized_ip = normalize_ipv4_text(public_ip);
    if (!normalized_ip.has_value()) {
        return false;
    }
    public_ip = *normalized_ip;

    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        announced_port_ = port;
        current_public_ip_ = public_ip;
    }
    return true;
}

std::array<char, 32> DHTManager::get_id() const {
    return keys_->pub_bytes();
}

bool DHTManager::is_running() const {
    return running_.load();
}

std::string DHTManager::get_public_ip() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return current_public_ip_;
}

int DHTManager::get_announced_port() const {
    std::lock_guard<std::mutex> lock(state_mutex_);
    return announced_port_;
}

void DHTManager::on_network_change() {
#ifndef NDEBUG
    LogFile::getInstance().write("network change detected", "DHTManager::on_network_change", INFO);
#endif // !NDEBUG
    unsigned short port = 0;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        port = static_cast<unsigned short>(announced_port_);
    }

    if (port <= 0) {
        return;
    }

    if (!nat_map(port)) {
#ifndef NDEBUG
        LogFile::getInstance().write("failed to remap NAT after network change", "DHTManager::on_network_change", LERROR);
#endif // !NDEBUG
        return;
    }

    announce();
}

std::string DHTManager::fetch_public_ip() const {
    udp_sock& socket = udp_sock::get_instance();
    return socket.get_public_address();
}
