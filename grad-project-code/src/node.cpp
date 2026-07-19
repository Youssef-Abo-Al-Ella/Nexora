#include<node.h>
#include<log.h>
#include<cstdint>
#include<array>
#include<string>
#include <sstream>
#include <iomanip>
#include<winsock2.h>
#include<ws2tcpip.h>
#include<windows.h>
#include <charconv>

void node::set_node_id(std::array<char, 32> id) noexcept {
	node_id = id;
}

std::uint32_t node::get_ip() const noexcept
{
	return ip;
}

std::uint32_t node::get_ip_net_order() const noexcept
{
	return htonl(ip); 
}

std::uint16_t node::get_port() const noexcept
{
	return port;
}

std::uint16_t node::get_port_net_order() const noexcept
{
	return htons(port);
}

auto node::get_id() const noexcept  -> std::array<char, 32> {
	return node_id;
}


const std::string& node::get_AES_key() const noexcept
{
	return AES_key;
}

const std::string& node::get_public_key() const noexcept
{
	return public_key;
}

std::time_t node::get_last_seen() const noexcept
{
	return last_seen;
}

node node::from_string(const std::string& data) {
    node n;
    size_t pos = 0, next = data.find('|', pos);
    if (next == std::string::npos) {
#ifndef NDEBUG
        LogFile::getInstance().write("Malformed node string", "node::from_string", LDEBUG);
#endif // !NDEBUG
        return n;
    }
    // --- ip ---
    n.ip = static_cast<uint32_t>(std::stoul(data.substr(pos, next - pos)));

    // --- port ---
    pos = next + 1;
    next = data.find('|', pos);
    if (next == std::string::npos) {
#ifndef NDEBUG
        LogFile::getInstance().write("Malformed node string", "node::from_string", LDEBUG);
#endif // !NDEBUG
        return n;
    };
    n.port = static_cast<uint16_t>(std::stoul(data.substr(pos, next - pos)));

    // --- id hex ---
    pos = next + 1;
    next = data.find('|', pos);
    if (next == std::string::npos) {
#ifndef NDEBUG
        LogFile::getInstance().write("Malformed node string", "node::from_string", LDEBUG);
#endif // !NDEBUG
        return n;
    };
    const std::string_view idhex(data.c_str() + pos, next - pos);
    if (idhex.size() != 64) throw std::runtime_error("Bad id length");

    for (size_t i = 0; i < 32; ++i) {
        unsigned int val;
        std::from_chars(idhex.data() + i * 2, idhex.data() + i * 2 + 2, val, 16);
        n.node_id[i] = static_cast<char>(val);
    }

    // --- AES key ---
    pos = next + 1;
    next = data.find('|', pos);
    if (next == std::string::npos) {
#ifndef NDEBUG
        LogFile::getInstance().write("Malformed node string", "node::from_string", LDEBUG);
#endif // !NDEBUG
        return n;
    };
    size_t aes_len = std::stoul(data.substr(pos, next - pos));

    pos = next + 1;
    n.AES_key.assign(data.data() + pos, aes_len);

    // move pos to after aes key + '|'
    pos += aes_len + 1;

    // --- Public key ---
    next = data.find('|', pos);
    if (next == std::string::npos) {
#ifndef NDEBUG
        LogFile::getInstance().write("Malformed node string", "node::from_string", LDEBUG);
#endif // !NDEBUG
        return n;
    };
    size_t pub_len = std::stoul(data.substr(pos, next - pos));

    pos = next + 1;
    n.public_key.assign(data.data() + pos, pub_len);

    // move pos to after pub key + '|'
    pos += pub_len + 1;

    // --- last seen ---
    n.last_seen = static_cast<std::time_t>(std::stoll(data.substr(pos)));

    return n;
}


void node::set_ip(std::uint32_t new_ip) noexcept
{
	ip = new_ip;
}

void node::set_ip(std::string new_ip) noexcept
{

    inet_pton(AF_INET, new_ip.c_str(), &ip);
	ip = ntohl(ip); // store in host order for easier manipulation and display
}

void node::set_port(std::uint16_t new_port) noexcept
{
	port = new_port;
}

void node::set_port(std::string new_port)
{
    port = std::stoi(new_port);
}

void node::set_AES_key(std::string key) noexcept
{
	AES_key = std::move(key);
}

void node::set_public_key(std::string key) noexcept
{
	public_key = std::move(key);
}

void node::set_last_seen(std::time_t t) noexcept
{
	last_seen = t;
}

bool node::operator==(const node& o) const noexcept {
    return node_id == o.node_id;
}

bool node::operator<(const node& o) const noexcept {
    return node_id < o.node_id;
}

std::string node::ip_to_string() const
{
	std::uint8_t bytes[4];
	bytes[0] = (ip >> 24) & 0xFF; //shift right 24 bits and mask with 0xFF	note that ip is not changed here
	bytes[1] = (ip >> 16) & 0xFF;
	bytes[2] = (ip >> 8) & 0xFF;
	bytes[3] = ip & 0xFF;
	std::string result;
	for (unsigned i = 0; i < 4; ++i)
	{
		result += std::to_string(bytes[i]);
		if (i != 3)
			result += ".";
	}
	return result;
}

std::string node::endpoint_string() const
{
	return ip_to_string() + ":" + std::to_string(port);
}

bool node::operator<(const std::array<char, 32>& id) const noexcept {
    return node_id < id;
}
bool operator<(const std::array<char, 32>& id, const node& n) noexcept {
    return id < n.node_id;
}

std::string node::to_string() const {
    // Simple serialization:
    // ip|port|id_hex|AES_len|AES_key|pub_len|pub_key|last_seen
    std::ostringstream ss;

    ss << ip << "|"
        << port << "|";

    // ID as hex
    for (auto c : node_id) {
        ss << std::hex << std::setw(2) << std::setfill('0')
            << (static_cast<unsigned int>(static_cast<unsigned char>(c)));
    }
    ss << std::dec << "|";

    ss << AES_key.size() << "|" << AES_key
        << "|" << public_key.size() << "|" << public_key
        << "|" << last_seen;

    return ss.str();
}
