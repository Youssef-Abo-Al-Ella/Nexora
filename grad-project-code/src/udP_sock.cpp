#include <udp_sock.h>
#include <ob_strings.h>
#include <SocketAPIs.h>
#include <log.h>
#include <DHT/DHTManager.h>
#include <protocol/timing_guard.h>

#include <windows.h>
#include <winsock2.h>
#include <windef.h>
#include <ws2tcpip.h>
#include <windns.h>

#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <cassert>
#include <random>
#include <algorithm>
#include <array>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "Ws2_32.lib") // harmless even though we use runtime-loaded functions; keeps headers happy
#pragma comment(lib, "Dnsapi.lib")
// Minimal NAT hole-punching implementation (send packets to peer for a short period)

namespace {
std::string wide_to_narrow(const wchar_t* value) {
	if (!value) return {};
	const int length = WideCharToMultiByte(CP_ACP, 0, value, -1, nullptr, 0, nullptr, nullptr);
	if (length <= 0) return {};
	std::string result(static_cast<size_t>(length - 1), '\0');
	WideCharToMultiByte(CP_ACP, 0, value, -1, result.data(), length, nullptr, nullptr);
	return result;
}

bool normalize_outbound_packet(const char* data,
							   const size_t len,
							   std::array<char, BUFFER_SIZE>& out) {
	if (!data || len == 0 || len > BUFFER_SIZE) {
		return false;
	}

	std::memcpy(out.data(), data, len);
	size_t padding_offset = len;
	if (len < BUFFER_SIZE) {
		out[padding_offset] = '\0';
		++padding_offset;
	}
	if (padding_offset >= BUFFER_SIZE) {
		return true;
	}

	const std::string padding = protocol::random_bytes(BUFFER_SIZE - padding_offset);
	if (padding.size() != (BUFFER_SIZE - padding_offset)) {
		return false;
	}

	std::memcpy(out.data() + padding_offset, padding.data(), padding.size());
	return true;
}
} // namespace

udp_sock& udp_sock::get_instance(DHTManager* upnp)
{
	static udp_sock* instance = nullptr;
	if (!instance) {
        instance = new udp_sock(upnp);
	}
	return *instance;
}

udp_sock::udp_sock(DHTManager* upnp) : sock(MYSOCK_DGRAM) {
	// Can't rely on base class private members; initialize our own members only.
	nat_traversal_enabled = 0;
	public_ip_info.ip = 0;
	public_ip_info.port = 0;


	typedef decltype(socket)* socket_t;
	typedef decltype(WSAStartup)* wsastartup_t;
	typedef decltype(bind)* bind_t;
	typedef decltype(closesocket)* closesocket_t;

	socket_t socket = reinterpret_cast<socket_t>(SocketAPIs::socket());
	wsastartup_t WSAStartup = reinterpret_cast<wsastartup_t>(SocketAPIs::WSAStartup());
	bind_t bind = reinterpret_cast<bind_t>(SocketAPIs::bind());
	closesocket_t closesocket = reinterpret_cast<closesocket_t>(SocketAPIs::closesocket());

	bool repeat;
	do {
		repeat = false;
		WSADATA wsaData;
		int result = WSAStartup(MAKEWORD(2, 2), &wsaData); // Initialize Winsock

		sockfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		if (sockfd == INVALID_SOCKET) {
          repeat = true;
#ifndef NDEBUG
			LogFile::getInstance().write("Failed to create socket. Error: ",
				"udp_sock::udp::sock" + std::to_string(WSAGetLastError()), LERROR);
			APPEXIT
#endif
		}


		sockaddr_in localAddr{};
		localAddr.sin_family = AF_INET;
		localAddr.sin_addr.s_addr = INADDR_ANY; // all local interfaces
		localAddr.sin_port = 0; // let the OS assign a port
		if (bind(sockfd, (sockaddr*)&localAddr, sizeof(localAddr))) {
			repeat = true;
		}
		if (repeat) {
			Sleep(1000); // wait before retrying
			closesocket(sockfd);
		}
	} while (repeat);

	sockaddr_in assignedAddr{};
	int addrLen = sizeof(assignedAddr);

	typedef decltype(::getsockname)* getsockname_t;
	static getsockname_t p_getsockname = nullptr;
	if (!p_getsockname) {
		p_getsockname = reinterpret_cast<getsockname_t>(SocketAPIs::getsockname());
	}

	if (p_getsockname(sockfd, (sockaddr*)&assignedAddr, &addrLen) != SOCKET_ERROR) {
		local_port = ntohs(assignedAddr.sin_port); //the port with recpect to the OS
	}
#ifndef NDEBUG
	else {

		LogFile::getInstance().write(
			"getsockname failed. Error: ",
			"udp_sock::udp::sock" + std::to_string(WSAGetLastError()),
			LERROR
		);
		APPEXIT

	}
#endif
	if (upnp)
		upnp->nat_map(this->get_local_port());//check if the endeness it correct
	

	//nat traversal test - set the flag if the servers return the same address, and the ip_info
	check_nat_traversal_possbile();
	start_receiver_module();
	start_nat_keepalive_module();
}

udp_sock::~udp_sock()
{
	stop_nat_keepalive_module();
	stop_receiver_module();
	close_socket();
}

bool udp_sock::start_receiver_module()
{
	if (receiver_running.load()) {
		return true;
	}
	if (sockfd == INVALID_SOCKET) {
		return false;
	}

	int recv_timeout_ms = 2000;
	setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&recv_timeout_ms, sizeof(recv_timeout_ms));

	receiver_running.store(true);
	receiver_thread = std::thread(&udp_sock::receiver_loop, this);
	return true;
}

void udp_sock::stop_receiver_module()
{
	if (!receiver_running.exchange(false)) {
		if (receiver_thread.joinable()) {
			receiver_thread.join();
		}
		return;
	}

	if (receiver_thread.joinable()) {
		receiver_thread.join();
	}
}

bool udp_sock::start_nat_keepalive_module()
{
	if (nat_keepalive_running.load()) {
		return true;
	}
	if (sockfd == INVALID_SOCKET) {
		return false;
	}

	nat_keepalive_running.store(true);
	nat_keepalive_thread = std::thread(&udp_sock::nat_keepalive_loop, this);
	return true;
}

void udp_sock::stop_nat_keepalive_module()
{
	if (!nat_keepalive_running.exchange(false)) {
		if (nat_keepalive_thread.joinable()) {
			nat_keepalive_thread.join();
		}
		return;
	}

	if (nat_keepalive_thread.joinable()) {
		nat_keepalive_thread.join();
	}
}

void udp_sock::prune_stale_nat_endpoints_locked(const std::chrono::steady_clock::time_point& now)
{
	for (auto it = nat_keepalive_endpoints.begin(); it != nat_keepalive_endpoints.end();) {
		if (now - it->second.last_activity >= NAT_KEEPALIVE_ENDPOINT_TTL) {
			it = nat_keepalive_endpoints.erase(it);
		}
		else {
			++it;
		}
	}
}

void udp_sock::nat_keepalive_loop()
{
	while (nat_keepalive_running.load()) {
		std::this_thread::sleep_for(NAT_KEEPALIVE_INTERVAL);
		if (!nat_keepalive_running.load()) {
			break;
		}
		if (sockfd == INVALID_SOCKET) {
			continue;
		}

		std::vector<endpoint_key> targets;
		{
			const auto now = std::chrono::steady_clock::now();
			std::lock_guard<std::mutex> lock(nat_keepalive_mutex);
			prune_stale_nat_endpoints_locked(now);
			targets.reserve(nat_keepalive_endpoints.size());
			for (const auto& entry : nat_keepalive_endpoints) {
				targets.push_back(entry.first);
			}
		}

		if (nat_keepalive_paused.load()) {
			continue;
		}

		for (const auto& endpoint : targets) {
			const std::string keepalive_data = protocol::random_bytes(32);
			if (keepalive_data.size() != 32) {
				continue;
			}
			send_data(keepalive_data.data(), keepalive_data.size(), endpoint.ip, endpoint.port);
		}
	}

	std::lock_guard<std::mutex> lock(nat_keepalive_mutex);
	prune_stale_nat_endpoints_locked(std::chrono::steady_clock::now());
}

void udp_sock::register_nat_keepalive_endpoint(unsigned int ip, unsigned short port)
{
	if (ip == 0 || port == 0) {
		return;
	}

	std::lock_guard<std::mutex> lock(nat_keepalive_mutex);
	nat_keepalive_endpoints[{ ip, port }].last_activity = std::chrono::steady_clock::now();
}

void udp_sock::unregister_nat_keepalive_endpoint(unsigned int ip, unsigned short port)
{
	if (ip == 0 || port == 0) {
		return;
	}

	std::lock_guard<std::mutex> lock(nat_keepalive_mutex);
	nat_keepalive_endpoints.erase({ ip, port });
}

void udp_sock::clear_nat_keepalive_endpoints()
{
	std::lock_guard<std::mutex> lock(nat_keepalive_mutex);
	nat_keepalive_endpoints.clear();
}

void udp_sock::prune_expired_messages_locked(const std::chrono::steady_clock::time_point& now)
{
	for (auto it = received_messages.begin(); it != received_messages.end();) {
		if (now - it->second.received_at >= MESSAGE_TTL) {
			it = received_messages.erase(it);
		}
		else {
			++it;
		}
	}
}

void udp_sock::receiver_loop()
{
	typedef decltype(recvfrom)* recvfrom_t;
	static recvfrom_t recvfrom = nullptr;
	if (!recvfrom) {
		recvfrom = reinterpret_cast<recvfrom_t>(SocketAPIs::recvfrom());
	}

	while (receiver_running.load()) {
		char buffer[BUFFER_SIZE] = { 0 };
		sockaddr_in from{};
		int fromlen = sizeof(from);
		int bytes = recvfrom(sockfd, buffer, sizeof(buffer), 0, (sockaddr*)&from, &fromlen);
		auto now = std::chrono::steady_clock::now();

		std::lock_guard<std::mutex> lock(received_messages_mutex);
		prune_expired_messages_locked(now);

		if (bytes > 0) {
			received_message msg{};
			msg.bytes = bytes;
			msg.ip = ntohl(from.sin_addr.s_addr);
			msg.port = ntohs(from.sin_port);
			msg.received_at = now;

			const int copy_count = std::min(bytes, static_cast<int>(BUFFER_SIZE));
			if (copy_count > 0) {
				std::memcpy(msg.data.data(), buffer, copy_count);
			}
			if (copy_count < static_cast<int>(BUFFER_SIZE)) {
				msg.data[copy_count] = '\0';
			}
			else {
				msg.data[BUFFER_SIZE - 1] = '\0';
			}

			received_messages.emplace(next_message_id++, msg);
		}
	}

	std::lock_guard<std::mutex> lock(received_messages_mutex);
	prune_expired_messages_locked(std::chrono::steady_clock::now());
}

std::vector<std::pair<std::string, int>> udp_sock::discover_stun_servers() const
{
	std::vector<std::pair<std::string, int>> servers;
	std::unordered_set<std::string> unique;

	auto add_server = [&](const std::string& host, int port) {
		if (host.empty() || port <= 0 || port > 65535) {
			return;
		}
		const std::string key = host + ":" + std::to_string(port);
		if (unique.insert(key).second) {
			servers.emplace_back(host, port);
		}
	};

	add_server("stun.l.google.com", 19302);
	add_server("stun.cloudflare.com", 3478);
	add_server("stun.12connect.com", 3478);
	add_server("stun.cloudflare.com", 3478);
	add_server("stun.services.mozilla.com", 3478);
	add_server("stun.stunprotocol.org", 3478);
	add_server("stun.voipbuster.com", 3478);
	add_server("stun.voipstunt.com", 3478);
	add_server("stun.sipgate.net", 3478);
	add_server("stun.ekiga.net", 3478);

	const std::array<std::string, 3> discovery_domains = {
		"google.com",
		"cloudflare.com",
		"twilio.com"
	};

	for (const auto& domain : discovery_domains) {
		const std::string query_name = "_stun._udp." + domain;
		PDNS_RECORD records = nullptr;
		const DNS_STATUS status = DnsQuery_A(query_name.c_str(), DNS_TYPE_SRV, DNS_QUERY_STANDARD, nullptr, &records, nullptr);
		if (status != 0 || records == nullptr) {
			continue;
		}

		for (PDNS_RECORD rec = records; rec != nullptr; rec = rec->pNext) {
			if (rec->wType != DNS_TYPE_SRV || rec->Data.SRV.pNameTarget == nullptr) {
				continue;
			}

			std::string target = rec->Data.SRV.pNameTarget;
			if (!target.empty() && target.back() == '.') {
				target.pop_back();
			}
			add_server(target, static_cast<int>(rec->Data.SRV.wPort));
		}

		DnsRecordListFree(records, DnsFreeRecordList);
	}

	std::random_device rd;
	std::mt19937 rng(rd());
	std::shuffle(servers.begin(), servers.end(), rng);

	return servers;
}

std::vector<std::pair<std::string, int>> udp_sock::select_distinct_server_endpoints(const std::vector<std::pair<std::string, int>>& servers, size_t max_count) const
{
	std::vector<std::pair<std::string, int>> shuffled = servers;
	std::random_device rd;
	std::mt19937 rng(rd());
	std::shuffle(shuffled.begin(), shuffled.end(), rng);

	std::unordered_set<std::string> unique_endpoints;
	std::vector<std::pair<std::string, int>> selected;
	selected.reserve(std::min(max_count, shuffled.size()));

	for (const auto& server : shuffled) {
		addrinfo hints{};
		addrinfo* res = nullptr;
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_DGRAM;

		const std::string service = std::to_string(server.second);
		if (getaddrinfo(server.first.c_str(), service.c_str(), &hints, &res) != 0 || !res) {
			if (res) {
				freeaddrinfo(res);
			}
			continue;
		}

		bool accepted = false;
		for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
			if (p->ai_family != AF_INET || p->ai_addrlen < sizeof(sockaddr_in)) {
				continue;
			}

			const sockaddr_in* sin = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
			char ipstr[INET_ADDRSTRLEN] = { 0 };
			inet_ntop(AF_INET, &sin->sin_addr, ipstr, sizeof(ipstr));
			const std::string endpoint_key = std::string(ipstr) + ":" + std::to_string(ntohs(sin->sin_port));
			if (unique_endpoints.insert(endpoint_key).second) {
				selected.push_back(server);
				accepted = true;
				break;
			}
		}

		freeaddrinfo(res);

		if (accepted && selected.size() >= max_count) {
			break;
		}
	}

	return selected;
}

bool udp_sock::query_stun_server(const std::string& serverip, int serverPort, unsigned* ip, unsigned short* port, std::string* endpoint_text)
{
	if (sockfd == INVALID_SOCKET || serverip.empty() || serverPort <= 0 || serverPort > 65535) {
		return false;
	}

	addrinfo hints{};
	addrinfo* res = nullptr;
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;

	const std::string service = std::to_string(serverPort);
	const int rv = getaddrinfo(serverip.c_str(), service.c_str(), &hints, &res);
	if (rv != 0 || !res) {
		if (res) {
			freeaddrinfo(res);
		}
		return false;
	}

	int old_timeout_ms = 0;
	int timeout_opt_len = sizeof(old_timeout_ms);
	const bool had_old_timeout = (getsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&old_timeout_ms), &timeout_opt_len) == 0);

	const int recv_timeout_ms = 1500;
	setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&recv_timeout_ms), sizeof(recv_timeout_ms));

	unsigned char request[20] = { 0 };
	request[0] = 0x00;
	request[1] = 0x01;

	const uint32_t cookie_net = htonl(STUN_MAGIC_COOKIE);
	std::memcpy(request + 4, &cookie_net, sizeof(cookie_net));

	std::random_device rd;
	for (int i = 0; i < 12; ++i) {
		request[8 + i] = static_cast<unsigned char>(rd() & 0xFF);
	}

	bool success = false;
	for (addrinfo* p = res; p != nullptr && !success; p = p->ai_next) {
		if (p->ai_family != AF_INET) {
			continue;
		}

		for (int attempt = 0; attempt < 2 && !success; ++attempt) {
			const int sent = sendto(sockfd, reinterpret_cast<const char*>(request), sizeof(request), 0, p->ai_addr, static_cast<int>(p->ai_addrlen));
			if (sent == SOCKET_ERROR) {
				continue;
			}

			char response[512] = { 0 };
			sockaddr_in from{};
			int fromlen = sizeof(from);
			const int bytes = recvfrom(sockfd, response, sizeof(response), 0, reinterpret_cast<sockaddr*>(&from), &fromlen);
			if (bytes < 20) {
				continue;
			}

			uint16_t msg_type = 0;
			uint16_t msg_len = 0;
			uint32_t msg_cookie = 0;
			std::memcpy(&msg_type, response, sizeof(msg_type));
			std::memcpy(&msg_len, response + 2, sizeof(msg_len));
			std::memcpy(&msg_cookie, response + 4, sizeof(msg_cookie));

			msg_type = ntohs(msg_type);
			msg_len = ntohs(msg_len);

			if (msg_type != 0x0101 || msg_cookie != cookie_net) {
				continue;
			}

			if (std::memcmp(response + 8, request + 8, 12) != 0) {
				continue;
			}

			const size_t total_size = static_cast<size_t>(20 + msg_len);
			if (total_size > static_cast<size_t>(bytes)) {
				continue;
			}

			size_t pos = 20;
			while (pos + 4 <= total_size) {
				uint16_t atype = 0;
				uint16_t alen = 0;
				std::memcpy(&atype, response + pos, sizeof(atype));
				std::memcpy(&alen, response + pos + 2, sizeof(alen));
				atype = ntohs(atype);
				alen = ntohs(alen);
				pos += 4;

				if (pos + alen > total_size) {
					break;
				}

				if ((atype == 0x0020 || atype == 0x0001) && alen >= 8) {
					const unsigned char family = static_cast<unsigned char>(response[pos + 1]);
					if (family == 0x01) {
						uint16_t port_net = 0;
						uint32_t addr_net = 0;
						std::memcpy(&port_net, response + pos + 2, sizeof(port_net));
						std::memcpy(&addr_net, response + pos + 4, sizeof(addr_net));

						if (atype == 0x0020) {
							const uint16_t xport_host = ntohs(port_net);
							const uint32_t xaddr_host = ntohl(addr_net);
							const uint16_t port_host = static_cast<uint16_t>(xport_host ^ (STUN_MAGIC_COOKIE >> 16));
							const uint32_t addr_host = xaddr_host ^ STUN_MAGIC_COOKIE;
							port_net = htons(port_host);
							addr_net = htonl(addr_host);
						}

						if (ip) {
							*ip = addr_net;
						}
						if (port) {
							*port = port_net;
						}

						if (endpoint_text) {
							in_addr mapped_addr{};
							mapped_addr.s_addr = addr_net;
							char ipstr[INET_ADDRSTRLEN] = { 0 };
							inet_ntop(AF_INET, &mapped_addr, ipstr, sizeof(ipstr));
							*endpoint_text = std::string(ipstr) + ":" + std::to_string(ntohs(port_net));
						}

						success = true;
						break;
					}
				}

				pos += alen;
				if ((alen % 4U) != 0U) {
					pos += (4U - (alen % 4U));
				}
			}
		}
	}

	if (had_old_timeout) {
		setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&old_timeout_ms), sizeof(old_timeout_ms));
	}

	freeaddrinfo(res);
	return success;
}

bool udp_sock::check_nat_traversal_possbile()
{
	nat_traversal_enabled &= static_cast<uint8_t>(~NAT_POSSIBLE_BIT);
	public_ip_info.ip = 0;
	public_ip_info.port = 0;

	const bool restart_receiver = receiver_running.load();
	if (restart_receiver) {
		stop_receiver_module();
	}

	std::vector<std::pair<std::string, int>> stun_servers = discover_stun_servers();
 stun_servers = select_distinct_server_endpoints(stun_servers, 3);
	if (stun_servers.size() < 2) {
		if (restart_receiver && sockfd != INVALID_SOCKET) {
			start_receiver_module();
		}
		return false;
	}

	struct Mapping {
		unsigned ip_net_order;
		unsigned short port_net_order;
	};

	std::vector<Mapping> mappings;
	mappings.reserve(stun_servers.size());

	for (const auto& srv : stun_servers) {
		unsigned ip_n = 0;
		unsigned short port_n = 0;
		if (query_stun_server(srv.first, srv.second, &ip_n, &port_n, nullptr)) {
			mappings.push_back({ ip_n, port_n });
			if (mappings.size() >= 3) {
				break;
			}
		}
	}

	if (!mappings.empty()) {
		public_ip_info.ip = mappings[0].ip_net_order;
		public_ip_info.port = mappings[0].port_net_order;
	}

	bool traversal_possible = false;
	if (mappings.size() >= 2) {
		traversal_possible = true;
		for (size_t i = 1; i < mappings.size(); ++i) {
			if (mappings[i].ip_net_order != mappings[0].ip_net_order ||
				mappings[i].port_net_order != mappings[0].port_net_order) {
				traversal_possible = false;
				break;
			}
		}
	}

	if (traversal_possible) {
		nat_traversal_enabled |= NAT_POSSIBLE_BIT;
	}

	if (restart_receiver && sockfd != INVALID_SOCKET) {
		start_receiver_module();
	}

	return traversal_possible;
}

bool udp_sock::traverse_nat(ip_info& ptr) //to be changed for dynammic and better implementation 
{
	bool result = false;
	for (int i = 0; i < 40; i++) {
		const std::string probe = protocol::random_bytes(32);
		if (probe.size() != 32) {
			Sleep(100);
			continue;
		}
		//there is no use for a better check, and retry since if one peer fails the other will have no idea to retry
		// it will make problems in concarancy down the line
		result = send_data(probe.data(), probe.size(), ptr.ip, ptr.port) || result;
		Sleep(100);
	}
	return result;
}

std::string udp_sock::get_public_address(unsigned* ip, unsigned short* port, std::string serverip, int serverPort)
{
    const bool restart_receiver = receiver_running.load();
	if (restart_receiver) {
		stop_receiver_module();
	}

	std::vector<std::pair<std::string, int>> servers;
	if (serverip.empty()) {
		servers = discover_stun_servers();
	}
	else {
		servers.emplace_back(serverip, (serverPort > 0) ? serverPort : STUN_PORT);
	}

	std::string result_str;
	for (const auto& server : servers) {
		unsigned mapped_ip = 0;
		unsigned short mapped_port = 0;
		std::string endpoint;
		if (!query_stun_server(server.first, server.second, &mapped_ip, &mapped_port, &endpoint)) {
			continue;
		}

		if (ip) {
			*ip = mapped_ip;
		}
		if (port) {
			*port = mapped_port;
		}

		public_ip_info.ip = mapped_ip;
        public_ip_info.port = mapped_port;
		result_str = endpoint;
		break;
	}

	if (restart_receiver && sockfd != INVALID_SOCKET) {
		start_receiver_module();
	}

	return result_str;
}

bool udp_sock::connect_socket(unsigned int ip, unsigned short port)
{

	return true;
}

bool udp_sock::send_data(const char* data, size_t len, unsigned int ip, unsigned int port)
{
	if (!data || len == 0 || len > BUFFER_SIZE) {
		return false;
	}

	typedef decltype(sendto)* sendto_t;
	static sendto_t sendto = nullptr;
	if (!sendto) {
		sendto = reinterpret_cast<sendto_t>(SocketAPIs::sendto());
	}

	struct sockaddr_in dest;
	dest.sin_family = AF_INET;
	dest.sin_addr.s_addr = htonl(ip);
	dest.sin_port = htons(static_cast<unsigned short>(port));

	const char* packet_ptr = data;
	size_t packet_len = len;
	std::array<char, BUFFER_SIZE> normalized_packet{};
	if (len < BUFFER_SIZE) {
		if (!normalize_outbound_packet(data, len, normalized_packet)) {
			return false;
		}
		packet_ptr = normalized_packet.data();
		packet_len = normalized_packet.size();
	}

	int result = sendto(sockfd,
		packet_ptr,
		static_cast<int>(packet_len),
		0,
		(struct sockaddr*)&dest,
		sizeof(dest));

	// return true on success (bytes sent >= 0) and false on error
	return (result != SOCKET_ERROR);
}

bool udp_sock::close_socket()
{
	stop_nat_keepalive_module();
	stop_receiver_module();
	if (sockfd == INVALID_SOCKET) {
		return true;
	}

	typedef decltype(closesocket)* closesocket_t;
	static closesocket_t closesocket = nullptr;
	if (!closesocket) {
		closesocket = reinterpret_cast<closesocket_t>(SocketAPIs::closesocket());
	}
	// closesocket returns 0 on success
  bool success = (closesocket(sockfd) == 0);
	if (success) {
		sockfd = INVALID_SOCKET;
		clear_nat_keepalive_endpoints();
	}
	return success;
}

bool udp_sock::recv_data(char(&buffer)[BUFFER_SIZE], unsigned int* ip, unsigned short* port, size_t* bytes_received) {
 auto now = std::chrono::steady_clock::now();
	std::lock_guard<std::mutex> lock(received_messages_mutex);
	prune_expired_messages_locked(now);

	if (received_messages.empty()) {
		return false;
	}

	auto it = received_messages.begin();
	const received_message& msg = it->second;
	std::memcpy(buffer, msg.data.data(), BUFFER_SIZE);

	if (ip) {
		*ip = msg.ip;
	}
	if (port) {
		*port = msg.port;
	}
	if (bytes_received) {
		*bytes_received = static_cast<size_t>(std::max(msg.bytes, 0));
	}

	received_messages.erase(it);
	return true;
}
