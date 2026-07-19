#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#include <udp_sock.h>

namespace {
	bool parse_peer_endpoint(const std::string& endpoint, ip_info& peer)
	{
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
		peer.port = static_cast<short>(htons(static_cast<unsigned short>(parsed_port)));
		return true;
	}

	std::string endpoint_to_string(const unsigned int ip, const unsigned short port)
	{
		in_addr addr{};
		addr.s_addr = ip;

		char ip_buf[INET_ADDRSTRLEN] = { 0 };
		inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf));
		return std::string(ip_buf) + ":" + std::to_string(ntohs(port));
	}
}

int main()
{
	auto& socket = udp_sock::get_instance();
	socket.enable_nat_traversal();

	unsigned public_ip = 0;
	unsigned short public_port = 0;
	const std::string public_endpoint = socket.get_public_address(&public_ip, &public_port);

	std::cout << "=== NAT traversal mini chat test ===\n";
	std::cout << "Local UDP port: " << socket.get_local_port() << "\n";
	if (!public_endpoint.empty()) {
		std::cout << "Public endpoint: " << public_endpoint << "\n";
	}
	else {
		std::cout << "Public endpoint lookup failed (STUN unavailable).\n";
	}

	std::cout << "NAT traversal possible: " << (socket.check_nat_traversal_possbile() ? "yes" : "no") << "\n";
	std::cout << "Run this app on both peers, then enter the other peer endpoint.\n";

	std::cout << "Peer endpoint (ip:port): ";
	std::string peer_input;
	std::getline(std::cin, peer_input);
	if (peer_input.empty()) {
		std::getline(std::cin, peer_input);
	}

	ip_info peer_info{};
	if (!parse_peer_endpoint(peer_input, peer_info)) {
		std::cout << "Invalid endpoint format. Expected ip:port\n";
		return 1;
	}

	std::cout << "Punching NAT to "
		<< endpoint_to_string(static_cast<unsigned int>(peer_info.ip), static_cast<unsigned short>(peer_info.port))
		<< " ...\n";
	socket.traverse_nat(peer_info);

	char hello_buffer[BUFFER_SIZE] = { 0 };
 strncpy_s(hello_buffer, "NAT_CHAT_HELLO", _TRUNCATE);
	socket.send_data(hello_buffer, strnlen_s(hello_buffer, BUFFER_SIZE), static_cast<unsigned int>(peer_info.ip), static_cast<unsigned short>(peer_info.port));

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
		socket.send_data(send_buffer, strnlen_s(send_buffer, BUFFER_SIZE), static_cast<unsigned int>(peer_info.ip), static_cast<unsigned short>(peer_info.port));
	}

	running.store(false);
	if (receiver.joinable()) {
		receiver.join();
	}

	return 0;
}
