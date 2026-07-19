#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <array>
#include <map>
#include <unordered_map>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <vector>

#include <sock.h>
#include <node.h>
#include <winsock2.h>
#include <DHT/DHTManager.h>

#define STUN_SERVER "stun.l.google.com"
#define STUN_PORT 19302
#define STUN_MAGIC_COOKIE 0x2112A442

struct ip_info {
	unsigned long ip;
	unsigned short port;
};
// this is a UDP socket implementation header
class udp_sock : public sock {
private:
 struct received_message {
		std::array<char, BUFFER_SIZE> data{};
		int bytes{ 0 };
		unsigned int ip{ 0 };
		unsigned short port{ 0 };
		std::chrono::steady_clock::time_point received_at{};
	};

	struct endpoint_key {
		unsigned int ip{ 0 };
		unsigned short port{ 0 };

		bool operator==(const endpoint_key& other) const
		{
			return ip == other.ip && port == other.port;
		}
	};

	struct endpoint_key_hash {// alias to long long int, that xor the ip and port, as you might image only the first 16 bits can change
		size_t operator()(const endpoint_key& key) const noexcept
		{
			return (static_cast<size_t>(key.ip) << 16) ^ static_cast<size_t>(key.port);
		}
	};

	struct tracked_endpoint {
		std::chrono::steady_clock::time_point last_activity{};
	};

	// use an 8-bit flag so we can store NAT bits (was previously bool � incorrect for bit ops, needed to be unsigned)
	uint8_t nat_traversal_enabled{ 0 };
	ip_info public_ip_info; // public ip and port obtained after NAT traversal
	SOCKET sockfd;
	unsigned short local_port;

	std::map<std::uint64_t, received_message> received_messages;
	std::mutex received_messages_mutex;
	std::thread receiver_thread;
	std::atomic<bool> receiver_running{ false };
	std::uint64_t next_message_id{ 1 };

	std::unordered_map<endpoint_key, tracked_endpoint, endpoint_key_hash> nat_keepalive_endpoints;
	std::mutex nat_keepalive_mutex;
	std::thread nat_keepalive_thread;
	std::atomic<bool> nat_keepalive_running{ false };
	std::atomic<bool> nat_keepalive_paused{ false };

	static constexpr std::chrono::seconds MESSAGE_TTL{ 30 };
	static constexpr std::chrono::seconds NAT_KEEPALIVE_INTERVAL{ 25 };
	static constexpr std::chrono::minutes NAT_KEEPALIVE_ENDPOINT_TTL{ 5 };

public:
#ifdef DEMO_MODE
   udp_sock(DHTManager* upnp = nullptr);
#endif

private:
#ifndef DEMO_MODE
   udp_sock(DHTManager* upnp = nullptr);
#endif

	void receiver_loop();
	void prune_expired_messages_locked(const std::chrono::steady_clock::time_point& now);
	bool start_receiver_module();
	void stop_receiver_module();
	void nat_keepalive_loop();
	void prune_stale_nat_endpoints_locked(const std::chrono::steady_clock::time_point& now);
	bool start_nat_keepalive_module();
	void stop_nat_keepalive_module();
	bool query_stun_server(const std::string& serverip, int serverPort, unsigned* ip, unsigned short* port, std::string* endpoint_text = nullptr);
	std::vector<std::pair<std::string, int>> discover_stun_servers() const;
	std::vector<std::pair<std::string, int>> select_distinct_server_endpoints(const std::vector<std::pair<std::string, int>>& servers, size_t max_count) const;

	// bit masks for nat_traversal_enabled (inline definition so header-only getters/setters can use them)
	static constexpr uint8_t NAT_ENABLED_BIT = (1 << 7);   // 0x80
	static constexpr uint8_t NAT_POSSIBLE_BIT = (1 << 6);  // 0x40

public:
 static udp_sock& get_instance(DHTManager* upnp = nullptr);

	udp_sock(const udp_sock&) = delete;
	udp_sock& operator=(const udp_sock&) = delete;
	udp_sock(udp_sock&&) = delete;
	udp_sock& operator=(udp_sock&&) = delete;

  ~udp_sock() override;
	// getters/setters implemented inline (implicitly inline because defined in-class)

	bool enable_nat_traversal() // sets the 8th bit in the nat_traversal_enabled flag
	{
		nat_traversal_enabled |= NAT_ENABLED_BIT;
		return true;
	}

	bool disable_nat_traversal() // clears the 8th bit in the nat_traversal_enabled flag
	{
		nat_traversal_enabled &= static_cast<uint8_t>(~NAT_ENABLED_BIT);
		return true;
	}

	bool is_nat_traversal_enabled() // return the 8th bit in the nat_traversal_enabled flag
	{
		return (nat_traversal_enabled & NAT_ENABLED_BIT) != 0;
	}

	bool is_nat_traversal_possible() // set by traverse_nat, indicates if NAT traversal is possible (7th bit)
	{
		return (nat_traversal_enabled & NAT_POSSIBLE_BIT) != 0;
	}

	std::string get_public_ip_info() // returns the public ip and port obtained after NAT traversal
	{
		std::string address = std::to_string(public_ip_info.ip) + ":" + std::to_string(public_ip_info.port); 
		return address;
	}

	unsigned short get_local_port() const override
	{
		return local_port;
	}

	void force_nat_traversal_possible(const bool &possible = 1) // allows manually setting the 7th bit to indicate traversal possibility (for testing)
	{
		if (possible) {
			nat_traversal_enabled |= NAT_POSSIBLE_BIT;
		}
		else {
			nat_traversal_enabled &= static_cast<uint8_t>(~NAT_POSSIBLE_BIT);
		}
	}

	bool check_nat_traversal_possbile();// retest the nat traversal possibility by checking if the public ip and port are still the same, with different servers
	void register_nat_keepalive_endpoint(unsigned int ip, unsigned short port) override;
	void unregister_nat_keepalive_endpoint(unsigned int ip, unsigned short port);
	void clear_nat_keepalive_endpoints();
	void set_keepalive_paused(bool paused) override
	{
		nat_keepalive_paused.store(paused);
	}

	bool traverse_nat(ip_info& ptr); // traverse NAT using STUN, returns the public ip and port if the pointer is not null, sets the 7th bit if traversal is possible
	
    std::string get_public_address(unsigned* ip = nullptr, unsigned short* port = nullptr, std::string serverip = "", int serverPort = STUN_PORT);

	bool connect_socket(unsigned int ip, unsigned short port) override;
	bool send_data(const char* data, size_t len, unsigned int ip, unsigned int port) override;
	bool recv_data(char(&buffer)[BUFFER_SIZE], unsigned int* ip = nullptr, unsigned short* port = nullptr, size_t* bytes_received = nullptr) override;
	bool close_socket() override;

	bool is_valid() override
	{
		return (sockfd != INVALID_SOCKET);
	}
};
