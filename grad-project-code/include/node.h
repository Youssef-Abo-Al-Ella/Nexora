#pragma once

#include <array>
#include <string>
#include <ctime>
#include <cstdint>


class node {
private:
    std::uint32_t ip; 
    std::uint16_t port;
    std::array<char, 32> node_id;
    std::string AES_key;
    std::string public_key;
    std::time_t last_seen{ 0 };
public:
    node() = default;

    // --- Getters ---
    std::uint32_t get_ip() const noexcept;
	std::uint32_t get_ip_net_order() const noexcept;
    std::uint16_t get_port() const noexcept;
	std::uint16_t get_port_net_order() const noexcept;
    auto get_id() const noexcept -> std::array<char, 32>;
    const std::string& get_AES_key() const noexcept;
    const std::string& get_public_key() const noexcept;
    std::time_t get_last_seen() const noexcept;
    std::string to_string() const;
	static node from_string(const std::string &data);

    // --- Human-readable versions ---
    std::string ip_to_string() const;
    std::string endpoint_string() const;

    // --- Setters ---
    void set_ip(std::uint32_t new_ip) noexcept;
    void set_ip(std::string new_ip) noexcept;
    void set_port(std::uint16_t new_port) noexcept;
	void set_port(std::string new_port);
    void set_node_id(std::array<char, 32> id) noexcept;
    void set_AES_key(std::string ) noexcept;
    void set_public_key(std::string ) noexcept;
	void set_last_seen(std::time_t  = std::time(nullptr)) noexcept; //use with no arguments to set to current time

    // Comparison
    bool operator==(const node& o) const noexcept;
    bool operator<(const node& o) const noexcept;
    bool operator<(const std::array<char, 32>& id) const noexcept;
    friend bool operator<(const std::array<char, 32>& id, const node& n) noexcept;
};
