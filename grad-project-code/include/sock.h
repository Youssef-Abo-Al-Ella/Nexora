#pragma once
#include<node.h>
#include<vector>
#include<cstddef>

#define MYSOCK_DGRAM 1
#define MYSOCK_STREAM_CLIENT 2
#define MYSOCK_STREAM_SERVER 3
// The demo handshake/join flow carries full PQ public bundles and signatures.
// Keep the datagram budget comfortably above those payloads for single-PC runs.
#define BUFFER_SIZE 32768


//this is an interface for socket operations, use the subclasses for specific implementations 
class sock {
	short socket_type; // SOCK_DGRAM, SOCK_STREAM_CLIENT, SOCK_STREAM_SERVER
public:
	sock(short type) : socket_type(type) {}
	virtual ~sock() = default;
	virtual bool connect_socket(unsigned int ip, unsigned short port) = 0; // for tcp sockets only
	virtual bool send_data(const char* buffer, size_t len, unsigned int ip, unsigned int port) = 0;// send data to the given ip
	virtual bool recv_data(char(&buffer)[BUFFER_SIZE], unsigned int* ip = nullptr, unsigned short* port = nullptr, size_t* bytes_received = nullptr) = 0;
	virtual bool close_socket() = 0;
	virtual bool is_valid() = 0;
	virtual void register_nat_keepalive_endpoint(unsigned int ip, unsigned short port) {
		(void)ip;
		(void)port;
	}
	virtual void set_keepalive_paused(bool paused) {
		(void)paused;
	}
	virtual unsigned short get_local_port() const { return 0; }
	short get_socket_type() { return socket_type; }
};
