#include <SocketAPIs.h>
#include <ob_strings.h>

void SocketAPIs::init() {
    if (initialized_) return;

    RuntimeAPILoader::init();

    // Deobfuscate and cache APIs from ws2_32.dll
    unsigned char ws2_32_dll[] = WS2_32_ENC;
    std::string ws2_32_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("ws2_32.dll"), ws2_32_dll, sizeof(ws2_32_dll));

    unsigned char socket_api[] = SOCKET_ENC;
    std::string socket_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("socket"), socket_api, sizeof(socket_api));

    unsigned char wsastartup_api[] = WSASTARTUP_ENC;
    std::string wsastartup_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("WSAStartup"), wsastartup_api, sizeof(wsastartup_api));

    unsigned char bind_api[] = BIND_ENC;
    std::string bind_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("bind"), bind_api, sizeof(bind_api));

    unsigned char closesocket_api[] = CLOSESOCKET_ENC;
    std::string closesocket_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("closesocket"), closesocket_api, sizeof(closesocket_api));

    unsigned char sendto_api[] = SENDTO_ENC;
    std::string sendto_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("sendto"), sendto_api, sizeof(sendto_api));

    unsigned char recvfrom_api[] = RECVFROM_ENC;
    std::string recvfrom_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("recvfrom"), recvfrom_api, sizeof(recvfrom_api));

    unsigned char getsockname_api[] = GETSOCKNAME_ENC;
    std::string getsockname_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("getsockname"), getsockname_api, sizeof(getsockname_api));

    unsigned char setsockopt_api[] = SETSOCKOPT_ENC;
    std::string setsockopt_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("setsockopt"), setsockopt_api, sizeof(setsockopt_api));

    // Resolve function pointers
    p_socket_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), socket_name.c_str());
    p_WSAStartup_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), wsastartup_name.c_str());
    p_bind_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), bind_name.c_str());
    p_closesocket_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), closesocket_name.c_str());
    p_sendto_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), sendto_name.c_str());
    p_recvfrom_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), recvfrom_name.c_str());
    p_getsockname_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), getsockname_name.c_str());
    p_setsockopt_ = RuntimeAPILoader::get_api(ws2_32_name.c_str(), setsockopt_name.c_str());

    initialized_ = true;
}