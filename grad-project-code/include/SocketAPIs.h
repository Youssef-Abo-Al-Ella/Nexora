#pragma once

#include <RuntimeAPILoader.h>
#include <windows.h>

// Facade class for socket-related APIs
// Hides raw function pointers and provides a clean interface
class SocketAPIs {
private:
    // Cached function pointers
    static inline FARPROC p_socket_ = nullptr;
    static inline FARPROC p_WSAStartup_ = nullptr;
    static inline FARPROC p_bind_ = nullptr;
    static inline FARPROC p_closesocket_ = nullptr;
    static inline FARPROC p_sendto_ = nullptr;
    static inline FARPROC p_recvfrom_ = nullptr;
    static inline FARPROC p_getsockname_ = nullptr;
    static inline FARPROC p_setsockopt_ = nullptr;

    // Initialization flag
    static inline bool initialized_ = false;

    // Private init method
    static void init();

public:
    // Public accessor methods
    static FARPROC socket() { init(); return p_socket_; }
    static FARPROC WSAStartup() { init(); return p_WSAStartup_; }
    static FARPROC bind() { init(); return p_bind_; }
    static FARPROC closesocket() { init(); return p_closesocket_; }
    static FARPROC sendto() { init(); return p_sendto_; }
    static FARPROC recvfrom() { init(); return p_recvfrom_; }
    static FARPROC getsockname() { init(); return p_getsockname_; }
    static FARPROC setsockopt() { init(); return p_setsockopt_; }
};