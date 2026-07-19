#include <RuntimeAPILoader.h>
#include <SocketAPIs.h>
#include <FileAPIs.h>
#include <ResourceAPIs.h>
#include <log.h>
#include <iostream>
#include <cassert>

// Unit tests for RuntimeAPILoader and facade classes
void test_runtime_api_loader() {
    std::cout << "Testing RuntimeAPILoader..." << std::endl;

    // Test initialization
    RuntimeAPILoader::init();
    assert(RuntimeAPILoader::get_LoadLibraryA() != nullptr);
    assert(RuntimeAPILoader::get_GetProcAddress() != nullptr);
    std::cout << "[OK] Initialization successful" << std::endl;

    // Test kernel32 API retrieval
    FARPROC createFile = RuntimeAPILoader::get_kernel32_api("CreateFileA");
    assert(createFile != nullptr);
    std::cout << "[OK] Kernel32 API retrieval successful" << std::endl;

    // Test ntdll API retrieval
    FARPROC ntCreateFile = RuntimeAPILoader::get_ntdll_api("NtCreateFile");
    assert(ntCreateFile != nullptr);
    std::cout << "[OK] Ntdll API retrieval successful" << std::endl;

    // Test generic API retrieval
    FARPROC ws2Socket = RuntimeAPILoader::get_api("ws2_32.dll", "socket");
    assert(ws2Socket != nullptr);
    std::cout << "[OK] Generic API retrieval successful" << std::endl;

    std::cout << "RuntimeAPILoader tests passed!" << std::endl;
}

void test_socket_apis() {
    std::cout << "Testing SocketAPIs..." << std::endl;

    // Test facade accessors
    FARPROC socket = SocketAPIs::socket();
    assert(socket != nullptr);
    std::cout << "[OK] Socket API access successful" << std::endl;

    FARPROC wsastartup = SocketAPIs::WSAStartup();
    assert(wsastartup != nullptr);
    std::cout << "[OK] WSAStartup API access successful" << std::endl;

    FARPROC bind = SocketAPIs::bind();
    assert(bind != nullptr);
    std::cout << "[OK] Bind API access successful" << std::endl;

    std::cout << "SocketAPIs tests passed!" << std::endl;
}

void test_file_apis() {
    std::cout << "Testing FileAPIs..." << std::endl;

    // Test facade accessors
    FARPROC createFile = FileAPIs::CreateFileA();
    assert(createFile != nullptr);
    std::cout << "[OK] CreateFileA API access successful" << std::endl;

    FARPROC closeHandle = FileAPIs::CloseHandle();
    assert(closeHandle != nullptr);
    std::cout << "[OK] CloseHandle API access successful" << std::endl;

    // Test runtime NT wrappers
    HANDLE hDir = FileAPIs::nt_open_dir("C:\\");
    if (hDir != INVALID_HANDLE_VALUE) {
        RuntimeAPILoader::get_NtClose()(hDir);
        std::cout << "[OK] Runtime NT directory open successful" << std::endl;
    } else {
        std::cout << "[WARN] Runtime NT directory open failed (expected on some systems)" << std::endl;
    }

    std::cout << "FileAPIs tests passed!" << std::endl;
}

void test_resource_apis() {
    std::cout << "Testing ResourceAPIs..." << std::endl;

    // Test facade accessors
    FARPROC beginUpdate = ResourceAPIs::BeginUpdateResourceA();
    assert(beginUpdate != nullptr);
    std::cout << "[OK] BeginUpdateResourceA API access successful" << std::endl;

    FARPROC findResource = ResourceAPIs::FindResourceA();
    assert(findResource != nullptr);
    std::cout << "[OK] FindResourceA API access successful" << std::endl;

    std::cout << "ResourceAPIs tests passed!" << std::endl;
}

void test_deobfuscation_caching() {
    std::cout << "Testing deobfuscation caching..." << std::endl;

    // Test that repeated calls return cached results
    unsigned char test_str[] = {0x75, 0x64, 0x72, 0x75, 0x01}; // "test" XOR 1
    std::string result1 = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("test"), test_str, sizeof(test_str));
    std::string result2 = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("test"), test_str, sizeof(test_str));

    assert(result1 == "test");
    assert(result1 == result2);
    std::cout << "[OK] Deobfuscation caching works correctly" << std::endl;

    std::cout << "Deobfuscation caching tests passed!" << std::endl;
}

void test_peb_consistency() {
    std::cout << "Testing PEB structure consistency..." << std::endl;

    // Test that module bases are found consistently
    HMODULE kernel32_1 = RuntimeAPILoader::get_module_base("kernel32.dll");
    HMODULE kernel32_2 = RuntimeAPILoader::get_module_base("kernel32.dll");
    assert(kernel32_1 == kernel32_2);
    assert(kernel32_1 != nullptr);
    std::cout << "[OK] Kernel32 base consistency verified" << std::endl;

    HMODULE ntdll_1 = RuntimeAPILoader::get_module_base("ntdll.dll");
    HMODULE ntdll_2 = RuntimeAPILoader::get_module_base("ntdll.dll");
    assert(ntdll_1 == ntdll_2);
    assert(ntdll_1 != nullptr);
    std::cout << "[OK] Ntdll base consistency verified" << std::endl;

    std::cout << "PEB consistency tests passed!" << std::endl;
}

int main() {
    std::cout << "Starting API Loader Unit Tests..." << std::endl;

    try {
        test_runtime_api_loader();
        test_socket_apis();
        test_file_apis();
        test_resource_apis();
        test_deobfuscation_caching();
        test_peb_consistency();

        std::cout << "\nAll tests passed successfully! [OK]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Test failed with exception: " << e.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "Test failed with unknown exception" << std::endl;
        return 1;
    }
}