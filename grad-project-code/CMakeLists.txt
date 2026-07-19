cmake_minimum_required(VERSION 3.20)

# *** Set CRT static Preference BEFORE project() ***
# Force static CRT for all MSVC targets
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>" CACHE STRING "")

# Point to vcpkg toolchain (must be set before project())
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE OR CMAKE_TOOLCHAIN_FILE STREQUAL "" OR NOT EXISTS "${CMAKE_TOOLCHAIN_FILE}")
    if(DEFINED ENV{VCPKG_ROOT} AND EXISTS "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake")
        set(_vcpkg_root "$ENV{VCPKG_ROOT}")
    elseif(EXISTS "${CMAKE_SOURCE_DIR}/third_party/vcpkg/scripts/buildsystems/vcpkg.cmake")
        set(_vcpkg_root "${CMAKE_SOURCE_DIR}/third_party/vcpkg")
    endif()

    if(DEFINED _vcpkg_root)
        set(CMAKE_TOOLCHAIN_FILE "${_vcpkg_root}/scripts/buildsystems/vcpkg.cmake" CACHE STRING "" FORCE)
    endif()
endif()

# Force static linking from vcpkg
set(VCPKG_TARGET_TRIPLET "x64-windows-static" CACHE STRING "")

if(DEFINED _vcpkg_root)
    set(_vcpkg_installed_dir "${_vcpkg_root}/installed/${VCPKG_TARGET_TRIPLET}")
endif()

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE OR CMAKE_TOOLCHAIN_FILE STREQUAL "" OR NOT EXISTS "${CMAKE_TOOLCHAIN_FILE}")
    message(FATAL_ERROR "vcpkg toolchain not found. Set VCPKG_ROOT to your vcpkg folder or place vcpkg at ${CMAKE_SOURCE_DIR}/third_party/vcpkg.")
endif()

project(GradProject LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED YES)

# Add /FS for MSVC to allow parallel PDB access
if(MSVC)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /FS")
endif()

# Add Windows SDK specific settings
if(MSVC)
    # Set Windows version to Windows 7 or later
    # Set Windows version to Windows 7 or later
    add_compile_definitions(_WIN32_WINNT=0x0A00)# target Windows 10 for Win32 API types
    add_compile_definitions(NOMINMAX)  # Avoid min/max macros
    add_compile_definitions(WIN32_LEAN_AND_MEAN)  # Exclude rarely used Windows headers
    
    # Link Windows system libraries
    link_libraries(kernel32.lib)
endif()

# phnt is header-only via vcpkg; locate headers (ntbcd.h is provided by phnt)
find_path(PHNT_INCLUDE_DIRS
    NAMES ntbcd.h
    PATH_SUFFIXES include
)

# fallback to common vcpkg installed layout inside the repo if automatic search fails
if(NOT PHNT_INCLUDE_DIRS)
    set(_vcpkg_installed_dir "${CMAKE_SOURCE_DIR}/third_party/vcpkg/installed/${VCPKG_TARGET_TRIPLET}")
    if(EXISTS "${_vcpkg_installed_dir}/include/ntbcd.h")
        set(PHNT_INCLUDE_DIRS "${_vcpkg_installed_dir}/include")
    endif()
endif()

if(PHNT_INCLUDE_DIRS)
    message(STATUS "Found phnt headers: ${PHNT_INCLUDE_DIRS}")
else()
    message(FATAL_ERROR "phnt headers not found. Install phnt with vcpkg (vcpkg install phnt --triplet ${VCPKG_TARGET_TRIPLET}) or adjust PHNT_INCLUDE_DIRS.")
endif()

# Source files
set(SOURCES
    src/main.cpp
    src/ApplicationRuntime.cpp
    src/ADS.cpp
    src/log.cpp
    src/node.cpp
    src/crypto.cpp
    src/resources.cpp
    src/random_gen.cpp 
    src/database.cpp 
    src/utils.cpp 
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/udp_sock.cpp
    
    # DHT layer
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
    #src/privilege.cpp

    # Protocol layer
    src/protocol/message.cpp
    src/protocol/group.cpp
    src/protocol/invitation.cpp
    src/protocol/heartbeat.cpp
    src/protocol/gossip.cpp
    src/protocol/circuit.cpp
    src/protocol/hidden_node.cpp
    src/protocol/peer_router.cpp
)

# Add executable
add_executable(GradProject ${SOURCES})

add_executable(DemoNode
    demo/demo_node.cpp
    src/ApplicationRuntime.cpp
    src/ADS.cpp
    src/log.cpp
    src/node.cpp
    src/crypto.cpp
    src/resources.cpp
    src/random_gen.cpp
    src/database.cpp
    src/utils.cpp
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/udp_sock.cpp
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
    src/protocol/message.cpp
    src/protocol/group.cpp
    src/protocol/invitation.cpp
    src/protocol/heartbeat.cpp
    src/protocol/gossip.cpp
    src/protocol/circuit.cpp
    src/protocol/hidden_node.cpp
    src/protocol/peer_router.cpp
)

# DemoNode is deprecated - use SimulatorDLL instead
set_target_properties(DemoNode PROPERTIES EXCLUDE_FROM_ALL ON)

add_executable(TestConnection
    "unit test/test_connection.cpp"
    src/ADS.cpp
    src/log.cpp
    src/node.cpp
    src/crypto.cpp
    src/resources.cpp
    src/utils.cpp
    src/random_gen.cpp
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/udp_sock.cpp
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
)

add_executable(NatTraverseMiniChat
    "unit test/test_nat.cpp"
    src/udp_sock.cpp
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/random_gen.cpp
    src/log.cpp
    src/resources.cpp
    src/crypto.cpp
    src/utils.cpp
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
)

add_executable(TestAPILoader
    "unit test/test_api_loader.cpp"
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/log.cpp
)

add_executable(TestRandomGen
    "unit test/test_random_gen.cpp"
    src/random_gen.cpp
    src/resources.cpp
    src/crypto.cpp
    src/RuntimeAPILoader.cpp
    src/FileAPIs.cpp
    src/SocketAPIs.cpp
    src/ResourceAPIs.cpp
    src/log.cpp
)

add_executable(ADSDemo
    demo/ads_demo.cpp
    src/ADS.cpp
    src/log.cpp
    src/crypto.cpp
    src/resources.cpp
    src/random_gen.cpp
    src/utils.cpp
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
)

# ADSDemo is deprecated - use SimulatorDLL with Python dashboard instead
set_target_properties(ADSDemo PROPERTIES EXCLUDE_FROM_ALL ON)

# --- Add GTest and Protocol Unit Tests ---
find_package(GTest CONFIG REQUIRED)
enable_testing()
find_package(Python3 COMPONENTS Interpreter)

set(PROTOCOL_SOURCES
    src/protocol/message.cpp
    src/protocol/group.cpp
    src/protocol/invitation.cpp
    src/protocol/heartbeat.cpp
    src/protocol/gossip.cpp
    src/protocol/circuit.cpp
    src/protocol/hidden_node.cpp
    src/protocol/peer_router.cpp
)

add_executable(ProtocolTests
    "unit test/main_test.cpp"
    "unit test/test_ads_gtest.cpp"
    "unit test/test_protocol.cpp"
    "unit test/test_routing.cpp"
    "unit test/test_heartbeat.cpp"
    "unit test/test_gossip.cpp"
    "unit test/test_runtime.cpp"
    "unit test/test_circuit.cpp"
    "unit test/test_group.cpp"
    "unit test/test_hidden_node.cpp"
    "unit test/test_nat_integration.cpp"
    src/ApplicationRuntime.cpp
    ${PROTOCOL_SOURCES}
    src/ADS.cpp
    src/log.cpp
    src/node.cpp
    src/crypto.cpp
    src/resources.cpp
    src/random_gen.cpp 
    src/database.cpp 
    src/utils.cpp 
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/udp_sock.cpp
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
)
target_include_directories(ProtocolTests PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)
target_link_libraries(ProtocolTests PRIVATE
    GTest::gtest
    GTest::gtest_main
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)
add_test(NAME ProtocolTests COMMAND ProtocolTests)
add_test(NAME TestAPILoader COMMAND TestAPILoader)
add_test(NAME TestRandomGen COMMAND TestRandomGen)

# --- Simulator DLL Target ---
add_library(SimulatorDLL SHARED
    src/demo_simulator.cpp
    src/simulator_api.cpp
    src/ApplicationRuntime.cpp
    ${PROTOCOL_SOURCES}
    src/ADS.cpp
    src/log.cpp
    src/node.cpp
    src/crypto.cpp
    src/resources.cpp
    src/random_gen.cpp 
    src/database.cpp 
    src/utils.cpp 
    src/RuntimeAPILoader.cpp
    src/SocketAPIs.cpp
    src/FileAPIs.cpp
    src/ResourceAPIs.cpp
    src/udp_sock.cpp
    src/DHT/DHTManager.cpp
    src/DHT/LibtorrentSession.cpp
    src/DHT/AlertDispatcher.cpp
    src/DHT/KeyManager.cpp
    src/NetworkMonitor.cpp
)
target_compile_definitions(SimulatorDLL PRIVATE DEMO_MODE)
target_include_directories(SimulatorDLL PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)
target_link_libraries(SimulatorDLL PRIVATE
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

if(Python3_Interpreter_FOUND)
    add_test(
        NAME DashboardIntegration
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_SOURCE_DIR}/demo/dashboard/test_dashboard_integration.py
            --build-dir ${CMAKE_BINARY_DIR}
    )
endif()

# Include directories
target_include_directories(GradProject PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(DemoNode PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(TestConnection PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(NatTraverseMiniChat PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(TestAPILoader PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(TestRandomGen PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

target_include_directories(ADSDemo PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    SYSTEM ${PHNT_INCLUDE_DIRS}
)

# Find libtorrent and OpenSSL
find_package(LibtorrentRasterbar CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

# Link libraries
target_link_libraries(GradProject PRIVATE
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

target_link_libraries(DemoNode PRIVATE
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

target_link_libraries(TestConnection PRIVATE
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

target_link_libraries(NatTraverseMiniChat PRIVATE
    LibtorrentRasterbar::torrent-rasterbar
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

target_link_libraries(TestAPILoader PRIVATE
    ws2_32
)

target_link_libraries(TestRandomGen PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
)

target_link_libraries(ADSDemo PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    ws2_32
    iphlpapi
)

if(MSVC)
    target_compile_options(GradProject PRIVATE
        /W4                 # Warning level 4
        /WX-                # Don't treat warnings as errors
        /MP                 # Multi-processor compilation
        /nologo             # No logo
        /FC                 # Full path in diagnostics
        /TP                 # Ensure compilation as C++ (not C)
        $<$<CONFIG:Release>:
            /O2             # Optimization
            /Ob2            # Inline expansion
            /GF             # String pooling
            /Gy             # Function-level linking
        >
        $<$<CONFIG:Debug>:
            /Od             # No optimization
            /Zi             # Debug information
            /RTC1           # Runtime checks
            /DEBUG          # Generate debug info
        >
    )

    target_compile_options(NatTraverseMiniChat PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )

    target_compile_options(TestAPILoader PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )

    target_compile_options(TestConnection PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )

    target_compile_options(TestRandomGen PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )

    target_compile_options(ADSDemo PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )

    target_compile_options(DemoNode PRIVATE
        /W4
        /WX-
        /MP
        /nologo
        /FC
        /TP
        $<$<CONFIG:Release>:
            /O2
            /Ob2
            /GF
            /Gy
        >
        $<$<CONFIG:Debug>:
            /Od
            /Zi
            /RTC1
            /DEBUG
        >
    )
    
    # Add linker options separately
    target_link_options(GradProject PRIVATE
        $<$<CONFIG:Release>:
            /LTCG           # Link-time code generation
            /OPT:REF        # Remove unreferenced data
            /OPT:ICF        # Identical COMDAT folding
        >
    )

    target_link_options(NatTraverseMiniChat PRIVATE
        $<$<CONFIG:Release>:
            /LTCG
            /OPT:REF
            /OPT:ICF
        >
    )

    target_link_options(TestAPILoader PRIVATE
        $<$<CONFIG:Release>:
            /LTCG
            /OPT:REF
            /OPT:ICF
        >
    )

    target_link_options(TestConnection PRIVATE
        $<$<CONFIG:Release>:
            /LTCG
            /OPT:REF
            /OPT:ICF
        >
    )

    target_link_options(ADSDemo PRIVATE
        $<$<CONFIG:Release>:
            /LTCG
            /OPT:REF
            /OPT:ICF
        >
    )

    target_link_options(DemoNode PRIVATE
        $<$<CONFIG:Release>:
            /LTCG
            /OPT:REF
            /OPT:ICF
        >
    )
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(GradProject PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:
            -O3
            -s
            -flto
        >
    )

    target_compile_options(NatTraverseMiniChat PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:
            -O3
            -s
            -flto
        >
    )

    target_compile_options(TestConnection PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:
            -O3
            -s
            -flto
        >
    )

    target_compile_options(ADSDemo PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:
            -O3
            -s
            -flto
        >
    )

    target_compile_options(DemoNode PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:
            -O3
            -s
            -flto
        >
    )
endif()
