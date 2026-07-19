# Chapter 11: Module-By-Module Implementation Reference

## 11.1 Purpose Of This Chapter

This chapter is the implementation map of the project. It is useful for three audiences:

- you while writing the final book
- your teammates when splitting explanation responsibilities
- supervisors who want to inspect the most important files quickly

It should not read like a raw file listing. It should read like an annotated map of responsibility.

## 11.2 Core Runtime And Control Files

### `src/main.cpp`

Thin process entry point that currently builds an argument vector but does not yet pass it into `ApplicationRuntime`.

### `include/ApplicationRuntime.h` and `src/ApplicationRuntime.cpp`

Define the intended runtime configuration and process orchestrator. These files are important for describing the intended production path and also for documenting current runtime integration limitations.

### `include/protocol/peer_router.h` and `src/protocol/peer_router.cpp`

These are the most important implementation files in the project. They contain:

- subsystem ownership
- session-key storage
- replay-cache logic
- reconnection state
- hidden-session state
- receive and dispatch logic
- bootstrap and transport encryption helpers
- worker loops
- create and join behavior
- cover-traffic handling
- hidden-circuit build orchestration

If the book includes only a few file-level code references, this pair must be among them.

## 11.3 Protocol Definition Files

### `include/protocol/constants.h`

Defines the system’s quantitative design: group size, intervals, replay windows, hop bounds, and wire-format constants.

### `include/protocol/message.h` and `src/protocol/message.cpp`

Define the message header, message types, flags, serialization, deserialization, and HMAC handling.

These files are the best source for the wire-format chapter.

## 11.4 Group And Membership Files

### `include/protocol/group.h` and `src/protocol/group.cpp`

Define group state, member metadata, neighbor metadata, and deterministic head-election logic.

### `include/protocol/invitation.h` and `src/protocol/invitation.cpp`

Define invitation tokens, inviter records, policy checks, token signing, validation, usage marking, and cleanup.

### `include/protocol/heartbeat.h` and `src/protocol/heartbeat.cpp`

Define liveness tracking, epoch timing, uptime calculation, and send scheduling decisions.

### `include/protocol/gossip.h` and `src/protocol/gossip.cpp`

Define compact group summaries, sync merging, rate limiting, random-walk decision logic, and replay suppression for walk nonces.

## 11.5 Anonymity And Hidden-Service Files

### `include/protocol/circuit.h` and `src/protocol/circuit.cpp`

Define originator-side circuit state, relay mappings, onion-skin creation, layer encryption, cell wrapping, relay forwarding, and relay selection.

### `include/protocol/hidden_node.h` and `src/protocol/hidden_node.cpp`

Define the hidden-node dual-identity model, introduction points, hidden descriptor creation, hidden payload encryption, introduce-envelope parsing and validation, rendezvous session derivation, cover-cell generation, and demo-mode fake traffic behavior.

### `include/protocol/hidden_service_fixture.h`

Provides fixture data used by the hidden-service prototype. This file is critical when explaining why the hidden-service identity is fixed for the current research flow.

## 11.6 Crypto And Identity Files

### `include/crypto.h` and `src/crypto.cpp`

Define:

- legacy RSA helpers
- SHA-256 helpers
- AES wrapper helpers
- the `PQIdentity` class
- an older `Ed25519_VRF` helper

These files are the center of the cryptographic implementation story.

## 11.7 Transport And Networking Files

### `include/udp_sock.h` and `src/udp_sock.cpp`

Implement:

- UDP socket creation
- receive queue management
- fixed-size outbound normalization
- STUN discovery
- NAT keepalive registration
- hole-punch preparation
- public address retrieval

These files are some of the most engineering-heavy files in the repo.

### `include/sock.h`

Defines the lower-level socket abstraction used by router and tests.

### `include/NetworkMonitor.h` and `src/NetworkMonitor.cpp`

Support detection of network changes for DHT-related and runtime behavior.

## 11.8 Persistence And Low-Level Storage Files

### `include/database.h` and `src/database.cpp`

Provide serialized node storage, dirty tracking, and explicit flush behavior.

### `include/ADS.h` and `src/ADS.cpp`

Implement the ADS-based replicated storage model, including:

- seed bootstrap
- deterministic stream derivation
- encrypted container layout
- replica synchronization
- path validation
- recovery

This pair is especially useful when showing that the project contains low-level Windows-aware engineering.

### `include/resources.h` and `src/resources.cpp`

Support executable resource access and seed/bootstrap integration.

## 11.9 DHT Files

### `include/DHT/DHTManager.h` and `src/DHT/DHTManager.cpp`

Implement DHT announcement, lookup callbacks, public endpoint resolution, NAT mapping hooks, and request cleanup.

### `include/DHT/LibtorrentSession.h`, `include/DHT/AlertDispatcher.h`, `include/DHT/KeyManager.h`

These files support session management, alert handling, and key material for DHT operations.

## 11.10 Demo And Dashboard Files

### `src/demo_simulator.cpp`

This file is the main simulator controller implementation. It exposes JSON command behavior for:

- controller summary
- node creation and placement
- runtime-option changes
- message sending
- topology inspection
- hidden-circuit scenarios

### `demo/dashboard/server.py`

The main Python dashboard control plane, scenario engine, and HTTP server.

### `demo/dashboard/simulator_bridge.py`

The ctypes-based bridge into the simulator DLL.

### `demo/dashboard/ui/index.html`, `app.js`, and `styles.css`

The browser-facing UI.

### `demo/start_demo.ps1`

The main script used to launch the dashboard demo path.

## 11.11 Build And Dependency Files

### `CMakeLists.txt`

Defines major targets such as:

- `GradProject`
- `SimulatorDLL`
- `ProtocolTests`
- `TestAPILoader`
- `TestRandomGen`
- dashboard integration testing

It also declares core dependencies such as OpenSSL and libtorrent.

### `vcpkg.json`

Defines the external package manager manifest and is important for reproducible setup.

## 11.12 Test Files

The most useful test files to discuss in the book are:

- `unit test/test_protocol.cpp`
- `unit test/test_hidden_node.cpp`
- `unit test/test_circuit.cpp`
- `unit test/test_ads_gtest.cpp`
- `unit test/test_gossip.cpp`
- `unit test/test_group.cpp`
- `unit test/test_runtime.cpp`
- `unit test/test_nat_integration.cpp`
- `demo/dashboard/test_dashboard_integration.py`

These tests cover much more than trivial constructors. They cover transport secrecy, replay windows, hidden-node logic, ADS recovery, and dashboard behavior.

## 11.13 Suggested Source Files To Cite Most Often

If the final book needs a short "source map" that supervisors can inspect, use these files first:

- `src/protocol/peer_router.cpp`
- `src/crypto.cpp`
- `src/udp_sock.cpp`
- `src/protocol/hidden_node.cpp`
- `src/protocol/circuit.cpp`
- `src/ADS.cpp`
- `src/demo_simulator.cpp`
- `demo/dashboard/server.py`
- `unit test/test_protocol.cpp`

These files collectively capture the main technical identity of the project.
