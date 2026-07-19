# Implementation Matrix

## 1. Purpose

This matrix maps major project features to the codebase, available tests, and current implementation status. It is useful for the report, viva, and contribution-traceability discussions.

## 2. Status Legend

- `Implemented`: working or substantially implemented in the repository
- `Prototype`: present and demonstrable, but not production-complete
- `Partial`: scaffolded or lightly wired compared with the rest of the system

## 3. Feature Traceability Matrix

| Feature | Primary code areas | Evidence in repo | Status | Notes |
|---|---|---|---|---|
| Post-quantum identity bundle and signing | `src/crypto.cpp`, `include/crypto.h` | `docs/PROTOCOL.md`, `unit test/test_protocol.cpp` | Implemented | Identity/authentication is one of the strongest contributions |
| Post-quantum handshake and transport key derivation | `src/protocol/peer_router.cpp`, `include/protocol/peer_router.h` | `unit test/test_protocol.cpp` | Implemented | Uses derived encryption and authentication subkeys |
| Invitation-gated peer admission | `src/protocol/invitation.cpp`, `include/protocol/invitation.h`, `src/protocol/peer_router.cpp` | `docs/PROTOCOL.md`, protocol tests | Implemented | Anti-Sybil behavior is policy-based, not absolute |
| Group membership and bounded overlay growth | `src/protocol/group.cpp`, `include/protocol/group.h`, `src/protocol/peer_router.cpp` | `docs/ARCHITECTURE.md`, dashboard scenarios | Implemented | Core overlay-management contribution |
| Deterministic head election | `src/protocol/group.cpp`, `src/protocol/peer_router.cpp` | `docs/PROTOCOL.md` | Implemented | Uses a deterministic PQ-safe lottery rather than a VRF |
| Heartbeat and liveness tracking | `src/protocol/heartbeat.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_heartbeat.cpp`, dashboard scenarios | Implemented | Supports failure detection and epoch behavior |
| Gossip synchronization | `src/protocol/gossip.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_gossip.cpp` | Implemented | Spreads limited topology knowledge |
| Random-walk-assisted discovery | `src/protocol/gossip.cpp`, `src/protocol/peer_router.cpp`, `include/protocol/constants.h` | `docs/EXPERIMENTS.md`, dashboard `cover_random_walk` | Implemented | Important to the anonymity narrative |
| Cover traffic and normalized egress | `src/protocol/peer_router.cpp`, `include/protocol/constants.h`, `src/protocol/hidden_node.cpp` | `unit test/test_protocol.cpp`, dashboard traffic scenarios | Prototype | Valuable privacy feature, but not production-grade traffic shaping |
| Encrypted post-session datagrams | `src/protocol/message.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_protocol.cpp` | Implemented | Transport is encrypted and authenticated, but not a single AEAD construction |
| Bootstrap replay window helpers | `src/protocol/peer_router.cpp`, `include/protocol/constants.h` | `unit test/test_protocol.cpp` | Implemented | Current replay memory is runtime-scoped |
| NAT traversal and reconnection | `src/udp_sock.cpp`, `src/NetworkMonitor.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_nat.cpp`, `unit test/test_nat_integration.cpp`, dashboard `offline_recovery` | Implemented | Adds practical systems realism |
| Hidden-service identity fixture | `include/protocol/hidden_service_fixture.h`, `src/protocol/hidden_node.cpp` | `unit test/test_hidden_node.cpp` | Implemented | Uses a fixed service identity for the prototype path |
| Hidden introduce and rendezvous flow | `src/protocol/hidden_node.cpp`, `src/protocol/circuit.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_hidden_node.cpp`, dashboard `hidden_circuit_lab` | Prototype | Strong research direction, but intentionally limited in scope |
| Circuit create, extend, relay, destroy | `src/protocol/circuit.cpp`, `src/protocol/peer_router.cpp` | `unit test/test_circuit.cpp`, `unit test/test_protocol.cpp` | Prototype | Present and testable, not a finished anonymity network |
| ADS persistence and recovery | `src/ADS.cpp`, `include/ADS.h`, `src/database.cpp` | `unit test/test_ads_gtest.cpp`, dashboard `ads_recovery` and `replication_demo` | Implemented | Useful systems/reliability component |
| Dashboard-backed live demonstration | `demo/dashboard/server.py`, `demo/dashboard/simulator_bridge.py`, `demo/dashboard/ui/*`, `src/demo_simulator.cpp` | `demo/dashboard/test_dashboard_integration.py` | Implemented | Best exam/demo path in the repository |
| CLI parsing for runtime options | `src/ApplicationRuntime.cpp`, `include/ApplicationRuntime.h` | `unit test/test_runtime.cpp` | Implemented | Parsing is tested and useful for documenting configuration |
| Plain executable runtime path | `src/main.cpp`, `src/ApplicationRuntime.cpp` | source inspection | Partial | Current live depth is lower than the simulator path |

## 4. Major Test Files Worth Referencing

The following files are especially useful when proving that the repository contains more than just scaffolding:

- `unit test/test_protocol.cpp`
- `unit test/test_hidden_node.cpp`
- `unit test/test_gossip.cpp`
- `unit test/test_group.cpp`
- `unit test/test_circuit.cpp`
- `unit test/test_nat.cpp`
- `unit test/test_nat_integration.cpp`
- `unit test/test_ads_gtest.cpp`
- `unit test/test_runtime.cpp`
- `demo/dashboard/test_dashboard_integration.py`

## 5. Best Evidence For Faculty Review

If an examiner asks for concrete evidence that the project is real and not only conceptual, show:

1. `CMakeLists.txt` build targets and test registration
2. `src/protocol/peer_router.cpp` for the core orchestration logic
3. `unit test/test_protocol.cpp` and `unit test/test_hidden_node.cpp`
4. the dashboard scenarios in `demo/dashboard/server.py`
5. the live dashboard itself

## 6. Safe Academic Framing

The matrix supports the following safe claim:

> The repository implements the core cybersecurity substrate of a decentralized anonymous overlay prototype, with stronger maturity in post-quantum authentication, overlay management, discovery, testing, and simulator-backed demonstration than in full production-grade anonymity hardening.

## 7. Related Documentation

- [Project Overview](PROJECT_OVERVIEW.md)
- [Build And Demo Guide](BUILD_AND_DEMO.md)
- [Protocol Specification](PROTOCOL.md)
- [Architecture Guide](ARCHITECTURE.md)
