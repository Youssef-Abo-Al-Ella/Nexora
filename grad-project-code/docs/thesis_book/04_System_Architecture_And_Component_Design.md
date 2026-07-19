# Chapter 4: System Architecture And Component Design

## 4.1 Architectural Overview

At a high level, the repository follows a layered architecture in which protocol logic is separated from transport, persistence, and demo infrastructure. The intended runtime flow is:

```text
main
  -> ApplicationRuntime
      -> PeerRouter
          -> GroupManager
          -> InvitationManager
          -> HeartbeatManager
          -> GossipManager
          -> CircuitManager
          -> HiddenNodeManager
              -> UDP transport
              -> database / ADS persistence
              -> DHT support
              -> resource helpers
              -> simulator / dashboard tooling
```

This architecture is important because the project is too large to explain as a single process. The book should show that the system is deliberately modular.

## 4.2 The Truth About The Entry Path

The architecture chapter must distinguish between the intended architecture and the currently richest execution path.

### Intended Path

The repository conceptually expects `main.cpp` to collect configuration, construct `ApplicationRuntime`, and let `ApplicationRuntime` wire lower-level components such as the UDP socket, persistence, DHT manager, and `PeerRouter`.

### Current Code Reality

The current `main.cpp` builds a vector of arguments but does not pass them into `ApplicationRuntime`. The `ApplicationRuntime::run()` function still ends with placeholder behavior after basic initialization and does not yet drive the full live runtime. As a result, the most complete end-to-end workflow is not the plain executable but the simulator DLL used by the Python dashboard. This is a major point the report should state explicitly.

That is not a defect in the book. It is a precise engineering observation.

## 4.3 Repository Structure

The codebase is organized into distinct layers:

- `include/` and `src/` hold the primary C++ implementation
- `include/protocol/` and `src/protocol/` contain overlay and anonymity logic
- `include/DHT/` and `src/DHT/` contain DHT-related infrastructure
- `demo/` contains the simulator-facing demo components
- `demo/dashboard/` contains the Python control plane and UI
- `unit test/` contains GoogleTest test suites
- `docs/` contains technical report material

This layout is useful in the final book because it shows that the system is not only a protocol implementation. It is a protocol implementation plus a demonstrator plus a test harness.

## 4.4 Main Architectural Components

### 4.4.1 `ApplicationRuntime`

`ApplicationRuntime` is the top-level orchestrator in the intended runtime design. Its responsibilities include:

- holding runtime configuration
- exposing `parse_args`
- storing process-level metadata such as node name, log path, and work directory
- eventually initializing persistence, DHT, randomness, and socket dependencies

At present, this class exposes the intended control surface more clearly than it exposes the finished live behavior. The final book should describe it as a partially wired process orchestrator.

### 4.4.2 `PeerRouter`

`PeerRouter` is the true operational center of the overlay. It holds:

- references to socket, database, identity, DHT, and resources
- a `GroupManager`
- an `InvitationManager`
- a `HeartbeatManager`
- a `GossipManager`
- a `CircuitManager`
- a `HiddenNodeManager`
- session key maps
- bootstrap replay-cache state
- reconnection state
- hidden-session state
- a normalized-send queue
- worker threads and event logs

If a supervisor asks which class demonstrates the deepest engineering effort, `PeerRouter` is the strongest answer.

### 4.4.3 `GroupManager`

`GroupManager` stores group identity, members, the current head, epoch state, parent and child relations, and neighbor knowledge. It is also responsible for deterministic head election in the final implemented design.

### 4.4.4 `InvitationManager`

`InvitationManager` embodies security policy. It tracks inviter records, token creation, expiry, usage, and validation logic. This module is small, but it expresses a clear cybersecurity idea in executable policy form.

### 4.4.5 `HeartbeatManager`

`HeartbeatManager` tracks per-peer heartbeat freshness, epoch timing, and liveness status. It is the time-based stability mechanism of the overlay.

### 4.4.6 `GossipManager`

`GossipManager` stores known group summaries, applies rate limiting, tracks random-walk nonces, and provides helper logic for selecting candidate gossip entries. It is the main inter-group knowledge mechanism.

### 4.4.7 `CircuitManager`

`CircuitManager` holds the state of originator-owned circuits and relay mappings. It builds onion-skin material, processes create and extend logic, wraps cells in layered encryption, and manages relay-side decrypt-and-forward behavior.

### 4.4.8 `HiddenNodeManager`

`HiddenNodeManager` models the hidden-service side of the anonymity design. It maintains a long-term hidden identity, a separate rotating visible network identity, introduction points, rendezvous metadata, cover-cell generation, and hidden payload protection.

### 4.4.9 `udp_sock`

`udp_sock` is the Windows UDP transport layer. It handles socket creation, background receive logic, fixed-size outbound padding, NAT keepalive tracking, STUN-based public address discovery, and hole-punch preparation.

### 4.4.10 `database` And `ADS`

The `database` layer stores serialized node records and uses `ADS` as the persistence substrate. `ADS` is one of the most unusual parts of the repository because it derives stream names from seed material, replicates content across multiple candidate host files, encrypts stored blobs, and supports recovery.

### 4.4.11 `DHTManager`

`DHTManager` wraps libtorrent-backed DHT activity, including mutable-item announcement, lookup callbacks, NAT port mapping, and public endpoint discovery support. Its presence is architecturally important even where usage remains partial or simulator-oriented.

### 4.4.12 Simulator And Dashboard

The simulator and dashboard form the user-facing demonstration architecture. The Python server talks to `SimulatorDLL` through a C-compatible bridge. It exposes scenario control, topology snapshots, node state, traffic summaries, and integration test endpoints.

## 4.5 Threading Model

`PeerRouter` starts multiple background loops:

- receive loop
- heartbeat loop
- epoch loop
- gossip loop
- transport-normalization loop
- circuit-maintenance loop
- reconnect loop

The socket layer itself also has threads:

- a receiver thread
- a NAT keepalive thread

The dashboard server is multithreaded as well because it uses `ThreadingHTTPServer` and background lease monitoring for automatic shutdown behavior when browser clients disappear.

This matters in the book because it shows that the project models asynchronous network behavior instead of treating everything as sequential toy logic.

## 4.6 Data Ownership And Responsibility

A good architecture chapter should also describe where state lives:

- group membership state lives in `GroupManager`
- liveness state lives in `HeartbeatManager`
- invitation policy state lives in `InvitationManager`
- known group summaries and random-walk replay state live in `GossipManager`
- session and endpoint transport keys live in `PeerRouter`
- relay mappings and circuit state live in `CircuitManager`
- hidden identity and introduction-point state live in `HiddenNodeManager`
- persisted node records live in `database`
- encrypted replica blobs live in `ADS`

This separation is one of the cleaner parts of the codebase.

## 4.7 Architectural Strengths

The project has several architectural strengths worth highlighting:

- protocol features are divided into manager classes rather than mixed together
- the transport layer contains realistic NAT and buffering behavior
- the simulator path is strong enough to demonstrate live scenarios
- the repository has a consistent security story across identity, admission, and transport
- the code structure is broad enough to support future extension

## 4.8 Architectural Debt And Honest Gaps

The architecture chapter should also record current technical debt:

- the plain runtime entry path is not yet fully integrated
- some design comments still refer to older classical or VRF-oriented ideas
- the transport has not yet been migrated to a single AEAD design
- hidden-service publication is still local or demo-oriented
- DHT-backed broader hidden-service distribution remains incomplete

This debt is normal for a research prototype. Naming it clearly improves the overall quality of the final book.
