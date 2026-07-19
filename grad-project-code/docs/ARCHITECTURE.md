# Architecture Guide

## 1. Overview

This document explains the software architecture of the project from an implementation perspective. It is meant to help with:

- writing the grad-project book
- understanding module boundaries
- explaining how design decisions map to code
- identifying which parts are complete and which are research scaffolding

## 2. Main Execution Path

The runtime path is:

```text
main
  -> ApplicationRuntime
      -> PeerRouter
          -> Protocol Managers
              -> UDP / DHT / Resources / Database / Crypto
```

### 2.1 `main`

`main` is intentionally thin. Its role is to:

- collect CLI arguments
- build `ApplicationRuntime::RuntimeConfig`
- start the runtime

### 2.2 `ApplicationRuntime`

`ApplicationRuntime` is the top-level process orchestrator.

Responsibilities:

- parse command-line options
- generate the node identity
- build storage and networking dependencies
- initialize DHT and resources
- create and configure `PeerRouter`
- choose startup mode

This separation is useful because it prevents `PeerRouter` from being overloaded with process-level concerns.

### 2.3 `PeerRouter`

`PeerRouter` is the main protocol coordinator.

Responsibilities:

- create or join a network
- run protocol threads
- receive and dispatch messages
- manage per-peer session keys
- coordinate invitation, group, heartbeat, gossip, hidden-node, and reconnection subsystems

`PeerRouter` is the best place to explain the project during a presentation because it represents the system’s center of control.

## 3. Subsystems

## 3.1 Crypto

Main file:

- `src/crypto.cpp`

Responsibilities:

- classical crypto helpers still present for older code paths
- post-quantum identity abstraction in `PQIdentity`
- signature generation and verification
- KEM encapsulation and decapsulation
- HKDF key derivation
- symmetric encryption helper

Important design note:

- the codebase currently contains both older classical wrappers and new PQ wrappers
- the runtime-facing protocol path now uses the PQ abstraction
- some older subsystems still reflect the earlier classical architecture

## 3.2 Message Layer

Main file:

- `src/protocol/message.cpp`

Responsibilities:

- build typed protocol messages
- serialize and deserialize wire format
- append and parse primitive fields
- compute and verify HMAC for session-authenticated messages

This layer is intentionally simple and reusable across all higher-level protocol managers.

## 3.3 Group Manager

Main file:

- `src/protocol/group.cpp`

Responsibilities:

- maintain local group membership
- track group head
- advance epochs
- compute the election seed
- perform deterministic head-election scoring

The group manager is a state store plus a small amount of decision logic.

## 3.4 Invitation Manager

Main file:

- `src/protocol/invitation.cpp`

Responsibilities:

- record inviter state
- enforce anti-Sybil rules
- create signed invitation tokens
- validate token signatures and expiry
- clean up used or expired tokens

This subsystem is one of the clearest “security policy in code” examples in the repo.

## 3.5 Heartbeat Manager

Responsibilities:

- send periodic liveness messages
- track which peers are alive
- support epoch boundary decisions

This subsystem makes group liveness visible to the router and reconnect logic.

## 3.6 Gossip Manager

Responsibilities:

- exchange limited topology summaries
- enforce gossip rate limiting
- support random-walk-based broader discovery
- prevent repeated random-walk reuse with nonce tracking

This subsystem matters to the anonymity story because it avoids purely deterministic network knowledge propagation.

## 3.7 Hidden Node Manager

Main file:

- `src/protocol/hidden_node.cpp`

Responsibilities:

- manage hidden-mode identity state
- load the fixed hidden-service private bundle for hidden mode
- generate a fresh visible network identity for overlay membership
- build and validate signed introduce metadata
- rotate visible identity
- generate fixed-size cover cells
- protect hidden payloads using PQ KEM + symmetric encryption

Current status:

- supports a single-hidden-service research flow
- still intentionally limited to deterministic intro-point selection and demo-oriented publication

## 3.8 Circuit Manager

Main file:

- `src/protocol/circuit.cpp`

Responsibilities:

- circuit state containers
- PQ onion-skin helper logic
- relay selection helpers
- `CIRCUIT_CREATE` / `CIRCUIT_EXTEND` / `CIRCUIT_EXTENDED` state transitions
- relay mapping and endpoint-only delivery

Current status:

- aligned with the PQ runtime path for the current hidden-service prototype
- still not a production-grade anonymity network

## 3.9 UDP Socket Layer

Main file:

- `src/udp_sock.cpp`

Responsibilities:

- socket creation
- send and receive datagrams
- maintain receive queue
- NAT keepalive handling
- STUN-based public address discovery
- direct hole-punch support

This layer is important because it grounds the project in realistic network behavior.

## 3.10 Database and Persistence

Responsibilities:

- keep local node data
- flush state periodically
- support persistence with an external key

This layer is intentionally lightweight but useful for experiments and repeated runs.

## 4. Threading Model

`PeerRouter` starts multiple worker loops:

- `recv_loop`
- `heartbeat_loop`
- `epoch_loop`
- `gossip_loop`
- `circuit_maint_loop`
- `cover_traffic_loop` when enabled
- `reconnect_loop`

### Why This Matters

This threading structure lets the project express asynchronous network behavior in a readable way:

- receive path stays responsive
- maintenance tasks do not block message dispatch
- cover traffic and reconnection can run independently

## 5. Data Flow Examples

## 5.1 Create-Network Flow

1. Runtime generates PQ identity.
2. Node ID is derived from the public bundle.
3. `PeerRouter::create_network()` creates a new group.
4. The local node becomes the first member and head.
5. Background threads begin.

## 5.2 Join Flow

1. Runtime receives join target and token.
2. The node generates its PQ bundle.
3. A PQ handshake is initiated with the contact peer.
4. The invitation token is sent with bundle-bound signed join data.
5. The receiving group validates the inviter token and adds the peer if accepted.

## 5.3 Reconnection Flow

1. Heartbeat loss marks a peer offline.
2. Reconnect loop sends status beacons and punch-sync requests.
3. NAT keepalive endpoints are refreshed.
4. A new handshake may be triggered.
5. If isolated, the node escalates from local peers to parent or grandparent paths.

## 6. Architectural Strengths

- clear top-level runtime path
- testable manager-based separation
- explicit protocol message types
- real-world network concerns included
- modern PQ identity layer

## 7. Architectural Debt

- message transport still uses HMAC rather than AEAD
- some anonymity modules remain only partially integrated
- the classical and PQ code paths still coexist in the crypto layer
- some bootstrap and DHT interactions are not yet deeply modeled

This is normal for a research prototype, but it should be acknowledged in the thesis.
