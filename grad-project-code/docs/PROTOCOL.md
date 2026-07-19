# Anonymous Peer-to-Peer Overlay Network

## Protocol and Implementation Document

**Project type:** Graduation project in cybersecurity  
**Focus:** decentralized anonymous communication, traffic-analysis resistance, and post-quantum identity/authentication  
**Current codebase status:** research prototype with runnable core runtime and partially implemented anonymity subsystems

## 1. Purpose

This project studies how to build an anonymous peer-to-peer overlay network without relying on central directory servers. The system is designed as a decentralized tree of peer groups that can:

- form and manage local groups without a central coordinator
- discover nearby groups through gossip and random walk
- resist simple Sybil attacks with invitation limits and peer age gates
- exchange traffic over authenticated UDP messages
- generate cover traffic to reduce traffic-analysis leakage
- support hidden-node behavior and onion-routing concepts as part of the anonymity research direction
- migrate the public-key identity layer to post-quantum cryptography

The system is intended as a **research and engineering prototype**, not a production-anonymity network. Some parts are implemented end to end, while others are present as simplified or partial implementations to support experimentation.

## 2. Research Goals

The main research goals are:

1. Build a serverless anonymous overlay that does not depend on trusted directory infrastructure.
2. Study whether group-based organization can provide scalable peer management and discovery.
3. Evaluate whether random walk and continuous dummy traffic improve resistance to traffic analysis.
4. Explore how a post-quantum migration affects identity, authentication, and peer bootstrapping in a decentralized network.
5. Provide a practical codebase that demonstrates protocol engineering tradeoffs, not only abstract protocol design.

## 3. High-Level System Model

The network is organized into **small groups** of peers. Each group has a current head and may know:

- its own members
- a parent group
- child groups
- a limited set of higher and lower neighboring groups

Peers communicate over UDP. The protocol stack builds message authentication, membership control, heartbeat/liveness detection, gossip, random walk, and reconnection logic on top of that transport.

At runtime, the top-level path is:

```text
main
  -> ApplicationRuntime
      -> PeerRouter
          -> group / invitation / heartbeat / gossip / hidden-node / circuit managers
              -> UDP socket / persistence / DHT / resources / crypto
```

## 4. Runtime Architecture

### 4.1 Entry and Configuration

The executable now uses a real runtime bootstrap path through `ApplicationRuntime`. The runtime is responsible for:

- parsing command-line configuration
- generating the node’s post-quantum identity
- initializing UDP, DHT, persistence, and resource helpers
- constructing `PeerRouter`
- choosing one of the startup modes:
  - `create`
  - `join`
  - `bootstrap`

### 4.2 Supported Runtime Options

The runtime currently supports:

- `--mode create|join|bootstrap`
- `--hidden`
- `--cover-traffic on|off`
- `--random-walk-hops <n>`
- `--random-walk-delay-ms <n>`
- `--db-key <key>`
- `--bootstrap-key <key>`
- `--crypto-profile pq_default`
- `--join-ip <ip>`
- `--join-port <port>`
- `--join-public-key <bundle>`
- `--join-token <hex>`
- `--inviter-id <hex>`
- `--dht-key-path <path>`

## 5. Protocol Layers

### 5.1 Transport Layer

- UDP datagrams are used as the base transport.
- The socket layer supports NAT traversal helpers and keepalive endpoint tracking.
- The normalized overlay send path transmits **fixed-size encrypted datagrams** on a constant egress cadence to reduce size and timing leakage.
- The receive path reports the **actual datagram length**, and deserialization uses that real length.

### 5.2 Message Layer

All protocol traffic is expressed as `protocol::Message`.

Current header structure:

| Field | Size |
|---|---:|
| version | 1 byte |
| message type | 1 byte |
| payload length | 2 bytes |
| sequence | 4 bytes |
| sender ID | 32 bytes |
| timestamp | 8 bytes |
| flags | 2 bytes |
| HMAC | 32 bytes |

Current wire-header size: **82 bytes**

Important implementation note:

- The project has moved public-key identity and handshake to post-quantum primitives.
- After the PQ handshake, peer-to-peer transport now derives separate HKDF subkeys from the shared session secret:
  - one for **AES-256-CTR datagram encryption**
  - one for **HMAC-SHA256 transport authentication**
- Normal post-handshake peer traffic is transmitted as an opaque encrypted datagram.
- The inner protocol header and payload are both encrypted; only UDP endpoint metadata remains visible to the network.
- Pre-session bootstrap no longer exposes an outer plaintext protocol header. When no endpoint session exists, the runtime expects an implicit bootstrap envelope of `u16 kem_len | kem_ciphertext | ciphertext | mac`, then decrypts the inner handshake message with the local PQ private key.
- Bootstrap freshness and replay behavior are runtime constants in `include/protocol/constants.h`, including the challenge window and replay sweep intervals.
- For decryption, the runtime selects the transport key by the source endpoint:
  - **demo build:** source IP + source port
  - **real node runtime:** source IP only
- This means the codebase is now **post-quantum on the identity / session-establishment side** and provides encrypted authenticated transport, but it still is not yet fully modernized to a single AEAD construction.

That distinction is important for the thesis and should be stated clearly.

### 5.3 Group Layer

The group layer tracks:

- `group_id`
- `members`
- `head_id`
- `epoch`
- `parent`
- `children`
- `known_above`
- `known_below`
- per-peer status data

Groups are intentionally small. The constant `MAX_GROUP_SIZE` is currently `8`.

### 5.4 Invitation Layer

The invitation manager is the main anti-Sybil control mechanism for peer joins. It enforces:

- minimum peer age before invitation
- invitation rate limits
- maximum number of invites per peer
- invite expiry

After the PQ migration, invitation tokens are signed with **ML-DSA-65** instead of RSA signatures.

### 5.5 Heartbeat and Epoch Layer

The heartbeat manager monitors liveness and supports epoch boundaries. The main behavior is:

- periodic heartbeat broadcast
- peer liveness updates
- head-election trigger at epoch boundaries

### 5.6 Gossip and Random Walk

The gossip subsystem spreads higher-level topology knowledge across groups. The current design includes:

- periodic sync entries
- rate limiting
- random walk forwarding
- replay suppression for random-walk nonces
- randomized forwarding behavior

Random walk remains an important anonymity feature in this project because it reduces deterministic discovery paths.

### 5.7 Hidden Node and Circuit Subsystems

The runtime now includes a prototype hidden-service path that is closer to a Tor-style research flow.

What exists today:

- one hardcoded hidden-service public bundle compiled into the executable
- matching hidden-service private bundle loaded only when a node starts in hidden mode
- a fresh temporary visible network identity generated at runtime for the hidden-service owner
- PQ KEM based hop setup for `CIRCUIT_CREATE` and `CIRCUIT_EXTEND`
- relay-table state for multi-hop forwarding and endpoint-only payload delivery
- signed introduce envelopes carrying client temporary identity, rendezvous metadata, nonce, and timestamp
- rendezvous session-key derivation bound to the client temp identity, service ID, RP, nonce, and timestamp
- simulator and dashboard reporting of intro points, rendezvous point, hop lists, and relay traces

Important limitation:

- the current scope is intentionally a single hidden service with deterministic intro-point selection
- descriptor publication is still local/demo-oriented rather than a full DHT-backed hidden-service registry
- the implementation is still a research prototype, not a production anonymity network

## 6. Post-Quantum Cryptography Design

## 6.1 Why a PQ Migration Was Needed

The original design used classical public-key primitives such as RSA and an Ed25519-style election identity concept. These are vulnerable to future large-scale quantum attacks. Because the project is in cybersecurity and anonymity, moving the identity layer to post-quantum cryptography makes the work more modern and more valuable as a research contribution.

## 6.2 Current PQ Choices

The implementation uses the OpenSSL 3.6 provider support already available in the project’s toolchain:

- **ML-KEM-768** for key encapsulation
- **ML-DSA-65** for signatures
- **HKDF-SHA256** for key derivation

Symmetric cryptography remains at 256-bit strength.

## 6.3 PQ Identity Bundle

Each node now has a public identity bundle containing:

- signature algorithm ID
- KEM algorithm ID
- PQ signature public key
- PQ KEM public key

Node IDs are derived by hashing the serialized public bundle.

This gives the system:

- stable logical identity
- explicit algorithm labeling
- a self-describing public identity record

## 6.4 PQ Handshake

The handshake is now authenticated and post-quantum on the public-key side.

Conceptually:

1. The initiator sends an implicit bootstrap envelope that hides the inner handshake type and carries its PQ public bundle, a nonce, a challenge timestamp, and an ML-DSA signature over the handshake transcript.
2. The responder verifies the signature.
3. The responder encapsulates a shared secret to the initiator using ML-KEM-768.
4. The responder checks the challenge freshness window, rejects replayed `(bundle_hash, nonce)` pairs, and signs the response transcript.
5. Both sides derive a session key using HKDF.

The derived session key is then expanded with HKDF into:

- a transport encryption key
- a transport authentication key

Those keys protect all normal post-handshake peer datagrams, including the inner message header and application payload.

## 6.5 PQ Invitations

Invitation tokens now carry:

- token bytes
- inviter node ID
- inviter signature
- creation time
- expiry time

Validation requires:

- a valid inviter bundle
- a correct ML-DSA signature
- token freshness
- invitee bundle hash match

## 6.6 PQ Hidden-Node Data Protection

The hidden-node helper now uses:

- ML-KEM encapsulation to the hidden node’s public bundle
- HKDF-derived symmetric key
- symmetric encryption of the hidden payload

This replaces the old RSA-encrypted session blob approach for hidden payload protection.

## 7. Head Election

The original design document described a VRF-based head election model. The current implementation is different.

### 7.1 What the Current Code Does

The current code uses a **deterministic PQ-safe lottery** rather than a VRF:

1. The group computes an election seed from the ordered set of member public bundles and the epoch.
2. For each eligible member, a score is computed by hashing:
   - the seed
   - the node ID
   - the advertised public bundle
3. The member with the lexicographically smallest score wins.

### 7.2 Why This Change Matters

This change was made because:

- a clean drop-in PQ VRF was not already available in the project stack
- the research needed a verifiable and deterministic election method that fit the current codebase
- the signed-lottery model preserves rotation and auditability while avoiding dependence on classical VRF assumptions

### 7.3 Thesis Guidance

In the thesis/book, this section should explicitly say:

- **the initial design idea used VRF-style election**
- **the implemented system uses a deterministic PQ-safe signed lottery**
- the change was made for implementation realism and post-quantum alignment

That is a valid and strong engineering story.

## 8. Random Walk and Cover Traffic

These two mechanisms are central to the anonymity research contribution.

### 8.1 Random Walk

The current random-walk logic includes:

- bounded hop count
- replay suppression using nonces
- probabilistic forwarding
- random delay jitter
- non-deterministic broader discovery behavior

Random walk serves two purposes:

1. topology discovery
2. identity and path-obfuscation support

### 8.2 Cover Traffic

The project includes a background cover-traffic loop that:

- runs independently of application traffic
- generates fixed-size dummy payloads
- sends them to active peers
- uses jittered timing

This helps mask whether a node is currently carrying real payloads.

### 8.3 Research Significance

For the book/report, these are strong analysis topics:

- effect of random-walk depth on discovery latency
- effect of cover-traffic rate on bandwidth overhead
- tradeoff between anonymity and resource consumption

## 9. Reconnection and NAT Traversal

The runtime includes a practical reconnection mechanism based on:

- status beacon exchange
- peer liveness tracking
- NAT hole-punch assistance
- parent / grandparent reconnection escalation

This is useful from a systems perspective because many anonymity prototypes ignore realistic connectivity issues. Including reconnection logic makes the project look more like a deployable system experiment.

## 10. Persistence and Bootstrap

The project uses:

- executable resource data for bootstrap material
- a local persistence/database layer
- DHT-related infrastructure

Important note:

- bootstrap parsing is still lightweight in the current code
- resource-based bootstrapping exists as an architectural concept and partial implementation path

This should be described honestly as part of the prototype environment rather than as a polished deployment product.

## 11. Current Implementation Status

### 11.1 Implemented and Working

- real runtime entry path through `ApplicationRuntime`
- UDP receive path using actual datagram lengths
- message serialization / deserialization utilities
- group membership bookkeeping
- heartbeat and epoch handling
- gossip synchronization and random walk support
- cover traffic background loop
- invitation creation and validation
- post-quantum identity generation
- post-quantum handshake
- post-quantum join authentication
- post-quantum hidden-payload helper
- hardcoded hidden-service identity fixture with private-bundle loading
- PQ circuit create / extend / relay path
- signed hidden introduce validation and rendezvous session-key derivation
- demo hidden-circuit trace with intro / rendezvous hop reporting
- deterministic PQ-safe head election
- unit tests and CTest registration

### 11.2 Present but Partial / Prototype-Grade

- bootstrap resource interpretation
- full transport upgrade from HMAC to AEAD
- comprehensive replay window enforcement on all message types
- full production-grade DHT-backed hidden-service publication
- multi-service hidden-service registry and descriptor distribution

### 11.3 What Must Not Be Overclaimed

The report should **not** claim that:

- the system is production-secure
- the onion-routing layer is complete end to end
- the transport is fully modern AEAD-protected
- the anonymity guarantees are equivalent to Tor under adversarial internet-scale conditions

Instead, the project should be presented as:

> a research prototype anonymous overlay with implemented decentralized control, random-walk discovery, cover traffic, reconnection logic, and a post-quantum identity/authentication migration

## 12. Threat Model

The practical threat model this project addresses includes:

- unauthorized peer admission
- topology observation by nearby peers
- timing correlation using idle-vs-busy traffic patterns
- deterministic discovery path observation
- future compromise of classical public-key cryptography

It does **not** currently claim full protection against:

- a global passive adversary with internet-scale visibility
- advanced long-term intersection attacks
- highly optimized large-scale Sybil infiltration
- endpoint compromise

## 13. Strengths of the Project

From an academic and CV perspective, the strongest parts are:

- decentralized group-based overlay design
- real implementation instead of only theoretical diagrams
- post-quantum migration of identity and handshake
- cover traffic and random-walk anonymity mechanisms
- reconnection and NAT-awareness
- test-backed protocol refactoring

## 14. Limitations and Future Work

Recommended future work:

1. Replace message HMAC with AEAD.
2. Finish full PQ-aware circuit establishment.
3. Add stronger replay windows and state persistence.
4. Add structured audit logging and fuzzing for parser hardening.
5. Expand experimental evaluation with quantitative measurements.

## 15. Suggested Citation Language for the Thesis

You can safely describe the implementation like this:

> The implemented system is a decentralized anonymous overlay prototype organized as a tree of peer groups. It uses invitation-gated membership, gossip-based discovery, random-walk forwarding, jittered cover traffic, and post-quantum public-key authentication based on ML-KEM-768 and ML-DSA-65. The current implementation includes a single hidden-service research path with a fixed service identity, PQ hop setup, deterministic introduction-point selection, and prototype rendezvous orchestration, while broader hidden-service publication and production hardening remain future work.

## 16. Source Map

Main files to reference in the book:

- `src/ApplicationRuntime.cpp`
- `include/protocol/peer_router.h`
- `src/protocol/peer_router.cpp`
- `src/protocol/group.cpp`
- `src/protocol/invitation.cpp`
- `src/protocol/hidden_node.cpp`
- `src/crypto.cpp`
- `src/udp_sock.cpp`

This document should be used together with:

- `docs/ARCHITECTURE.md`
- `docs/SECURITY.md`
- `docs/EXPERIMENTS.md`
