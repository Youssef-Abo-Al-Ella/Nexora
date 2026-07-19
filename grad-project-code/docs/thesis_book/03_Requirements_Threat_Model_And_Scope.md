# Chapter 3: Requirements, Threat Model, And Scope

## 3.1 Why This Chapter Matters

One of the most common weaknesses in student security projects is that the report describes implementation details without ever clearly defining what the system is supposed to guarantee. This chapter fixes that problem by separating requirements from aspirations and separating realistic threats from out-of-scope adversaries.

## 3.2 Functional Requirements

The repository supports the following functional requirements.

### 3.2.1 Overlay Creation

- A node shall be able to create a new group and become its initial head.
- A group shall maintain a bounded list of members.
- A group shall track parent and child relationships where applicable.

### 3.2.2 Peer Admission

- A node shall only join through an authenticated onboarding flow.
- Existing peers shall be able to generate invitation tokens for specific invitees.
- Invitation tokens shall be subject to age, cooldown, and maximum-count policy.
- The receiving side shall verify invitation freshness and signature validity.

### 3.2.3 Identity And Session Establishment

- Each node shall hold a post-quantum public identity bundle.
- Nodes shall authenticate handshake transcripts using signatures.
- Nodes shall derive a shared session secret through key encapsulation.
- Nodes shall derive transport subkeys from that secret.

### 3.2.4 Message Exchange

- The system shall serialize typed protocol messages into a fixed header plus variable payload model.
- The transport shall support encrypted post-session datagrams.
- The send path shall normalize outgoing packet size to fixed buffer length.

### 3.2.5 Liveness And Group Maintenance

- Nodes shall exchange heartbeat messages.
- The system shall identify live peers based on heartbeat freshness.
- Epoch boundaries shall trigger group-level maintenance such as head-election evaluation.

### 3.2.6 Discovery And Topology Knowledge

- Nodes shall exchange gossip entries that describe known groups.
- The system shall support random-walk-based discovery rather than purely deterministic propagation.
- Random-walk reuse shall be limited through nonce tracking and replay suppression.

### 3.2.7 Privacy-Oriented Features

- The system shall support cover traffic generation.
- The system shall support prototype circuit creation and relay forwarding.
- The system shall support a prototype hidden-service introduction and rendezvous flow.

### 3.2.8 Persistence And Recovery

- The system shall store persistent node data locally.
- The ADS layer shall replicate content across multiple host paths and recover missing copies.
- The database layer shall load and flush serialized node records.

### 3.2.9 Demonstration And Testing

- The project shall expose a simulator-backed dashboard for visual scenarios.
- The repository shall include automated tests for major protocol behaviors.

## 3.3 Non-Functional Requirements

The system also targets several non-functional properties that matter for a cybersecurity project.

### Security

The design should prevent trivial impersonation and unauthorized joining by using invitation verification and post-quantum-authenticated handshake logic.

### Decentralization

The network should avoid dependence on a permanent central directory or login server.

### Demonstrability

Faculty should be able to observe system behavior through a dashboard rather than needing to inspect raw packets or compile mental models from logs only.

### Modularity

The code should be decomposed into protocol managers, transport helpers, persistence layers, DHT support, and demo tooling rather than built as one monolithic class.

### Extensibility

The project should be structured so that hidden-service maturation, AEAD migration, stronger replay protection, or AI-based analysis could be added later without rewriting everything from scratch.

## 3.4 Operational Constraints

The report should also state the practical engineering constraints visible in the repository:

- primary implementation language is C++20
- primary demo tooling language is Python
- build system is CMake
- dependency management uses vcpkg
- the code is strongly Windows-oriented
- UDP is the main transport
- OpenSSL and libtorrent are core external dependencies

These constraints shape what the project can realistically implement during a graduation timeline.

## 3.5 Scope Boundaries

The project book must distinguish clearly between "implemented now", "partially implemented", and "future work".

### In Scope And Implemented

- group membership management
- invitation policy and validation
- heartbeat-based liveness tracking
- gossip and random walk
- post-quantum identity bundles
- post-quantum handshake logic
- encrypted post-session transport datagrams
- normalized fixed-size UDP egress
- STUN-based NAT discovery and keepalive behavior
- ADS-backed persistence experiments
- dashboard simulation scenarios
- protocol and integration testing

### In Scope But Still Prototype-Grade

- circuit-based relay workflows
- hidden-service introduction and rendezvous
- DHT-assisted discovery or publication paths
- broader runtime integration outside the simulator path

### Out Of Scope For Current Claims

- production deployment
- internet-scale anonymity guarantees
- hostile-global-adversary evaluation
- full censorship resistance
- a finished end-user desktop product
- integrated machine-learning inference

## 3.6 Threat Model

The threat model should be described carefully so that the project’s security story remains credible.

### Threats Addressed Better Than A Naive Overlay

#### Unauthorized Admission

The project defends better against uncontrolled peer entry than an open-join overlay because joining is tied to signed invitation tokens, inviter policy, and freshness checks.

#### Peer Impersonation

The project reduces impersonation risk by requiring signed handshake transcripts and public bundles rather than trusting unsigned join messages.

#### Some Replay Behavior

The bootstrap flow uses a challenge freshness window and replay-cache logic tied to bundle hashes and nonces. This does not solve replay everywhere, but it improves onboarding resilience.

#### Simple Traffic Pattern Observation

Fixed-size datagrams, normalized send cadence, random walk, and cover traffic make the system less transparent than a plain best-effort peer-to-peer messenger.

#### Future Classical Public-Key Break Risk

By moving identity and key establishment toward `ML-DSA-65` and `ML-KEM-768`, the project reduces its dependence on long-lived classical public-key assumptions.

### Threats Not Fully Solved

#### Global Passive Adversary

The project does not claim protection comparable to mature anonymity networks under an adversary with broad internet-scale observation.

#### Endpoint Compromise

If the local endpoint is compromised, no overlay design alone can preserve secrecy of local data or user intent.

#### Full Sybil Resistance

Invitation gating slows abuse, but it does not mathematically eliminate Sybil attacks or collusion.

#### Full Hidden-Service Maturity

The hidden-node path is valuable and concrete, but it remains a prototype. Publication, directory distribution, and large-scale descriptor management are not fully matured.

## 3.7 Design Assumptions

The system also relies on several assumptions:

- peers can exchange some bootstrap contact information or invitation material out of band
- clocks are not wildly divergent, because freshness windows use timestamps
- peers can generate secure randomness
- Windows networking and external libraries are available in the target environment
- the simulator path is an acceptable demonstration substitute for a fully wired production runtime

These assumptions are normal for a prototype, but they should be stated.

## 3.8 Success Criteria For The Project

The book should define success in prototype terms, not product-launch terms. The project is successful if:

- peers can be represented with stable PQ identity bundles
- invitation-gated joining works as a security control
- message transport is protected after handshake and normalized into fixed-size datagrams
- gossip, heartbeat, random walk, and cover traffic behave as designed
- hidden-service concepts are demonstrated concretely, even if not fully productionized
- dashboard scenarios make the system understandable to reviewers
- automated tests support the main protocol claims

Those criteria match the actual repository and are fully defensible.
