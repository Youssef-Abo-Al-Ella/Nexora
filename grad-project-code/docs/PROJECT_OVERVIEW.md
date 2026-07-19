# Project Overview

## 1. Executive Summary

This project studies how to build a decentralized anonymous communication overlay without relying on central directory infrastructure. The implemented system organizes peers into bounded groups, controls peer admission through invitation tokens, authenticates peers with post-quantum cryptography, spreads topology knowledge through gossip and random walk, uses cover traffic to reduce traffic-shape leakage, and includes a prototype hidden-service path for anonymity research.

From an academic perspective, the repository is already strong because it is not just a literature survey or a diagram-only proposal. It contains a real codebase, unit tests, a simulator, a dashboard, and concrete protocol logic that can be inspected, demonstrated, and evaluated.

## 2. Problem Statement

Traditional peer-to-peer systems often struggle with at least one of the following:

- dependence on central bootstrap or directory services
- weak resistance to traffic analysis
- limited defenses against uncontrolled peer admission
- lack of realistic NAT and reconnection behavior
- dependence on classical public-key cryptography

The project addresses those gaps by exploring a decentralized overlay architecture that combines practical networking concerns with anonymity-inspired defenses and post-quantum identity/authentication.

## 3. Core Idea

The system forms a tree-like overlay of small peer groups. Each group tracks its own members, a current head, neighboring relationships, and limited hierarchy knowledge. Peers communicate over UDP and use protocol managers for membership, heartbeat, gossip, invitations, circuits, and hidden-service behavior.

At a high level, the design attempts to balance:

- decentralization
- practical deployability
- traffic-analysis resistance
- post-quantum modernization
- demonstrability in a graduation-project setting

## 4. Main Objectives

The project objectives can be stated clearly as follows:

1. Design and implement a decentralized overlay that allows nodes to create or join peer groups without a permanent central coordinator.
2. Secure the identity and onboarding path using post-quantum signatures and key encapsulation.
3. Reduce simple traffic-analysis leakage using cover traffic, jitter, and random-walk forwarding.
4. Enforce controlled network growth using invitation-gated joins and anti-Sybil policies.
5. Demonstrate realistic systems behavior including NAT traversal, reconnection, testing, and live visualization.
6. Provide a research prototype that is concrete enough to evaluate, critique, and extend.

## 5. Scope Of The Current Repository

### In Scope

- peer grouping and membership management
- invitation issuance and validation
- post-quantum identity bundles
- authenticated handshake and transport key derivation
- heartbeat, liveness, and head election
- gossip and random-walk discovery
- normalized traffic and cover traffic
- NAT-aware reconnection logic
- prototype hidden-service flow
- simulator and dashboard-based demonstration
- unit and integration testing

### Out Of Scope Or Not Yet Complete

- production-grade anonymity guarantees
- full hidden-service publication through a mature DHT registry
- a fully integrated AEAD-only transport design
- a polished end-user desktop application
- a deployed AI inference pipeline

## 6. Why This Is A Strong Graduation Project

For a four-student team, the scope is substantial because the project spans multiple technical layers:

- protocol design
- applied cryptography
- network engineering
- systems programming
- simulation and demonstration tooling
- testing and evaluation

The strongest academic value comes from the fact that these layers are connected in one working prototype rather than being separate isolated exercises.

## 7. Main Technical Contributions

The most defensible contributions in the current codebase are:

- migration of identity, signing, and session-establishment logic to post-quantum primitives
- decentralized invitation-gated peer admission
- deterministic group head election compatible with the implemented PQ design
- random-walk-assisted discovery for reduced determinism
- cover traffic and normalized egress behavior to obscure idle versus active patterns
- NAT-aware reconnect and hole-punch behavior
- prototype hidden-service introduction and rendezvous logic
- simulator-driven demonstration environment for faculty review

## 8. Functional Requirements

The system-level functional requirements can be presented in the book/report as follows.

### Overlay Management

- A node shall be able to create a new overlay group.
- A node shall be able to join an existing overlay group when given valid admission material.
- The system shall track group membership, parent/child relationships, and head state.

### Authentication And Admission

- Each node shall possess a unique public identity bundle.
- The system shall authenticate peer onboarding using post-quantum signatures and KEM-based session establishment.
- The system shall validate invitation tokens, enforce expiry windows, and limit inviter abuse.

### Runtime Behavior

- The system shall exchange heartbeat traffic to detect peer liveness.
- The system shall disseminate topology knowledge through gossip.
- The system shall support random walk for broader and less deterministic discovery.
- The system shall send cover traffic under configured conditions.
- The system shall attempt reconnection after peer isolation or communication failure.

### Anonymity Research Features

- The system shall support prototype circuit creation and extension.
- The system shall support a prototype hidden-service introduction path.
- The system shall support hidden payload protection using the implemented PQ helper flow.

### Demonstration And Testing

- The system shall expose a simulator-backed dashboard for live scenario visualization.
- The repository shall include automated tests for major protocol behaviors.

## 9. Non-Functional Requirements

The project also targets important non-functional properties:

- security: authenticated peer admission and resistance to trivial spoofing
- decentralization: no permanent central controller in the overlay design
- modularity: separated managers for key protocol subsystems
- demonstrability: faculty can inspect and run concrete scenarios
- maintainability: code is organized into protocol, DHT, demo, and utility layers
- extensibility: hidden-service and AI-oriented future work can build on existing telemetry and runtime structure

## 10. Implemented Versus Prototype-Grade Areas

One of the most important documentation decisions is to separate implemented work from prototype work.

### Implemented Or Substantially Implemented

- group formation and membership bookkeeping
- PQ identity bundle handling
- invitation logic
- heartbeat and epoch management
- gossip and random walk
- cover traffic behavior
- reconnection logic
- dashboard simulation scenarios
- unit and integration tests

### Prototype-Grade Or Partially Integrated

- plain executable runtime wiring through `main` and `ApplicationRuntime`
- hidden-service publication/discovery at broader network scale
- full transport hardening with AEAD
- production-level anti-replay persistence

This distinction should appear clearly in the final report.

## 11. Architecture Summary

The most useful one-line architecture description is:

```text
main -> ApplicationRuntime -> PeerRouter -> protocol managers -> UDP / crypto / persistence / DHT / demo tooling
```

In practice, the richest behavior currently lives in `PeerRouter`, the simulator layer, and the dashboard workflow.

## 12. Main Files Faculty Can Inspect

If a supervisor or examiner wants to see the core engineering work quickly, point to:

- `src/protocol/peer_router.cpp`
- `src/protocol/group.cpp`
- `src/protocol/invitation.cpp`
- `src/protocol/gossip.cpp`
- `src/protocol/circuit.cpp`
- `src/protocol/hidden_node.cpp`
- `src/crypto.cpp`
- `src/udp_sock.cpp`
- `demo/dashboard/server.py`
- `unit test/test_protocol.cpp`
- `unit test/test_hidden_node.cpp`

## 13. Suggested Four-Person Work Split

An example split that matches the repository well:

1. Student 1: post-quantum cryptography, handshake, invitation validation, transport-key derivation
2. Student 2: overlay structure, group management, gossip, head election, protocol orchestration
3. Student 3: NAT traversal, reconnection, socket behavior, hidden-service and circuit prototype path
4. Student 4: simulator/dashboard, evaluation, testing, documentation, and optional AI-extension proposal

This split is useful for the thesis book, viva slides, and contribution matrix.

## 14. AI Positioning

The current repository is primarily a cybersecurity and networking project. There is no production AI module in the codebase today.

If the academic program expects an AI angle, the safest positioning is:

- the repository provides the secure networking substrate and telemetry-rich simulation layer
- an AI extension can analyze traffic patterns, detect anomalous peers, predict reconnection issues, or adapt cover-traffic policy
- such an AI module should be presented as future work unless it is actually implemented and tested

Do not claim implemented AI inference if the repository does not contain it.

## 15. Recommended One-Paragraph Description

Use this wording when you need a concise formal project summary:

> This graduation project presents a decentralized anonymous peer-to-peer overlay prototype for secure group-based communication. The system combines invitation-gated peer admission, post-quantum identity and authentication, heartbeat-based liveness management, gossip and random-walk-assisted discovery, jittered cover traffic, NAT-aware reconnection, and a prototype hidden-service path. The implementation is supported by a simulator dashboard and automated tests, and is positioned as a research-grade cybersecurity prototype rather than a production anonymity platform.

## 16. Related Documentation

- [Build And Demo Guide](BUILD_AND_DEMO.md)
- [Implementation Matrix](IMPLEMENTATION_MATRIX.md)
- [Thesis And Viva Guide](THESIS_GUIDE.md)
- [Protocol Specification](PROTOCOL.md)
- [Architecture Guide](ARCHITECTURE.md)
- [Security Notes](SECURITY.md)
