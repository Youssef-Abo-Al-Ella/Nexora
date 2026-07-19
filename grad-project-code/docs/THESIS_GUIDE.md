# Thesis And Viva Guide

## 1. Purpose

This document is written for the graduation-book, supervisor review, and viva presentation. It gives ready-to-use wording, a safe academic framing, and a practical way to present the repository without overclaiming.

## 2. Suggested Project Titles

Use one of these, depending on how formal you want the title to sound.

### Option A

Post-Quantum Anonymous Peer-to-Peer Overlay Network For Decentralized Secure Communication

### Option B

Design And Implementation Of A Decentralized Anonymous Overlay Using Post-Quantum Authentication And Random-Walk Discovery

### Option C

Secure Group-Based Anonymous Communication Overlay With Post-Quantum Identity, Cover Traffic, And Hidden-Service Prototyping

## 3. Ready-To-Use Abstract

Use or adapt the following abstract:

> This project presents the design and implementation of a decentralized anonymous peer-to-peer overlay prototype for secure communication. The system organizes peers into bounded groups, controls admission through invitation-gated onboarding, and authenticates nodes using post-quantum cryptographic primitives. To strengthen privacy, the design incorporates gossip-based discovery, random-walk forwarding, jittered cover traffic, and a prototype hidden-service communication path. The implementation is supported by a simulator dashboard and automated tests, enabling functional, security-oriented, and performance-oriented evaluation. The project is positioned as a cybersecurity research prototype rather than a production anonymity network, and therefore documents both its implemented strengths and its remaining hardening tasks.

## 4. Problem Statement Wording

This is safe report wording:

> Existing peer-to-peer systems often rely on centralized coordination, deterministic discovery behavior, or classical public-key assumptions that weaken long-term resilience. The problem addressed by this project is how to build a decentralized overlay that provides controlled peer admission, realistic networking behavior, and stronger privacy-oriented communication under a post-quantum identity and authentication model.

## 5. Research Questions

You can use these as formal research questions:

1. Can a decentralized group-based overlay support secure peer admission without a permanent central coordinator?
2. Can post-quantum authentication be integrated into a practical peer-to-peer overlay prototype?
3. Do random-walk discovery and cover traffic improve the privacy posture of the overlay compared with deterministic direct behavior?
4. Can anonymity-oriented protocol ideas be demonstrated alongside realistic systems concerns such as NAT traversal, reconnection, and testing?

## 6. Claimed Contributions

The strongest contributions to claim are:

1. A real implementation of a decentralized anonymous overlay prototype rather than a design-only study.
2. A post-quantum migration of the identity, signing, and session-establishment path.
3. Invitation-gated peer admission with anti-Sybil policy constraints.
4. Integration of random walk, cover traffic, and a prototype hidden-service path into the same project.
5. A simulator dashboard and automated tests for demonstration and evaluation.

## 7. Safe Claims And Claims To Avoid

### Safe Claims

- research prototype
- decentralized anonymous overlay prototype
- post-quantum identity and authentication
- invitation-gated admission
- random-walk-assisted discovery
- cover traffic support
- prototype hidden-service path
- simulator-backed demonstration

### Claims To Avoid

- production-secure anonymity network
- Tor-equivalent anonymity guarantees
- fully completed hidden-service infrastructure
- fully implemented AI subsystem
- fully hardened transport with mature AEAD-only design

## 8. Chapter Structure Recommendation

A strong thesis structure would be:

1. Introduction
2. Background And Related Work
3. Problem Definition And Requirements
4. System Design
5. Implementation
6. Security Analysis
7. Experimental Evaluation
8. Limitations And Future Work
9. Conclusion

## 9. What To Put In Each Chapter

### Introduction

- motivation for anonymous communication
- motivation for decentralization
- motivation for post-quantum migration
- project objectives and contributions

### Background And Related Work

- anonymous overlays
- P2P routing
- post-quantum cryptography
- traffic analysis and cover traffic
- hidden services and onion-routing concepts

### Problem Definition And Requirements

- functional requirements
- non-functional requirements
- threat model
- system constraints

### System Design

- overlay structure
- group hierarchy
- invitation workflow
- heartbeat and election
- gossip and random walk
- cover traffic strategy
- hidden-service design direction

### Implementation

- repository structure
- `PeerRouter`
- crypto layer
- socket/NAT logic
- simulator and dashboard
- testing framework

### Security Analysis

- what is improved by PQ migration
- what invitation controls defend against
- limits of the current anonymity model
- remaining hardening needs

### Experimental Evaluation

- functional scenarios
- handshake validation
- random-walk behavior
- cover-traffic overhead
- reconnection behavior
- demo outcomes

### Limitations And Future Work

- AEAD migration
- complete hidden-service publication
- persistent anti-replay data
- broader internet-scale evaluation
- optional AI analytics extension

## 10. Figures And Tables To Include

Recommended figures:

- overall architecture diagram
- group-tree topology diagram
- PQ handshake sequence
- invitation join flow
- random-walk discovery flow
- cover-traffic timing illustration
- hidden-service intro/rendezvous sequence
- dashboard screenshot with topology

Recommended tables:

- dependency and technology stack
- protocol constants and design choices
- feature-to-module mapping
- feature-to-test mapping
- implemented vs future-work comparison
- evaluation results tables

## 11. Suggested Four-Person Contribution Matrix

If you need a clear division of labor for four students, present it like this:

| Student role | Main responsibilities |
|---|---|
| Student 1 | PQ cryptography, handshake, invitation validation, transport key derivation |
| Student 2 | overlay architecture, grouping, routing, election, protocol orchestration |
| Student 3 | UDP/NAT behavior, reconnection, hidden-service and circuit prototype work |
| Student 4 | simulator dashboard, automated testing, experiments, documentation, optional AI-extension proposal |

Adapt the names later to match the actual team.

## 12. Honest AI Positioning

The repository does not currently implement a production AI module. If one team member is from an AI track, the academically safe framing is:

- the implemented repository is the cybersecurity core
- the simulator and logs create a strong telemetry base for future AI work
- a future AI extension could perform anomaly detection, peer-behavior classification, adaptive cover-traffic control, or failure prediction

If no AI code is added, keep AI in the future-work section, not the implementation chapter.

## 13. Suggested Viva Storyline

For a 10 to 15 minute presentation:

1. Start with the problem: centralized or weakly protected P2P systems are limited.
2. Present the main idea: decentralized groups with post-quantum onboarding and privacy features.
3. Show the architecture: `PeerRouter` plus protocol managers.
4. Explain the security contributions: PQ migration, invitation gating, cover traffic, random walk.
5. Show the live dashboard demo.
6. End with limitations and future work honestly.

This sequence is usually stronger than starting from low-level code.

## 14. Questions You Should Be Ready To Answer

Prepare short answers for:

- Why UDP instead of TCP?
- Why post-quantum now?
- Why use invitation gating?
- What does random walk improve?
- What are the current anonymity limits?
- Why is the simulator path the best demo?
- Where is the AI contribution?

## 15. Safe Short Answers

### Why UDP?

Because the project studies overlay control, NAT traversal, and low-level traffic behavior where datagram control is useful.

### Why post-quantum?

Because long-term identity and onboarding security are important in cybersecurity research, and PQ migration gives the project a stronger modern contribution.

### Why invitation gating?

Because uncontrolled peer admission makes Sybil-style abuse much easier, and invitation limits provide a practical policy control.

### What does random walk improve?

It reduces deterministic discovery paths and supports less predictable dissemination behavior.

### Why not claim full anonymity?

Because the project is a research prototype and does not yet claim internet-scale production anonymity guarantees.

### Where is the AI?

The current repository is the cybersecurity implementation core; AI is a future extension unless an actual analytics module is added and evaluated.

## 16. Closing Statement For The Report

This is a strong concluding sentence:

> The project demonstrates that decentralized overlay management, post-quantum authentication, privacy-oriented discovery behavior, and realistic network recovery mechanisms can be combined in a single cybersecurity prototype, while also revealing the remaining engineering work required for a mature anonymity platform.

## 17. Related Documentation

- [Project Overview](PROJECT_OVERVIEW.md)
- [Implementation Matrix](IMPLEMENTATION_MATRIX.md)
- [Experiments Guide](EXPERIMENTS.md)
- [Security Notes](SECURITY.md)
