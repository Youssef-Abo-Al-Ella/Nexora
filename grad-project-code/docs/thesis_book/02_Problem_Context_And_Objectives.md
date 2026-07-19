# Chapter 2: Problem Context And Objectives

## 2.1 Background

Modern secure communication systems often depend on some centralized component even when they claim to be distributed. This central point may be a directory server, a bootstrap service, a trusted registration authority, or a relay infrastructure with globally known entry points. That dependence creates several problems. First, it creates a surveillance target. Second, it creates an administrative dependency. Third, it produces a single high-value failure point. For a cybersecurity graduation project interested in privacy and resilience, it is therefore natural to ask whether a more decentralized overlay can still enforce security, resist trivial abuse, and remain practical enough to demonstrate.

Anonymous overlays make the problem harder. It is not enough to connect peers. The system must also consider linkability, discovery behavior, traffic patterns, peer impersonation, and uncontrolled network growth. A naive peer-to-peer design may be decentralized, but it may still leak too much timing information, admit malicious peers too easily, or rely on outdated classical cryptography that is increasingly less attractive for long-lived security designs.

## 2.2 Core Problem Statement

The central problem addressed by this project is:

> How can a decentralized peer-to-peer overlay support authenticated admission, limited anonymity, and resilient communication behavior without relying on a permanent central directory and while moving its identity and onboarding layer toward post-quantum cryptography?

This breaks into several sub-problems:

- how to organize peers without a central coordinator
- how to decide who is allowed to join
- how to authenticate peers without classical long-term assumptions
- how to reduce simple traffic-analysis signals
- how to keep the network functioning under NAT and peer churn
- how to demonstrate all of that in a way that faculty can inspect and test

## 2.3 Motivation For A Cybersecurity Project

This project fits cybersecurity particularly well because the interesting design decisions are security decisions:

- the decision to gate admission through invitations is an anti-abuse policy decision
- the decision to use post-quantum identity bundles is a long-term cryptographic risk decision
- the decision to send fixed-size encrypted datagrams is a traffic-analysis mitigation decision
- the decision to use cover traffic is a privacy and detectability decision
- the decision to use random walk changes how discoverability and observability interact
- the hidden-service path studies how destination anonymity can be approached without exposing a server endpoint directly

The project is therefore not only about networking. It is about secure networking under realistic adversarial assumptions.

## 2.4 Why A Group-Based Overlay Was Chosen

Instead of building a totally flat overlay in which every node tries to know many other nodes directly, the repository adopts a bounded-group design. Each group has a maximum size of eight members and may have a parent group and child groups. This approach creates several benefits:

- local state remains bounded and easier to manage
- head election is meaningful within a small peer set
- invitations can be tied to group growth policy
- discovery can expand gradually through parent and child relationships
- the dashboard can visualize structure clearly for academic demonstration

The design also creates tradeoffs. Hierarchy knowledge is partial, and routing across groups is less direct than in a flat topology. The project therefore becomes a study in how structure can help control membership and observability while still remaining decentralized.

## 2.5 Why Post-Quantum Migration Was Important

Many academic peer-to-peer projects still rely entirely on classical primitives such as RSA, ECDSA, or Diffie-Hellman-based constructions. That is acceptable for basic coursework, but it is weaker as a final-year cybersecurity statement, especially when the project theme involves secure long-lived identity and future-facing trust assumptions. This repository therefore moves the public-key side of the system toward post-quantum primitives available in the current OpenSSL toolchain:

- `ML-DSA-65` for signatures
- `ML-KEM-768` for key encapsulation
- `HKDF-SHA256` for key derivation

This change makes the project more modern and more defensible as applied security work. It also creates a good research story: the design did not merely bolt on encryption; it reconsidered identity, invitation verification, handshake design, and some election assumptions under a post-quantum direction.

## 2.6 Main Objectives

The objectives of the project can be stated clearly in implementation-oriented language.

### Objective 1: Build A Decentralized Overlay

The first objective is to create a peer-to-peer overlay that can form groups, maintain membership, and exchange topology information without relying on a single permanent coordinator.

### Objective 2: Secure Admission And Identity

The second objective is to ensure that peers are not admitted arbitrarily. Every peer must have a stable identity representation, and the join process must be authenticated through post-quantum signatures, key establishment, and invitation validation.

### Objective 3: Reduce Traffic-Analysis Leakage

The third objective is not to solve anonymity perfectly, but to improve the baseline. The design therefore includes fixed-size cover cells, normalized egress behavior, random walk, and prototype circuit behavior.

### Objective 4: Include Realistic Network Recovery

Many academic anonymity designs ignore the engineering problem of reconnecting nodes across NAT or after temporary isolation. This project includes STUN-based address discovery, keepalive registration, punch assistance, and isolation-handling logic.

### Objective 5: Demonstrate And Evaluate The System

The project must be explainable to faculty. For that reason, the repository includes a simulator DLL, a Python HTTP dashboard, scenario scripts, runtime logs, and tests that exercise protocol behavior, hidden-node workflows, persistence, and demo integration.

## 2.7 Research Questions

The final book can phrase the investigation through the following questions:

1. Can a bounded-group overlay provide manageable decentralized structure without central control?
2. Does invitation-gated admission materially improve resistance to trivial uncontrolled network growth?
3. How practical is post-quantum identity and session establishment in a prototype peer-to-peer overlay?
4. Do random walk and cover traffic produce a more defensible anonymity story than deterministic message exchange alone?
5. How much engineering value is gained by including NAT-aware reconnection and realistic persistence behavior?

These questions give the report a research tone even though the repository is strongly implementation-driven.

## 2.8 Intended Use Cases

The system is not a production messenger, but several use cases motivate its design:

- secure experimental communication among peers that should not rely on a central server
- research into anonymous service introduction without direct endpoint publication
- cybersecurity teaching demonstrations for overlay security and post-quantum migration
- experimentation with traffic normalization and random-walk discovery
- proof-of-concept work for more advanced privacy-preserving platforms

These use cases are valid as long as the final book clearly marks the system as a prototype.

## 2.9 Novelty Of The Final Implemented System

The book should avoid vague novelty claims such as "first ever" or "fully revolutionary". The stronger and more defensible position is to describe the project’s novelty as the integration of several security concepts in one prototype:

- a group-based decentralized overlay
- invitation-gated growth control
- post-quantum public-key identity and onboarding
- fixed-size encrypted UDP transport
- replay-aware bootstrap protection
- dashboard-backed demonstration scenarios
- prototype hidden-service orchestration inside the same project

The integration itself is a contribution.

## 2.10 Practical Goals For The Final Book

The book should not only describe the code. It should help the reader answer:

- what problem the project solves
- why the chosen design makes sense
- how the design maps to implementation
- which parts are mature enough to demonstrate
- which parts are intentionally research-grade
- what future work would be required to make the system stronger

If those questions are answered clearly, the final report will read as a coherent cybersecurity thesis rather than a code dump.
