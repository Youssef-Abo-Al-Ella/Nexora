# Chapter 1: Abstract And Executive Summary

## 1.1 Project Identity

This graduation project is best classified as a cybersecurity-focused decentralized networking prototype. Its core purpose is to explore how an anonymous peer-to-peer overlay can be built without relying on a permanent central directory, while also modernizing the identity and onboarding path with post-quantum cryptography. The repository is not a diagram-only concept and not a paper-only proposal. It contains C++ protocol code, cryptographic helpers, NAT-aware UDP transport, persistence logic, a simulator DLL, a Python dashboard, and an automated test suite.

The most important academic advantage of the project is that it combines several technical layers into one working prototype:

- decentralized group-based overlay formation
- invitation-gated admission control
- post-quantum identity and authentication
- heartbeat and liveness tracking
- gossip and random-walk-assisted discovery
- normalized cover traffic
- NAT-aware recovery behavior
- a prototype hidden-service path
- simulator-backed demonstrations and automated tests

That combination gives the project enough depth to support a serious project book rather than a short implementation note.

## 1.2 Ready-To-Use Abstract

The following abstract can be used directly as a starting point in the final book:

> This project presents a decentralized anonymous peer-to-peer overlay prototype for secure group-based communication in adversarial environments. The system is organized as a hierarchy of bounded peer groups and combines invitation-gated membership, post-quantum identity and authentication, heartbeat-based liveness management, gossip synchronization, random-walk-assisted discovery, normalized cover traffic, NAT-aware reconnection, and a prototype hidden-service workflow. The implementation is written primarily in modern C++ and is supported by a simulator DLL, a Python dashboard for live demonstrations, and an automated test suite. The project is positioned as a research-grade cybersecurity prototype rather than a production anonymity network, and therefore documents both its implemented strengths and its remaining hardening gaps, especially in end-to-end runtime integration, mature hidden-service publication, and transport modernization toward AEAD.

## 1.3 Executive Summary

The repository implements a multi-layer secure overlay design in which peers are grouped into small bounded sets, each group tracks members and a current head, and limited hierarchy knowledge is exchanged upward and downward. Admission is intentionally restricted: a node does not simply appear in the network and demand entry. Instead, invitation tokens are created by existing peers under anti-Sybil rules such as minimum peer age, maximum invitation count, and invitation cooldown. The node identity model is based on post-quantum public bundles that combine a signature key and a KEM key. During onboarding, peers authenticate each other using signed transcripts and derive a shared secret through the KEM flow.

Once a session exists, the transport uses fixed-size UDP datagrams and protects post-session traffic with derived encryption and authentication subkeys. The system also contains several anonymity-oriented mechanisms. Random walk reduces deterministic discovery behavior. Cover traffic makes idle and active periods look less distinguishable. Circuit and hidden-node subsystems provide a prototype introduction and rendezvous path that is valuable for research, even though it is not yet comparable to a production anonymity network such as Tor.

The project also addresses engineering realism. The UDP layer includes NAT awareness, periodic keepalive behavior, STUN-based public address discovery, and direct hole-punch preparation. Persistence is not only stored in a trivial file. The code contains an ADS-based replicated persistence mechanism with seed-derived stream names, replica repair, and encrypted section storage. A simulator and browser-accessible dashboard expose overlay growth, traffic behavior, ADS recovery, and hidden-circuit demonstrations in a faculty-friendly form.

## 1.4 What The Repository Actually Delivers

The strongest implemented or substantially implemented areas are:

- post-quantum identity generation through `PQIdentity`
- signed handshake transcripts and KEM-based session establishment
- invitation issuance and validation
- group formation and bounded membership
- deterministic head election aligned with the final post-quantum design
- heartbeat-based liveness tracking
- gossip exchange and random-walk replay suppression
- fixed-size encrypted transport datagrams
- normalized egress cadence and cover traffic
- NAT keepalive and reconnection assistance
- prototype circuit construction and hidden-service introduction flow
- dashboard-driven simulation and integration testing

These areas are enough to justify a rich implementation chapter and a meaningful evaluation chapter.

## 1.5 What The Repository Does Not Yet Fully Deliver

The documentation must be careful not to overstate the current state of the project. A technically honest report should explain that:

- the plain `GradProject` executable is not yet the richest working entry point
- `main.cpp` currently collects arguments without passing them into `ApplicationRuntime`
- `ApplicationRuntime::run()` still ends with placeholder behavior after basic initialization
- the simulator DLL and dashboard are the best real demonstration path
- hidden-service publication remains research-grade and local/demo-oriented
- the transport currently uses encrypt-then-HMAC rather than a single AEAD construction
- the anonymity claims should remain prototype-level, not internet-scale production-level

These limitations do not weaken the project. They sharpen its academic credibility.

## 1.6 Why This Is A Strong Cybersecurity Graduation Project

For a senior-level graduation project in cybersecurity, the repository has several strengths that examiners usually value:

- it addresses a real security problem space instead of a toy application
- it includes actual systems code rather than only slideware or pseudocode
- it uses current post-quantum primitives instead of staying with older classical assumptions
- it combines network security, applied cryptography, distributed systems, and testing
- it provides a runnable and explainable demonstration environment
- it contains prototype-grade anonymity mechanisms that are concrete enough to be evaluated

In other words, the project is not just "a secure chat app" and not just "a DHT experiment". It is a layered overlay security prototype with a wide technical surface.

## 1.7 Suggested Keywords

The final book can use the following keywords:

- decentralized overlay network
- anonymous communication
- post-quantum cryptography
- invitation-gated admission
- random walk discovery
- cover traffic
- NAT traversal
- hidden services
- peer-to-peer security
- cybersecurity prototype

## 1.8 Suggested Committee-Facing Summary Paragraph

If the committee asks for a concise project summary during the viva or in the introduction, the safest answer is:

> The project implements a decentralized anonymous overlay research prototype in which peers form bounded groups, authenticate using post-quantum identity bundles, join through signed invitation tokens, exchange topology knowledge through gossip and random walk, and hide traffic patterns through fixed-size encrypted datagrams and cover traffic. The system also includes NAT-aware reconnection behavior, ADS-backed persistence experiments, and a simulator dashboard that demonstrates overlay growth, message flow, recovery, and prototype hidden-service circuits.

## 1.9 Chapter Roadmap

The rest of the book should flow in this order:

- the problem, motivation, and objectives
- functional requirements, threat model, and scope boundaries
- architecture and component design
- transport, message format, and runtime execution
- cryptography, identity, invitation control, and election design
- overlay behavior, gossip, heartbeat, and reconnection
- anonymity mechanisms, circuits, and hidden services
- persistence, ADS, resources, and DHT infrastructure
- simulator and dashboard demonstration workflow
- module-by-module implementation details
- testing, validation, and evaluation
- limitations, security assessment, and future work

This ordering makes the book read like a serious engineering report rather than a collection of unrelated implementation notes.
