# Experiments and Evaluation Guide

## 1. Purpose

This document is meant to help write the **results** and **evaluation** chapters of the grad-project book.

It does not assume the results in advance. Instead, it gives you a structure for:

- what to measure
- why it matters
- how to present it
- how to connect measurements back to the system design

## 2. Recommended Evaluation Questions

### 2.1 Functional Questions

- Can a fresh node create a network successfully?
- Can a second node join with a valid invitation?
- Does the PQ handshake complete successfully?
- Are heartbeats exchanged correctly after joining?
- Does random walk discover neighboring topology entries?
- Does cover traffic continue even when no application payload is sent?

### 2.2 Security Questions

- Does a modified invitation signature get rejected?
- Does a malformed public bundle get rejected?
- Does a tampered handshake transcript fail verification?
- Does random-walk replay suppression reject duplicate walk identifiers?

### 2.3 Performance Questions

- What is the cost of PQ identity generation?
- What is the latency of the PQ handshake?
- What bandwidth overhead is introduced by cover traffic?
- How does random-walk hop count affect discovery delay?
- How does heartbeat and cover traffic affect CPU/network usage?

## 3. Suggested Experimental Sections

## 3.1 Environment

Include:

- OS version
- compiler version
- OpenSSL version
- hardware specs
- number of nodes used in experiments
- whether runs were local, LAN, VM-based, or multi-host

## 3.2 Baseline Functionality

Suggested demonstration:

1. Start node A in `create` mode.
2. Start node B in `join` mode with valid token and public bundle.
3. Verify successful handshake and group membership.
4. Observe heartbeat exchange.
5. Observe background gossip / random walk.

## 3.3 Post-Quantum Validation

Suggested measurements:

- key generation time for `ML-KEM-768` and `ML-DSA-65`
- handshake completion time
- signature verification success and failure cases
- derived shared-secret consistency

Suggested table:

| Test | Expected result | Observed result |
|---|---|---|
| PQ identity generation | success | fill with your data |
| ML-DSA sign/verify | valid signature accepted | fill with your data |
| ML-KEM encaps/decaps | same shared secret on both sides | fill with your data |
| tampered transcript | rejected | fill with your data |

## 3.4 Cover Traffic Evaluation

Measure:

- average packets per second with cover traffic off
- average packets per second with cover traffic on
- bandwidth overhead
- whether traffic remains visible during idle application periods

Suggested analysis:

- explain that cover traffic trades bandwidth for reduced observability
- discuss whether the overhead is acceptable for the intended environment

## 3.5 Random-Walk Evaluation

Measure:

- success rate of discovery
- average discovery delay
- effect of hop count
- effect of delay jitter

Suggested table:

| Max hops | Delay jitter | Discovery success | Avg latency |
|---:|---:|---:|---:|
| 2 | fill | fill | fill |
| 4 | fill | fill | fill |
| 6 | fill | fill | fill |

## 3.6 Reconnection Evaluation

Suggested scenario:

1. Start two peers.
2. Interrupt one node or simulate inactivity.
3. Observe heartbeat timeout.
4. Observe reconnect loop / punch-sync behavior.
5. Restore connectivity and verify recovery.

Questions to answer:

- how quickly is failure detected?
- how quickly is reconnection attempted?
- does the system reestablish communication without manual restart?

## 4. Suggested Figures for the Book

Recommended diagrams:

1. full runtime architecture diagram
2. group-tree topology diagram
3. PQ handshake sequence diagram
4. join flow with invitation validation
5. random-walk discovery flow
6. cover-traffic timing illustration
7. reconnection / NAT recovery state diagram

## 5. Results Writing Template

You can use this style:

> The evaluation showed that the runtime successfully created and joined overlay groups using the post-quantum identity layer. The PQ handshake completed reliably under the tested environment, and invalid transcript modifications were rejected as expected. Random-walk discovery introduced moderate latency overhead but improved non-deterministic discovery behavior. Continuous cover traffic increased bandwidth usage, yet reduced the distinction between idle and active communication phases.

## 6. Honest Discussion Points

Good discussion topics:

- The PQ migration improved long-term cryptographic relevance.
- The main engineering cost was larger identity and handshake payload size.
- The system still needs AEAD transport hardening.
- The hidden-node and circuit layers remain an active future-work area.
- Cover traffic improves privacy but imposes measurable overhead.
- Random walk improves unpredictability but increases latency.

## 7. Good Final Evaluation Framing

A strong conclusion is:

> The prototype demonstrates that decentralized anonymous overlay design, post-quantum peer authentication, random-walk-assisted discovery, and continuous cover traffic can be integrated into a single experimental system. The implementation validates the feasibility of the approach while also revealing the practical tradeoffs in performance, complexity, and incomplete anonymity-layer maturation.
