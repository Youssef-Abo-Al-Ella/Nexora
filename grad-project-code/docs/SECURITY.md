# Security Notes

## 1. Scope

This document describes the security properties, improvements, and current limitations of the project.

It is intentionally honest. The purpose is not to claim production-grade anonymity, but to clearly explain:

- what the system defends against
- what was improved during the implementation
- what still needs hardening

## 2. Main Security Contributions

## 2.1 Post-Quantum Identity Migration

The strongest implemented security improvement is the migration of the public-key identity layer to post-quantum primitives.

Current choices:

- `ML-KEM-768`
- `ML-DSA-65`
- `HKDF-SHA256`

This gives the project a strong CV and research value because it demonstrates:

- PQ identity generation
- PQ-signed peer authentication
- PQ session establishment
- PQ invitation verification

## 2.2 Anti-Sybil Join Controls

The invitation system is designed to slow low-cost identity flooding through:

- age requirements
- invite caps
- cooldown periods
- expiry windows

This is a pragmatic control, not a perfect Sybil defense, but it is a meaningful policy layer for the prototype.

## 2.3 Traffic-Analysis Resistance Measures

The codebase includes:

- fixed-size cover cells
- jittered send timing
- random walk
- non-deterministic discovery forwarding

These do not eliminate traffic analysis, but they improve the system over a plain deterministic overlay.

## 2.4 Reconnection and NAT Awareness

Security projects often ignore recovery behavior. This code includes:

- liveness state tracking
- isolation detection
- NAT punch synchronization
- parent / grandparent escalation

This improves realism and resilience.

## 3. Current Security Model

### Protected Better Than Before

- identity spoofing by unsigned classical join messages
- future quantum attacks against classical RSA-based onboarding
- simple invitation replay after expiry
- straightforward deterministic path discovery
- visible idle-vs-active distinction through absence of traffic

### Still Limited

- transport protection encrypts the full post-session inner message and authenticates the encrypted datagram with encrypt-then-HMAC rather than a single AEAD construction
- bootstrap replay defense now enforces a bounded freshness window and in-memory `(bundle_hash, nonce)` replay suppression, but replay defense is not yet uniformly strict for all message families
- parser hardening is incomplete
- anonymity claims are not validated against global adversaries
- hidden-service behavior is not yet fully complete

## 4. Important Security Distinction

The project is now **post-quantum resistant in its public-key identity and authentication layer**, but not yet “fully post-quantum secure” in every sense.

Why:

- the key-establishment and signatures are PQ
- bootstrap messages are now implicit encrypted envelopes, so runtime Wireshark captures do not expose outer handshake metadata after UDP/IP framing
- the transport now encrypts the full inner protocol message and authenticates the encrypted datagram with derived session subkeys, but it still does not use a single AEAD design
- some advanced anonymity subsystems remain partially implemented

This distinction should be explicitly written in the thesis. It makes the report stronger, not weaker, because it shows engineering honesty.

## 5. Threat Model

### In Scope

- unauthorized peer joins
- token misuse
- peer impersonation through unauthenticated classical key exchange
- basic traffic-shape observation
- future cryptanalytic risk to classical public-key schemes

### Out of Scope

- compromised endpoints
- full global passive adversary
- internet-scale malicious relay ecosystems
- nation-state-level network observation
- production-grade censorship resistance guarantees

## 6. Recommendations for Future Hardening

Highest-value next steps:

1. Replace the current encrypt-then-HMAC transport with AEAD.
2. Add replay windows per peer and per message family.
3. Add fuzzing for message parsing.
4. Add structured security event logging.
5. Add persistence for anti-replay state where needed.
6. Complete the hidden-node and circuit path under the PQ architecture.

## 7. Good Thesis Wording

Useful safe wording:

> The project improves security primarily by migrating identity, invitation authentication, and session-establishment logic to post-quantum primitives, while preserving additional defensive mechanisms such as invitation-gated peer admission, random-walk-assisted discovery, jittered cover traffic, and reconnect-aware liveness management. The current implementation remains a research prototype and therefore documents several hardening tasks as future work, especially transport AEAD integration and complete anonymity-circuit maturation.
