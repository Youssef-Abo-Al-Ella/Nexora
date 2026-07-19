# Chapter 6: Cryptography, Identity, And Admission Control

## 6.1 Why This Chapter Is Central

The strongest cybersecurity contribution in the repository is not simply "encryption exists". The deeper contribution is that identity, invitation verification, and session establishment were moved toward a post-quantum design. This chapter should therefore be one of the most detailed chapters in the final book.

## 6.2 The Crypto Layer In The Repository

The `crypto.cpp` layer contains multiple generations of cryptographic code:

- legacy-style RSA helpers
- SHA-256 helper functions
- AES wrapper functions
- `PQIdentity` for post-quantum signatures and KEM operations
- an older `Ed25519_VRF` helper that remains in the tree

The report should explain that the final operational path is centered on `PQIdentity`, while some older classical helpers remain because the repository evolved over time.

## 6.3 `PQIdentity` Design

`PQIdentity` maintains two keypairs:

- a signature keypair
- a KEM keypair

Its hardcoded algorithm labels are:

- `ML-DSA-65`
- `ML-KEM-768`

The class supports:

- generating fresh post-quantum keypairs
- serializing a public bundle
- serializing a private bundle
- loading a private bundle
- verifying a signed message using a public bundle
- encapsulating to a peer’s public bundle
- decapsulating with a local private bundle
- deriving subkeys through HKDF-SHA256

## 6.4 Public Bundle Format

The public bundle is not just a raw key blob. It is a structured record with:

- a bundle prefix
- a signature algorithm label
- a KEM algorithm label
- a PEM-encoded signature public key
- a PEM-encoded KEM public key

The bundle is serialized with explicit length-prefixed fields. This has two major benefits:

- it makes the bundle self-describing
- it lets the system hash the whole bundle into a stable logical node identity

The node ID in the project is derived from the hash of the serialized public bundle. That means identity is linked to the whole advertised public bundle, not only to one half of the key material.

## 6.5 Private Bundle Format

The private bundle follows the same general design idea as the public bundle but contains the private PEM material for the signature and KEM keys. The hidden-node subsystem uses this capability to load a fixed hidden-service private bundle at runtime when hidden mode is enabled.

This is important in the final report because it shows that the system supports both generated and loaded post-quantum identities.

## 6.6 Handshake Design

The handshake is a signed, transcript-oriented, post-quantum-authenticated exchange.

### Initiation Side

The initiator prepares:

- its public bundle
- a nonce
- a challenge timestamp
- a KEM ciphertext relevant to the bootstrap path
- a signature over a structured transcript

The transcript construction is deliberate. The code length-prefixes fields and signs a string that includes identifiers, nonce, timestamp, bundle information, and KEM data. This protects the semantic structure of the handshake instead of signing a loosely concatenated string.

### Responder Side

On receiving a handshake initiation, the responder:

- parses the payload
- checks challenge freshness
- verifies the signature against the presented bundle
- checks replay markers
- encapsulates a shared secret to the initiator bundle
- signs a response transcript
- derives a session key

The initiator then decapsulates the received ciphertext and derives the same session key.

## 6.7 Session Key Expansion

The initial shared secret is not used directly as a transport key. Instead, HKDF-SHA256 derives subkeys for separate purposes. The report should explain at least these outputs:

- payload encryption key
- payload authentication key

This is good design hygiene and also helps explain why transport cryptography is more than a single direct KEM output.

## 6.8 Bootstrap Freshness And Replay Logic

The bootstrap path includes a bounded challenge window and replay-cache logic. The key ideas are:

- challenge timestamps must remain inside a configured time window
- replay suppression uses a marker derived from bundle hash and nonce
- replay-cache entries are swept over time

This is one of the most concrete anti-replay stories in the repository and deserves clear coverage in the book.

## 6.9 Invitation Tokens

The invitation system is a major security-control mechanism. An invitation token contains:

- 32 token bytes
- the inviter node ID
- the inviter signature
- creation time
- expiry time
- a used flag

The token signature is computed over:

- the raw token bytes
- the invitee public-key hash

This binds the invitation to a particular intended invitee rather than letting the token float freely among arbitrary new peers.

## 6.10 Invitation Policy Rules

The code enforces several anti-abuse rules:

- minimum peer age before inviting
- maximum number of invitations per peer
- cooldown period between invitations
- expiry window for join completion

These are simple, but they make the system more mature than an always-open join design.

## 6.11 Deterministic Head Election

The codebase still contains comments and helpers related to older election ideas such as VRF-style logic. However, the implemented group election flow is a deterministic post-quantum-safe lottery:

1. collect member public bundles
2. sort them
3. build an election seed from the ordered bundle set and epoch
4. compute a score for each eligible member from seed, node ID, and advertised bundle
5. elect the lexicographically smallest score

This change is academically important. The final book should say:

- the earlier concept considered VRF-style election
- the implemented system uses a deterministic PQ-aligned signed-lottery approach
- the change was driven by implementation realism and post-quantum alignment

That is a strong engineering narrative, not a weakness.

## 6.12 Symmetric Protection In The Repository

The repository uses AES wrappers in multiple places:

- transport datagram protection
- hidden payload protection
- ADS persistence encryption
- layered circuit cell operations

The exact modes differ by subsystem, which the report should mention carefully:

- transport and hidden payload logic rely on AES-256-CTR-oriented wrappers in the main crypto helper path
- ADS persistence uses AES-256-CBC with explicit padding logic

This means the book should avoid phrases such as "one unified symmetric security layer". The system uses multiple symmetric paths depending on subsystem needs.

## 6.13 What The Crypto Chapter Should Claim

Safe and accurate claims include:

- the project migrated identity and onboarding toward post-quantum primitives
- session establishment is built around signed transcripts and KEM shared secrets
- invitation tokens are post-quantum authenticated
- hidden payloads use KEM-derived symmetric protection
- transport uses derived symmetric encryption and authentication keys

Claims the chapter should avoid:

- "every security property is fully post-quantum complete"
- "all transport is AEAD-based"
- "the hidden-service stack is cryptographically mature in production terms"

## 6.14 Why This Is A High-Value Academic Contribution

Many student projects use security vocabulary at the edge and ordinary networking at the center. In this repository, the security design is central. Identity, admission, handshake, replay control, and hidden payload protection are not decorative features. They shape the architecture itself. That makes the cryptography chapter one of the most important chapters in the project book.
