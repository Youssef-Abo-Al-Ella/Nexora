# Chapter 15: Protocol Message Reference

## 15.1 Purpose Of This Appendix Chapter

This chapter is designed as a report appendix or detailed reference section. Its purpose is to give the final book a message-level catalog so the reader can see that the protocol is not informal. Even where some payload structures are partially routed through higher-level managers, the message taxonomy itself is already rich and useful for documentation.

## 15.2 Message Families

The message enum in `protocol::MessageType` divides the protocol into major families:

- handshake
- heartbeat
- group membership
- invitation
- slot query
- election
- gossip and random walk
- circuit
- application data
- hidden-node specific messages
- bandwidth probe
- reconnection and NAT assistance

This separation is one of the clearest signs that the protocol was designed as a layered overlay rather than an ad hoc collection of bytes.

## 15.3 Handshake Messages

### `HANDSHAKE_INIT`

Purpose:

- start authenticated bootstrap
- present the initiator’s public bundle
- prove possession of the signing key
- carry freshness data and KEM-related material

Observed payload content in the current code path:

- peer public bundle
- nonce
- challenge timestamp
- KEM ciphertext
- signature over transcript

### `HANDSHAKE_RESPONSE`

Purpose:

- answer the bootstrap request
- confirm the responder’s identity
- return responder KEM material
- provide a signed transcript response

Observed payload content:

- responder public bundle
- nonce
- challenge timestamp
- responder KEM ciphertext
- signature

### `HANDSHAKE_COMPLETE`

Purpose:

- reserved handshake-completion message family for finishing session establishment where needed

The final book can mention that the enum reserves a complete step even where the richest tested bootstrap path is centered on init and response.

## 15.4 Heartbeat Messages

### `HEARTBEAT`

Purpose:

- advertise liveness
- advertise epoch participation
- carry uptime and bandwidth context

### `HEARTBEAT_ACK`

Purpose:

- optional acknowledgement family for heartbeat-oriented control paths

The current liveness story mainly relies on processed heartbeat freshness and epoch timing.

## 15.5 Group Membership Messages

### `JOIN_REQUEST`

Purpose:

- request admission to a group after invitation and bootstrap prerequisites are satisfied

This family should be described as part of the authenticated onboarding path rather than as an unauthenticated discovery message.

### `JOIN_ACCEPT`

Purpose:

- confirm successful group admission

### `JOIN_REJECT`

Purpose:

- reserve a negative path for denied membership

### `GROUP_INFO_SYNC`

Purpose:

- reserve group-state synchronization semantics where broader group detail exchange is needed

### `MEMBER_ANNOUNCE`

Purpose:

- tell peers about newly relevant members or updated member visibility

### `MEMBER_LEAVE`

Purpose:

- reserve explicit leave signaling

## 15.6 Invitation Messages

### `INVITATION`

Purpose:

- general invitation-related signaling family

### `INVITATION_ACK`

Purpose:

- acknowledgement family for invitation workflows

### `INVITATION_TOKEN`

Purpose:

- transfer or identify invitation-token-bearing protocol state

The report should pair these message names with the more detailed invitation-token structure described in the admission-control chapter.

## 15.7 Slot Query Messages

### `SLOT_QUERY`

Purpose:

- search for available capacity when a group is full
- support bounded propagation through the overlay

### `SLOT_RESPONSE`

Purpose:

- report available placement opportunities or routing hints for admission

This message family is particularly relevant when explaining overflow placement and hierarchical growth scenarios in the dashboard.

## 15.8 Election Messages

### `ELECTION_PROPOSE`

Purpose:

- propagate election-related information tied to epoch change

### `ELECTION_COMMIT`

Purpose:

- reserve a follow-up stage in election signaling

### `ELECTION_RESULT`

Purpose:

- announce or confirm the final elected head

Even though the final implemented winner selection is deterministic rather than VRF-driven, the election message family remains part of the protocol surface.

## 15.9 Gossip And Random-Walk Messages

### `GOSSIP_SYNC`

Purpose:

- exchange compact summaries of known groups

Typical record semantics:

- group ID
- head ID
- head IP and port
- epoch
- level

### `GOSSIP_ACK`

Purpose:

- acknowledgement family for gossip interactions

### `RANDOM_WALK_REQUEST`

Purpose:

- carry a discovery walk with TTL and replay-protected nonce behavior

### `RANDOM_WALK_RESPONSE`

Purpose:

- return randomized discovery information when forwarding stops or a response is chosen

## 15.10 Circuit Messages

### `CIRCUIT_CREATE`

Purpose:

- establish the first hop of a new circuit
- deliver onion-skin material to the first relay

### `CIRCUIT_CREATED`

Purpose:

- confirm first-hop establishment

### `CIRCUIT_EXTEND`

Purpose:

- request extension of an already active circuit toward another hop

### `CIRCUIT_EXTENDED`

Purpose:

- confirm that extension completed

### `CIRCUIT_RELAY`

Purpose:

- carry layered relay cells through the circuit

### `CIRCUIT_DESTROY`

Purpose:

- tear down a circuit explicitly

These message families are essential in the anonymity chapter because they show that the circuit model is not only conceptual.

## 15.11 Application Data Messages

### `DATA`

Purpose:

- carry ordinary application payloads
- also serve as the message type used for fixed-size cover cells in protected transport

### `DATA_ACK`

Purpose:

- acknowledgement family for application data where needed

The book should point out that `DATA` is used both for meaningful application payloads and for dummy traffic under fixed-size protection.

## 15.12 Hidden-Node Specific Messages

### `HIDDEN_INTRODUCE`

Purpose:

- carry introduce-envelope or hidden introduction material to the hidden service path

### `HIDDEN_RENDEZVOUS`

Purpose:

- coordinate rendezvous-related hidden-session behavior

### `HIDDEN_DATA`

Purpose:

- reserve hidden-service-specific data semantics beyond ordinary `DATA`

The exact introduction envelope is documented in the hidden-node chapter.

## 15.13 Bandwidth Probe Messages

### `BANDWIDTH_PROBE`

Purpose:

- reserve or support bandwidth characterization paths useful for relay selection or diagnostics

### `BANDWIDTH_PROBE_ACK`

Purpose:

- acknowledgement family for bandwidth probe logic

This family connects conceptually to relay selection based on minimum bandwidth thresholds.

## 15.14 Reconnection And NAT Assistance Messages

### `STATUS_BEACON`

Purpose:

- advertise node recovery or relation status during reconnection workflows

### `PUNCH_SYNC`

Purpose:

- coordinate hole-punch attempts between peers

### `PUNCH_ACK`

Purpose:

- acknowledge punch-coordination steps

### `PUNCH_RESULT`

Purpose:

- report outcome or inferred result of punch attempts

These message families are particularly important in the practical resilience story of the project.

## 15.15 Header Flags

The message header includes flags such as:

- encrypted
- signed
- circuit
- padded
- hidden
- recon probe
- NAT assist

The final report can explain that these flags allow the system to attach semantic transport hints without changing the message type taxonomy itself.

## 15.16 Why This Appendix Is Useful In The Final Book

This appendix can be turned directly into:

- a protocol reference section
- a message taxonomy table
- an appendix figure or table set
- a viva aid when explaining how many subsystems exist

It is especially effective when paired with one message-sequence diagram for handshake, one for join, and one for hidden introduce plus rendezvous.
