# Chapter 5: Runtime Execution, Transport, And Message Flow

## 5.1 Purpose Of This Chapter

This chapter explains how the system behaves at runtime, how messages are represented, how encrypted datagrams are formed, and how the major protocol flows move through the code. It is one of the most important chapters because it connects design claims to observable behavior.

## 5.2 Runtime Modes And Configuration Surface

`ApplicationRuntime::RuntimeConfig` exposes a configuration model with fields for:

- `mode` with values such as create, join, and idle
- `hidden_mode`
- `cover_traffic_enabled`
- `crypto_profile`
- `random_walk_max_hops`
- `random_walk_delay_jitter_ms`
- `join_ip` and `join_port`
- demo-facing values such as `node_name`, `log_file`, `work_dir`, `resource_image_path`, `dht_key_path`, `persistence_key`, and `control_port`

The static `parse_args` helper understands command-line options including:

- `--mode`
- `--hidden`
- `--cover-traffic`
- `--crypto-profile`
- `--random-walk-hops`
- `--random-walk-delay-ms`
- `--join-ip`
- `--join-port`
- `--node-name`
- `--log-file`
- `--control-port`
- `--work-dir`
- `--resource-image`
- `--dht-key-path`

However, the book must immediately add the critical implementation note: `main.cpp` does not currently pass parsed arguments into `ApplicationRuntime`, so this configuration interface is best described as a designed and tested surface rather than a fully wired production CLI.

## 5.3 `PeerRouter` Runtime Lifecycle

The operational lifecycle of `PeerRouter` is:

1. construct the router with references to low-level components and the local node ID
2. optionally bootstrap from executable resources
3. either create a network or join one
4. start worker loops
5. receive, decrypt, dispatch, and transmit messages until stopped

When a network is created, the router:

- ensures the local PQ identity exists
- derives a new group ID from the public bundle and current time
- sets itself as the head
- creates a self-node record with loopback IP and local port
- registers itself as the first member
- registers itself in the invitation manager

When joining a network, the router:

- stores pending join contact information
- stores the join token
- requires the contact node to expose a public bundle
- initiates a bootstrap handshake

## 5.4 Core Worker Loops

The main long-lived loops are:

### Receive Loop

The receive loop reads raw UDP datagrams from the socket, attempts decryption either with an endpoint session key or through bootstrap decryption logic, verifies protocol version, and dispatches the resulting `Message` by type.

### Heartbeat Loop

The heartbeat loop sends liveness updates at the configured heartbeat cadence and supports group-level liveness maintenance.

### Epoch Loop

The epoch loop advances maintenance behavior across longer windows and is responsible for triggering election-related activity.

### Gossip Loop

The gossip loop spreads limited topology summaries and interacts with random-walk behavior.

### Transport-Normalization Loop

This loop is especially important. It turns queued outgoing traffic into fixed-size outbound packets at a constant cadence. That design directly supports the privacy story because it reduces obvious size and timing leakage.

### Circuit-Maintenance Loop

This loop maintains circuit state and extension behavior for anonymity-oriented features.

### Reconnect Loop

This loop reacts to isolation or liveness degradation, probes peers, assists hole punching, and escalates discovery from local relations toward parent or grandparent paths.

## 5.5 Protocol Constants That Shape Runtime Behavior

Several compile-time constants matter to the report:

- maximum group size: 8
- minimum meaningful election size: 3
- heartbeat interval: 3 seconds
- liveness threshold: 10 seconds
- epoch duration: 300 seconds
- gossip interval: 12 seconds
- random walk max hops: 6
- circuit min hops: 3
- circuit max hops: 7
- normalized egress interval: 50 milliseconds
- cover-traffic interval: 500 milliseconds
- cover-traffic jitter: 200 milliseconds
- bootstrap challenge window: 30 seconds

Including these concrete numbers strengthens the final report because they show the system is parameterized rather than hand-waved.

## 5.6 Message Model

All protocol traffic is represented through `protocol::Message`. A message contains:

- a fixed header
- a variable payload

The header fields are:

- version: 1 byte
- message type: 1 byte
- payload length: 2 bytes
- sequence number: 4 bytes
- sender ID: 32 bytes
- timestamp: 8 bytes
- flags: 2 bytes
- HMAC: 32 bytes

Total header size: 82 bytes.

This is a useful table to include in the final book because it lets the reader reason concretely about the wire format.

## 5.7 Message Types

The protocol enumerates message types for:

- handshake initiation and response
- heartbeats
- group join and membership control
- invitation traffic
- slot query and slot response
- election signaling
- gossip sync and random walk
- circuit creation, extension, relay, and destruction
- application data
- hidden introduce and hidden rendezvous
- bandwidth probes
- status beacon and punch synchronization

This breadth shows that the protocol is not limited to one or two message families.

## 5.8 Transport Protection Model

The transport model is layered.

### Bootstrap Datagrams

Before a session exists, the router expects an implicit bootstrap datagram layout built around:

- a length field for the KEM ciphertext
- the KEM ciphertext itself
- encrypted inner message material
- an authentication code

The important security property is that bootstrap datagrams do not expose an outer plaintext protocol header describing handshake type to a passive observer.

### Post-Session Datagrams

After a session exists, the router derives transport subkeys from the shared session secret:

- an encryption key
- an authentication key

Normal peer traffic is then carried as an encrypted datagram whose inner header and payload are both concealed.

The code audit and tests show that the design uses AES-256-CTR for encryption and HMAC-SHA256 for authentication. This is strong enough for a prototype, but the final report must accurately note that it is not yet a single AEAD construction.

## 5.9 Fixed-Size Egress And Padding

The socket layer and router work together to normalize outbound traffic.

- `udp_sock::send_data` pads short packets to `BUFFER_SIZE`
- `PeerRouter` serializes queued datagrams into fixed-size buffers
- cover traffic uses dummy payloads sized to `CIRCUIT_CELL_SIZE`

This means that a passive nearby observer learns less from packet size than it would in a naive unpadded design.

## 5.10 Important Message Flows

### 5.10.1 Create-Network Flow

1. The local identity is generated if needed.
2. A new group ID is derived from public bundle material and current time.
3. The node becomes the initial head.
4. The node is inserted as the first group member.
5. Background loops start.

### 5.10.2 Join Flow

1. The joining side stores the contact node and invitation token.
2. The joining side sends a bootstrap handshake initiation to the contact.
3. The responder verifies the signed transcript and freshness window.
4. The responder encapsulates a shared secret to the initiator’s public bundle.
5. Both sides derive a session key and remember the session.
6. The actual join request can then be sent through the protected path.

### 5.10.3 Heartbeat Flow

1. A node periodically sends its liveness information.
2. Receivers update per-peer heartbeat state.
3. Stale peers eventually fall outside the liveness threshold.
4. Election and reconnection logic can react to that state.

### 5.10.4 Gossip And Random-Walk Flow

1. Nodes periodically exchange compact group summaries.
2. Nonces are tracked so replayed walks are rejected.
3. The node may probabilistically forward or respond depending on TTL and local logic.

### 5.10.5 Application Data Flow

1. The sender constructs a `DATA` message.
2. If no session exists, the router attempts to start one.
3. Once a session exists, the data is queued for normalized egress.
4. The datagram is transmitted as a fixed-size encrypted packet.
5. The receiver decrypts, dispatches, and records the payload.

## 5.11 Why This Chapter Matters For The Final Book

This chapter gives you the material needed to explain that the project is not just "a bunch of secure classes". It is a runtime model with concrete packet structure, sequencing, worker threads, cadence, replay checks, and explicit flow design. That is exactly the level of detail expected in a strong senior cybersecurity project.
