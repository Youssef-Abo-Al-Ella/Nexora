# Chapter 7: Group Management, Gossip, And Reconnection

## 7.1 Purpose Of This Chapter

This chapter explains how the overlay organizes peers after identity and admission have been established. It covers the data model of groups, peer liveness, election, cross-group knowledge spread, and reconnection behavior. Together, these mechanisms form the operational backbone of the network.

## 7.2 Group Data Model

The group layer is centered on three structures:

- `GroupMember`
- `GroupNeighbor`
- `GroupInfo`

`GroupMember` enriches a basic node record with overlay metadata such as:

- join time
- last heartbeat time
- invitations sent
- observed bandwidth
- alive flag
- epoch-active flag

`GroupNeighbor` describes nearby groups through:

- group ID
- head ID
- manager node
- head IP and port
- epoch
- hierarchy level

`GroupInfo` stores:

- local group ID
- member list
- current head ID
- current epoch
- level
- epoch start time
- parent group
- child groups
- known groups above
- known groups below
- reconnection-oriented peer and parent status metadata

This means the group layer is not just a member list. It is a local view of bounded overlay structure and relation state.

## 7.3 Group Size And Hierarchy Policy

The main constants that shape group growth are:

- maximum group size: 8
- minimum meaningful group size: 3
- maximum child groups per parent: 7
- known hierarchy depth above or below: 2 levels

These values are academically useful because they let the report explain the overlay as a bounded, hierarchy-aware system rather than an unstructured swarm.

## 7.4 Membership Operations

The `GroupManager` supports:

- adding a member
- removing a member
- checking whether the group is full
- checking whether a given node is already a member
- counting members

The `add_member` logic enforces two important constraints:

- the group cannot exceed `MAX_GROUP_SIZE`
- duplicate member IDs are rejected

This is simple but important. It means the group layer itself participates in capacity control rather than assuming higher layers will do it perfectly.

## 7.5 Heartbeat And Liveness

The heartbeat subsystem tracks:

- last observed heartbeat time
- peer epoch
- peer uptime
- peer-advertised bandwidth
- peer alive state

The main constants are:

- heartbeat interval: 3 seconds
- liveness threshold: 10 seconds
- heartbeat jitter support constant: 600 milliseconds

From a report perspective, the heartbeat subsystem does two jobs:

1. operational health checking
2. election eligibility control

Peers that are no longer fresh enough do not remain equally trusted as active participants in the next epoch.

## 7.6 Epoch Management

The heartbeat manager and group manager together support epoch behavior.

- epoch duration is 300 seconds
- head election timeout is 30 seconds
- group members are marked as epoch-active based on recent heartbeat freshness

The final book should explain that epochs let the overlay avoid reacting to every tiny fluctuation instantly. Instead, they create windows in which liveness can be assessed and leadership decisions can be stabilized.

## 7.7 Deterministic Leadership

The group manager’s `elect_head` method uses the deterministic lottery described earlier. In operational terms, this means:

- the group does not depend on an external coordinator to assign the head
- all peers can, in principle, recompute the same winner from shared visible data
- election is tied to membership state and epoch

That improves auditability and keeps leadership changes aligned with the group’s public state.

## 7.8 Gossip Design

The gossip subsystem uses compact `GossipEntry` records containing:

- group ID
- head ID
- head IP
- head port
- epoch
- level

The key design idea is to exchange summaries, not full heavy state. This reduces message weight and gives the overlay a scalable way to learn about nearby groups.

### Important Gossip Constants

- gossip interval: 12 seconds
- maximum sync entries per message: 16
- gossip rate limit per minute: 10

### `process_sync`

Incoming gossip entries are merged with deduplication and epoch preference. If a group is already known, the newer epoch wins.

### `get_sync_entries`

The sender provides up to `GOSSIP_MAX_ENTRIES` entries. If more are known, the subsystem returns a randomized subset.

This is a useful point for the report because it shows that the system deliberately limits disclosure and bandwidth.

## 7.9 Random Walk Behavior

Random walk is one of the most important anonymity-oriented discovery features in the project.

### Supported Behavior

- bounded hop count
- probabilistic forwarding
- replay suppression through nonce tracking
- entry selection that can avoid a specified group or head when possible

### Important Constants

- max random-walk hops: 6
- replay window: 180 seconds
- forward probability: 70 percent
- delay jitter: 75 milliseconds

### Why It Matters

If discovery were always fully deterministic, observers could correlate topology requests more easily. Random walk introduces uncertainty and broader exploration behavior. It does not make the network perfectly anonymous, but it makes it less trivially transparent.

## 7.10 Reconnection Model

The reconnection logic is a practical engineering strength of the repository. It deals with a problem many academic anonymity designs ignore: what happens after temporary failure, NAT change, or peer isolation.

### Reconnection State

`PeerRouter` stores reconnect metadata such as:

- peer status
- last probe time
- last handshake time
- last seen time
- probe failure count
- handshake failure count

### Reconnection Constants

- sweep interval: 5 seconds
- sweep jitter: 600 milliseconds
- isolation window: 12 seconds
- punch retry cooldown: 1500 milliseconds
- handshake retry cooldown: 2000 milliseconds
- parent retries before grandparent escalation: 3
- relation active timeout: 20 seconds

### Practical Behavior

When liveness degrades, the router can:

- probe existing peers
- try to refresh handshake state
- send punch synchronization messages
- register or refresh NAT keepalive endpoints
- escalate from direct peers to parent or grandparent relations when isolated

This is valuable in the final report because it demonstrates that the prototype was designed with network instability in mind.

## 7.11 Status And Punch Messages

The message enum includes:

- `STATUS_BEACON`
- `PUNCH_SYNC`
- `PUNCH_ACK`
- `PUNCH_RESULT`

Even if the report does not describe every field of every reconnection payload, it should state clearly that the overlay includes an explicit message family for recovery and NAT assistance rather than treating reconnection as invisible magic.

## 7.12 How These Parts Fit Together

The operational story of the overlay is:

1. peers form bounded groups
2. invitations control who may join
3. heartbeat determines who is alive
4. election determines who leads
5. gossip spreads group knowledge
6. random walk broadens discovery and reduces determinism
7. reconnection preserves practical resilience

This chapter therefore sits at the boundary between distributed systems and security engineering. It explains how a secure, decentralized structure stays alive over time.

## 7.13 Points Worth Emphasizing In The Final Book

- group control is bounded and explicit, not accidental
- liveness and leadership are tied to measurable timing state
- gossip is rate-limited and compact
- random walk is implemented as real logic, not only described conceptually
- reconnection is a first-class part of the design

Those points help separate this project from simpler peer-to-peer coursework.
