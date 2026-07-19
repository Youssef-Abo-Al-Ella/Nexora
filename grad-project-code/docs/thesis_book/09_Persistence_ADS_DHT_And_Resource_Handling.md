# Chapter 9: Persistence, ADS, DHT, And Resource Handling

## 9.1 Why This Chapter Matters

This chapter is one of the most distinctive parts of the repository. Many student network projects store state in a plain text file and stop there. This project instead experiments with an ADS-based replicated persistence layer, a database wrapper, executable resource support, and DHT infrastructure. Even when some of these paths are still prototype-grade, they add important engineering depth.

## 9.2 Database Layer

The `database` class stores node records keyed by 32-byte node ID. It uses:

- an in-memory hash table
- a shared mutex for concurrent read/write control
- a dirty flag
- an `ADS` instance as its persistence backend

The database supports:

- add node
- get node by ID
- delete node
- update node
- flush

Node records are serialized through `node::to_string()` and reloaded with `node::from_string()`. This means the database is intentionally lightweight, but it still provides a structured persistence interface rather than letting every module manage raw files independently.

## 9.3 Node Serialization

The node record serialization includes:

- IP
- port
- node ID as hex
- AES key length and data
- public-key bundle length and data
- last-seen timestamp

This is useful in the book because it shows that peer records persist more than just an address. They also preserve security-related and timing-related information.

## 9.4 What ADS Means In This Repository

`ADS` refers to an Alternate Data Stream based storage experiment on Windows. In the repository, ADS is not just a one-stream wrapper. It is a deterministic, seed-driven, replicated persistence mechanism with recovery behavior.

This makes it academically interesting for two reasons:

1. it gives the project a stealth and resilience angle
2. it demonstrates nontrivial storage engineering beyond ordinary file I/O

## 9.5 ADS Design Goals

The ADS layer aims to provide:

- encrypted local storage
- deterministic stream-name derivation from seed material
- multiple replica copies across host paths
- recovery of broken or missing replicas
- logical section separation inside a shared container

The final report should describe it as a persistence and resilience experiment, not as guaranteed forensic invisibility.

## 9.6 ADS Internal Structure

The implementation maintains:

- a seed-derived AES key
- metadata resource naming
- section naming
- logical storage naming
- selected host paths
- multiple ADS stream names
- shared file handles
- initialization and recovery state

The encrypted container uses a custom section serialization format and AES-CBC encryption with explicit padding management. The implementation also carries a container magic marker and explicit length fields for sections.

## 9.7 Replica Strategy

The ADS layer aims for multiple copies of the same logical blob. Important configuration ideas visible in the code include:

- target replica count around 5 copies
- tolerated variation up to 7 possible copies
- host-path validation to avoid dangerous or unsuitable system locations
- generation or repair of missing host paths
- synchronization of the canonical blob across replicas

This design is useful for the report because it turns persistence into a small resilience subsystem rather than a passive file write.

## 9.8 Seed And Metadata Handling

The ADS layer bootstraps from executable resources and deterministic seed material. From that seed, it derives:

- an AES key
- metadata resource names
- section names
- ADS stream names

This seed-driven determinism is central to the architecture. It means the layout is recoverable from trusted seed material rather than depending purely on random filenames recorded elsewhere.

## 9.9 Why The ADS Layer Is Security-Relevant

The ADS layer contributes to the project’s cybersecurity value in several ways:

- it reduces obvious persistence simplicity
- it encrypts stored blobs
- it explores recovery and redundancy behavior
- it demonstrates awareness that local state handling is part of security

The book should still remain honest: ADS should not be marketed as magical stealth storage that defeats all forensic analysis. It is better described as a resilient and less conventional persistence experiment.

## 9.10 DHT Infrastructure

The `DHTManager` wraps libtorrent-backed DHT behavior and stores:

- current public IP
- announced port
- pending lookup requests
- alert dispatching infrastructure
- network monitoring hooks

It supports:

- start and stop
- announce
- find
- NAT mapping
- public ID retrieval
- public IP and port reporting

This is enough to justify a DHT subsection in the final book.

## 9.11 DHT Announcement Logic

When announcing, the manager tries to determine the public endpoint by:

- asking the UDP socket for its public address
- falling back to public-IP lookup logic if necessary

It then encodes records of the form:

- IP
- port
- timestamp

and places them into the DHT through libtorrent mutable-item support.

This matters because the project is not just maintaining a local overlay. It has infrastructure hooks for broader distributed discovery.

## 9.12 DHT Lookup Logic

The `find` path supports callback-driven lookup behavior:

- a result callback for each discovered record
- a done callback when lookup completes
- deduplication of seen endpoints
- timeout handling

This is enough for the book to describe the DHT as active infrastructure rather than a placeholder type.

## 9.13 NAT Mapping Support

The DHT manager also exposes `nat_map`, and the broader networking stack includes NAT awareness. This is significant because many academic P2P prototypes ignore the real deployment barrier created by NAT.

## 9.14 Resource Handling

The repository also contains executable resource helpers such as `ExeResourceManager`, although not every path is fully visible in the core runtime. Resource handling is used conceptually for:

- bootstrap information
- seed material
- ADS metadata integration

The book should explain that resources form part of the bootstrapping and persistence story, even where the full deployment workflow is still evolving.

## 9.15 Scope And Honesty Notes

This chapter should say clearly:

- the database and ADS paths are real and tested
- the DHT layer is real and meaningful
- broader mature hidden-service publication over the DHT is still incomplete
- the resource/bootstrap path is architecturally important but not yet the most polished end-user workflow

That balance keeps the report technically serious.

## 9.16 Why This Chapter Adds Depth To The Project

Without this chapter, the project might look like only a protocol demo. With this chapter, it becomes clearer that the repository also explores:

- secure persistence
- redundancy and recovery
- Windows-specific low-level storage behavior
- DHT-backed distributed support
- bootstrapping mechanisms

That is a lot of additional engineering value for a graduation project.
