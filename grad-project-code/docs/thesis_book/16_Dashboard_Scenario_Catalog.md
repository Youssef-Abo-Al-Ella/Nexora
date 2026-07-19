# Chapter 16: Dashboard Scenario Catalog

## 16.1 Purpose Of This Appendix Chapter

This chapter is a scenario catalog for demonstrations, screenshots, and evaluation planning. It is designed to help convert the simulator dashboard into structured evidence for the project book and into a repeatable viva presentation.

## 16.2 General Demo Strategy

Each dashboard scenario should be used in the final report for one of three purposes:

- to provide screenshots and visual evidence
- to support functional claims
- to support evaluation discussion

For each scenario, the report should capture:

- what the scenario was meant to show
- what the expected topology or state change was
- what screenshots were taken
- what technical claim the scenario supports

## 16.3 Scenario: Overlay

### Goal

Show that the system can form a live bounded overlay from zero state.

### What To Observe

- root group creation
- member count growth
- placement results
- head assignment
- topology rendering

### Best Screenshot

- initial overlay with three nodes
- expanded overlay with four or more nodes

### Book Claim Supported

The project can create and visualize decentralized group-based overlay membership rather than only static configuration.

## 16.4 Scenario: Join Growth

### Goal

Show that the network can absorb new peers over time rather than only at initial startup.

### What To Observe

- new node names entering the system
- placement mode
- trigger node information
- topology expansion

### Best Screenshot

- before and after node addition

### Book Claim Supported

The overlay supports controlled growth and live placement rather than frozen initial topology.

## 16.5 Scenario: Message Flow

### Goal

Show that nodes can exchange protected application data after placement.

### What To Observe

- sender and receiver selection
- recent message list
- traffic feed updates
- stable node membership during communication

### Best Screenshot

- sender and receiver snapshots showing message arrival

### Book Claim Supported

The project is not only structural. It supports actual data movement across the overlay.

## 16.6 Scenario: Cover Random Walk

### Goal

Show privacy-oriented traffic features rather than ordinary payload exchange alone.

### What To Observe

- traffic link diversity
- nontrivial movement patterns
- continued activity even when explicit user messaging is limited

### Best Screenshot

- traffic feed with multiple active edges

### Book Claim Supported

The overlay includes traffic-shaping and discovery-obfuscation behavior, not only straightforward peer messaging.

## 16.7 Scenario: Replication Demo

### Goal

Connect placement and persistence behavior in one run.

### What To Observe

- placement mode
- ADS write and read-back success
- node placement metadata

### Best Screenshot

- scenario output with successful read-back and placement summary

### Book Claim Supported

The project combines overlay behavior with local resilient persistence rather than treating them as unrelated systems.

## 16.8 Scenario: ADS Recovery

### Goal

Demonstrate recovery and replica consistency in the persistence layer.

### What To Observe

- written payload
- read-back payload
- any recovery note or repaired state

### Best Screenshot

- evidence of successful recovery after disturbance

### Book Claim Supported

The ADS layer is not a one-write curiosity. It supports meaningful recovery behavior.

## 16.9 Scenario: Offline Recovery

### Goal

Demonstrate liveness loss and controlled re-entry or recovery.

### What To Observe

- node shutdown
- topology changes
- recovery after restart
- updated node state

### Best Screenshot

- one screenshot while a node is offline
- one after recovery

### Book Claim Supported

The prototype includes resilience and lifecycle handling, not only steady-state success cases.

## 16.10 Scenario: Overflow Join

### Goal

Show what happens when bounded capacity limits force additional structural organization.

### What To Observe

- new group creation
- child-group relationships
- group capacity and fullness indicators

### Best Screenshot

- topology with more than one active group

### Book Claim Supported

The maximum group size is a real architectural constraint enforced by the system.

## 16.11 Scenario: Hierarchy Scope

### Goal

Show that nodes can reason about their own group, parent group, and grandparent scope.

### What To Observe

- own-group identity
- parent-group identity
- grandparent-group identity
- parent manager

### Best Screenshot

- snapshot or view showing hierarchy scope fields

### Book Claim Supported

The overlay is genuinely hierarchy-aware and not just clustered randomly.

## 16.12 Scenario: Hidden Circuit Lab

### Goal

Show the strongest anonymity-oriented features in a way examiners can understand.

### What To Observe

- hidden-service descriptor context
- intro points
- rendezvous point
- client path
- service path
- relay trace

### Best Screenshot

- scenario summary with intro and rendezvous traces visible

### Book Claim Supported

The project contains a concrete hidden-service and circuit prototype rather than only mentioning anonymity in theory.

## 16.13 Best Scenario Order For The Viva

A practical order is:

1. overlay
2. join growth or overflow join
3. message flow
4. ADS recovery
5. hierarchy scope
6. hidden circuit lab

This order starts with simple visible structure and ends with the project’s most advanced security-oriented feature.

## 16.14 Screenshot Plan For The Book

Take at least one screenshot for each of the following:

- initial overlay
- expanded multi-group topology
- message arrival
- cover/random-walk traffic feed
- ADS recovery result
- offline recovery transition
- hierarchy scope evidence
- hidden-circuit trace

Those eight screenshots alone can add several valuable pages when combined with figure captions and analysis.

## 16.15 Suggested Figure Captions

Examples:

- "Dashboard view after initial overlay creation showing a single bounded root group"
- "Topology after overflow placement, illustrating child-group formation when the root group approaches capacity"
- "Hidden circuit laboratory scenario showing introduction points, rendezvous point, and relay trace"
- "ADS recovery scenario confirming successful payload persistence and read-back after recovery logic"

These captions are ready to reuse in the final book.

## 16.16 Why This Appendix Helps Reach The Page Target

A well-documented scenario appendix adds more than filler. It adds:

- structured evidence
- reproducibility guidance
- screenshot planning
- clearer demo logic

It also turns the dashboard from a convenience tool into a formal part of the evaluation methodology.
