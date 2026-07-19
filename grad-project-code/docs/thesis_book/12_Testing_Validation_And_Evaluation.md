# Chapter 12: Testing, Validation, And Evaluation

## 12.1 Why This Chapter Is Critical

A graduation project in cybersecurity should not stop at design claims. It must also explain how those claims were checked. This repository is stronger than it may look at first glance because it includes both C++ tests and Python integration tests, and the current build is already available.

## 12.2 Actual Test Status From The Current Repository

A live test run was executed from the current build on May 19, 2026 using:

```powershell
ctest --test-dir build -C Debug --output-on-failure
```

The result was:

- 4 out of 4 registered tests passed
- total elapsed test time was approximately 78.17 seconds

The registered `ctest` targets that passed were:

- `ProtocolTests`
- `TestAPILoader`
- `TestRandomGen`
- `DashboardIntegration`

This is important evidence for the evaluation chapter because it means the repository is not only theoretically testable. It was successfully tested from the existing build.

## 12.3 Unit And Integration Coverage Areas

The test suite covers several major areas.

### Protocol Serialization And Parsing

Tests validate:

- message serialization
- deserialization
- integer round-trips
- wire-format consistency

### Post-Quantum Identity And Handshake Logic

Tests validate:

- PQ key generation
- signing and verification
- encapsulation and decapsulation
- shared-secret agreement
- bootstrap datagram confidentiality
- bootstrap tamper detection
- replay-window behavior

### Transport Protection

Tests validate:

- encrypted datagram round-trip
- absence of plaintext payload leakage in sealed packets
- fixed-size transport behavior
- normalized egress cadence
- timestamp restamping at send time

### Cover Traffic

Tests validate:

- cover packet generation
- fixed-size protected transport for cover traffic
- idle normalized egress behavior

### Group And Gossip Behavior

Tests validate:

- group creation
- member addition and removal
- bounded capacity
- election consistency
- gossip merge logic
- gossip rate limiting
- random-walk nonce replay rejection

### Hidden-Node And Circuit Behavior

Tests validate:

- enabling hidden mode
- use of hidden-service fixture identity
- introduction-point setup and teardown
- private-bundle round-trip
- introduce-envelope validation
- deterministic rendezvous-session derivation
- hidden payload encryption
- signed introduce handling
- circuit creation and relay logic

### Persistence And ADS

Tests validate:

- metadata derivation from seed
- independent logical sections
- recovery from broken hosts
- replica synchronization and rewriting

### Dashboard Behavior

The Python integration test validates:

- simulator initialization
- runtime-option toggles
- overlay creation and expansion
- message flow
- cover/random-walk scenario exposure
- ADS recovery and replication scenarios
- hierarchy and overflow behavior
- summary versus detail API behavior
- automatic dashboard shutdown on client disconnect
- topology differences under different seeds

This is an unusually strong demo-layer validation story for a student project.

## 12.4 Why The Current Test Suite Matters

The book should explain that the tests are valuable for three reasons:

1. they verify security-sensitive behavior rather than only trivial getters
2. they cover both backend protocol logic and demo integration behavior
3. they support honest claims about what has really been exercised

This helps distinguish the repository from projects where "testing" means only running the program once.

## 12.5 Suggested Evaluation Dimensions For The Final Report

The final book should not only quote passing tests. It should evaluate system behavior using several metrics.

### Functional Correctness

Questions:

- can a node create a new group
- can invited nodes join
- does the group stop at maximum size
- does the dashboard reflect the same topology as internal state

### Security Behavior

Questions:

- are unsigned or stale onboarding flows rejected
- are replayed bootstrap markers rejected
- do protected transport packets conceal plaintext payload
- do invitation policies slow uncontrolled joining

### Network Resilience

Questions:

- does the system preserve liveness knowledge under churn
- can offline nodes reappear in a controlled way
- does the NAT-aware layer keep endpoints active
- does the topology recover after node loss

### Privacy-Oriented Behavior

Questions:

- are cover packets fixed-size
- does random walk avoid simple deterministic propagation
- do hidden introduce envelopes validate correctly
- can hidden traffic be demonstrated without revealing the hidden identity directly

### Demonstrability

Questions:

- can faculty repeat the scenarios consistently
- does the dashboard expose useful state and logs
- can the simulator scale beyond a trivial two-node demo

## 12.6 Recommended Evaluation Tables

The final report should include tables such as:

- feature versus implemented/prototype/future-work status
- test file versus validated subsystem
- attack scenario versus current mitigation
- scenario name versus what it demonstrates

These tables will improve readability and add formal structure to the evaluation chapter.

## 12.7 Recommended Quantitative Experiments

Even if the project book is not required to include full benchmarking, it should propose and, where possible, execute small quantitative experiments.

### Experiment 1: Overlay Growth

Measure:

- number of groups created as node count increases
- levels produced in the hierarchy
- how often placement uses existing groups versus child-group creation

### Experiment 2: Cover-Traffic Overhead

Measure:

- packet counts with cover traffic off and on
- average bandwidth overhead
- visible difference between idle and active patterns

### Experiment 3: Random-Walk Behavior

Measure:

- discovery latency versus hop count
- distinct groups discovered across repeated runs
- replay rejection correctness for walk nonces

### Experiment 4: ADS Recovery

Measure:

- successful read-back after replica damage
- time needed for recovery
- number of healthy replicas before and after repair

### Experiment 5: Hidden-Circuit Demonstration

Measure:

- number of hops in selected paths
- successful introduction and rendezvous signaling
- ability to show relay traces through the dashboard

These experiments can significantly strengthen the evaluation chapter.

## 12.8 Example Evaluation Narrative

The report can safely say:

> Validation was performed using both automated tests and controlled simulator scenarios. The current build passed all registered `ctest` targets, including protocol-level tests and dashboard integration. The protocol tests exercised transport confidentiality, bootstrap tamper detection, replay suppression, hidden-node envelope validation, and cover-traffic normalization. The dashboard scenarios were then used to observe overlay growth, placement behavior, ADS recovery, hierarchy scope, and hidden-circuit visualization under repeatable conditions.

This wording is accurate and strong.

## 12.9 Evaluation Limitations

The final book should also acknowledge what the current evaluation does not yet prove:

- internet-scale performance
- global passive-adversary anonymity resistance
- long-duration real-world network deployment behavior
- formal proof of hidden-service indistinguishability

Again, honesty improves the technical quality of the report.

## 12.10 Why This Validation Story Is Good Enough For A Strong Book

The repository does not need to prove every property at internet scale to support a strong graduation book. It already demonstrates:

- implementation breadth
- relevant automated tests
- demonstrable subsystem behavior
- clear avenues for deeper quantitative future work

For a cybersecurity senior project, that is a solid evaluation foundation.
