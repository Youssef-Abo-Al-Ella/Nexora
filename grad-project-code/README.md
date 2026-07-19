# Post-Quantum Anonymous Peer-to-Peer Overlay Network

This repository contains a graduation-project prototype for a decentralized anonymous overlay network with a strong cybersecurity focus. The system combines invitation-gated peer admission, post-quantum identity and authentication, gossip-based discovery, random walk, cover traffic, NAT-aware reconnection, and a prototype hidden-service path.

The codebase is best described as a research prototype backed by a substantial implementation, not a finished production anonymity network. That distinction matters academically and is reflected throughout the documentation.

## Project Snapshot

- Domain: cybersecurity, anonymous communication, decentralized systems
- Implementation language: modern C++ with a Python dashboard/demo layer
- Build system: CMake + vcpkg
- Target platform: Windows
- Cryptographic direction: post-quantum identity, signatures, and key establishment
- Best live demonstration path: `SimulatorDLL` plus the dashboard in `demo/dashboard`

## What The Project Actually Implements

The repository contains working or substantially implemented support for:

- decentralized peer grouping with bounded group sizes
- invitation-gated joins with anti-Sybil controls
- post-quantum identity bundles and authenticated handshake flow
- encrypted post-session datagram transport with derived subkeys
- heartbeat, epoch handling, and deterministic head election
- gossip synchronization and random-walk-assisted discovery
- cover traffic and normalized traffic timing behavior
- NAT-aware reconnection and hole-punch support
- a prototype hidden-service and circuit-management path
- ADS persistence and recovery experiments
- a faculty-friendly dashboard and integration smoke tests

## What Should Be Presented As Prototype Or Future Work

The report and viva should be honest about the following:

- `main` and `ApplicationRuntime::run()` are still thin compared with the richer simulator path
- the most complete user-visible workflow is currently the simulator dashboard, not the plain runtime executable
- transport protection uses encrypted datagrams plus HMAC-derived authentication rather than a single AEAD design
- hidden-service publication and onion-routing behavior are prototype-grade
- the repository does not currently contain a deployed AI module

That honesty makes the project stronger because the implemented cybersecurity contribution is already substantial.

## Repository Layout

- `src/` and `include/`: main C++ implementation
- `src/protocol/` and `include/protocol/`: overlay, routing, handshake, gossip, hidden-service, and circuit logic
- `src/DHT/` and `include/DHT/`: DHT/session helper infrastructure
- `demo/`: simulator, dashboard server, and demo launcher
- `unit test/`: GoogleTest-based unit tests
- `docs/`: report-ready technical and academic documentation
- `design/`: earlier design artifacts and reference material

## Build Targets

The most important targets defined in `CMakeLists.txt` are:

- `GradProject`: main executable
- `SimulatorDLL`: simulator backend used by the Python dashboard
- `ProtocolTests`: main GoogleTest suite
- `TestAPILoader`: loader sanity checks
- `TestRandomGen`: randomness helper tests
- `DashboardIntegration`: Python smoke test for the simulator dashboard

Deprecated demo targets remain in the tree for historical reasons:

- `DemoNode`
- `ADSDemo`

## Quick Start

From `grad-project-code/`:

```powershell
$env:VCPKG_ROOT="C:\path\to\vcpkg"
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Debug --target SimulatorDLL ProtocolTests
ctest --test-dir build -C Debug --output-on-failure
```

To launch the dashboard demo:

```powershell
.\demo\start_demo.ps1 -BuildDir .\build
```

The launcher starts `demo/dashboard/server.py`, verifies that the dashboard is reachable, and opens it in the browser unless `-NoBrowser` is supplied.

## Documentation Map

Start here for submission-quality material:

- [Project Overview](docs/PROJECT_OVERVIEW.md)
- [Build And Demo Guide](docs/BUILD_AND_DEMO.md)
- [Implementation Matrix](docs/IMPLEMENTATION_MATRIX.md)
- [Thesis And Viva Guide](docs/THESIS_GUIDE.md)

Code- and protocol-focused references:

- [Protocol Specification](docs/PROTOCOL.md)
- [Architecture Guide](docs/ARCHITECTURE.md)
- [Security Notes](docs/SECURITY.md)
- [Experiments Guide](docs/EXPERIMENTS.md)

## Recommended Academic Positioning

The safest and strongest positioning is:

> a cybersecurity graduation project that implements a decentralized anonymous overlay prototype with post-quantum authentication, invitation-gated admission, random-walk-assisted discovery, cover traffic, and a prototype hidden-service path

If the committee asks about AI, the honest answer is that this repository is primarily the secure networking substrate. An AI extension can be framed as future work or as a separate telemetry-analysis component, but it should not be claimed as implemented unless code is added and validated.
