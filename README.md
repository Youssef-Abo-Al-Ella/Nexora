<div align="center">

# Nexora

### A Post-Quantum, Invitation-Gated Anonymous Peer-to-Peer Overlay Network

*Decentralized anonymous communication without central directory infrastructure — built as a graduation research prototype in modern C++.*

![C++](https://img.shields.io/badge/C%2B%2B-17%2F20-00599C?logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/build-CMake%20%2B%20vcpkg-064F8C?logo=cmake&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white)
![Crypto](https://img.shields.io/badge/crypto-post--quantum-6E4AFF)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

</div>

---

## Overview

**Nexora** is a decentralized overlay network that organizes peers into small, bounded groups and lets them communicate anonymously **without any central bootstrap or directory service**. It combines several defenses that are usually studied in isolation into one working codebase:

- **Post-quantum identity & authentication** — peers carry PQ identity bundles and complete a mutually-authenticated handshake that derives a shared session secret.
- **Invitation-gated admission** — joins require signed invitation tokens, with anti-Sybil controls on network growth.
- **Traffic-analysis resistance** — cover traffic, timing jitter, and random-walk forwarding reduce traffic-shape leakage.
- **Realistic systems behavior** — gossip-based discovery, heartbeat/epoch liveness, deterministic head election, NAT-aware reconnection and hole punching.
- **Prototype hidden-service path** — onion-style circuits and a hidden-node publication flow for anonymity research.

It is deliberately positioned as a **research prototype backed by a substantial implementation** (~18k lines of C++, 17 test suites, a simulator, and a live dashboard) — not a finished production anonymity network.

> [!NOTE]
> This repository is the **secure networking substrate**. Where behavior is prototype-grade (hidden-service publication, onion routing), the documentation says so explicitly — honest scoping is part of the academic contribution.

---

## Highlights

| Area | What's implemented |
|------|--------------------|
| **Topology** | Tree of bounded peer groups; per-group membership, head, and neighbor tracking |
| **Admission** | Invitation-token issuance & validation, anti-Sybil growth controls |
| **Identity** | Post-quantum identity bundles, PQ signatures & key encapsulation |
| **Transport** | Encrypted post-handshake datagrams with HKDF-derived subkeys + HMAC auth |
| **Liveness** | Heartbeats, epoch handling, deterministic head election |
| **Discovery** | Gossip synchronization + random-walk-assisted peer discovery |
| **Anonymity** | Cover traffic, normalized timing, prototype circuits & hidden services |
| **Networking** | NAT-aware reconnection, UDP transport, hole-punch support |
| **Persistence** | ADS (append/authenticated data store) with recovery experiments |
| **Tooling** | Simulator backend + Python dashboard, GoogleTest suites, integration smoke tests |

---

## Architecture

```mermaid
flowchart TD
    CLI[main / CLI args] --> RT[ApplicationRuntime]
    RT --> PR[PeerRouter]
    PR --> PM[Protocol Managers]

    subgraph PM [Protocol Managers]
        direction LR
        G[Group] --- H[Heartbeat]
        GO[Gossip] --- I[Invitation]
        C[Circuit] --- HN[Hidden Node]
    end

    PM --> NET[UDP Transport]
    PM --> CR[Crypto / PQ Identity]
    PM --> DHT[DHT Session]
    PM --> DB[(Database / ADS)]

    SIM[Simulator DLL] -. drives .-> PR
    DASH[Python Dashboard] <-->|bridge| SIM
```

The runtime path is intentionally layered: `main` stays thin, `ApplicationRuntime` owns lifecycle, `PeerRouter` dispatches to focused protocol managers (membership, heartbeat, gossip, invitations, circuits, hidden services), and each manager sits on top of UDP, crypto, DHT, and persistence primitives. See [`docs/ARCHITECTURE.md`](grad-project-code/docs/ARCHITECTURE.md) for the full walkthrough.

---

## Repository Layout

```
.
├── grad-project-code/        # Main project
│   ├── src/                  # C++ implementation
│   │   ├── protocol/         #   overlay, routing, gossip, circuits, hidden service
│   │   └── DHT/              #   DHT / session helpers
│   ├── include/              # Public headers (mirrors src/)
│   ├── demo/                 # Simulator + Python dashboard + launcher
│   ├── unit test/            # GoogleTest suites (17 files)
│   └── docs/                 # Report-ready technical & thesis documentation
├── design/                   # Design artifacts, protocol drafts, references
└── generated_datasets/       # Tor-like baseline traffic generator (captures regenerable)
```

---

## Quick Start

> Target platform is Windows (MSBuild / Visual Studio generator) with CMake + vcpkg.

From `grad-project-code/`:

```powershell
$env:VCPKG_ROOT="C:\path\to\vcpkg"
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
cmake --build build --config Debug --target SimulatorDLL ProtocolTests
ctest --test-dir build -C Debug --output-on-failure
```

### Run the live dashboard demo

```powershell
.\demo\start_demo.ps1 -BuildDir .\build
```

The launcher starts `demo/dashboard/server.py`, waits until the dashboard is reachable, and opens it in the browser (pass `-NoBrowser` to skip). The dashboard is the most complete user-visible workflow — it drives the `SimulatorDLL` backend and visualizes group formation, gossip, and traffic behavior in real time.

### Key build targets

| Target | Purpose |
|--------|---------|
| `GradProject` | Main executable |
| `SimulatorDLL` | Simulator backend behind the dashboard |
| `ProtocolTests` | Primary GoogleTest suite |
| `TestAPILoader` / `TestRandomGen` | Loader & randomness sanity checks |
| `DashboardIntegration` | Python smoke test for the dashboard |

---

## Documentation

Report-quality material lives in [`grad-project-code/docs/`](grad-project-code/docs/):

| Document | Focus |
|----------|-------|
| [Project Overview](grad-project-code/docs/PROJECT_OVERVIEW.md) | Problem, objectives, scope |
| [Architecture Guide](grad-project-code/docs/ARCHITECTURE.md) | Modules & execution flow |
| [Protocol Specification](grad-project-code/docs/PROTOCOL.md) | Message formats & state machines |
| [Security Notes](grad-project-code/docs/SECURITY.md) | Threat model & defenses |
| [Implementation Matrix](grad-project-code/docs/IMPLEMENTATION_MATRIX.md) | What's complete vs. prototype |
| [Experiments Guide](grad-project-code/docs/EXPERIMENTS.md) | Evaluation methodology |
| [Thesis Book](grad-project-code/docs/thesis_book/) | Chapter-by-chapter write-up |

---

## Testing

The project uses **GoogleTest** across 17 suites covering groups, gossip, heartbeat, circuits, hidden nodes, ADS persistence, connection handling, and the API loader:

```powershell
cmake --build build --config Debug --target ProtocolTests
ctest --test-dir build -C Debug --output-on-failure
```

---

## Academic Positioning

> A cybersecurity graduation project that implements a decentralized anonymous overlay prototype with post-quantum authentication, invitation-gated admission, random-walk-assisted discovery, cover traffic, and a prototype hidden-service path.

The strongest framing is honest scope: the implemented secure-networking contribution is substantial and demonstrable, while onion-routing and hidden-service publication are clearly labeled as prototype / future work.

---

## Author

**Youssef Mohammed** — [@Youssef-Abo-Al-Ella](https://github.com/Youssef-Abo-Al-Ella) · graduation project.

Licensed under the [MIT License](LICENSE).
