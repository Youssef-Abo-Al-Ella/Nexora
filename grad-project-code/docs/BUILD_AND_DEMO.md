# Build And Demo Guide

## 1. Purpose

This document explains how to build the repository, run the important test targets, and demonstrate the project in the strongest available way for supervisors or examiners.

## 2. Supported Environment

The repository is primarily configured for Windows.

### Required Tooling

- Windows 10 or newer
- CMake 3.20 or newer
- a C++20-capable compiler, typically Visual Studio 2022
- Python 3 for the dashboard and integration test
- `vcpkg`

### External Dependencies

The manifest `vcpkg.json` declares:

- `openssl`
- `libtorrent`
- `phnt`
- `gtest`

The build is configured for the `x64-windows-static` triplet.

## 3. Important Build Notes

The top-level `CMakeLists.txt`:

- expects the `vcpkg` toolchain
- prefers static CRT linking on MSVC
- builds both the main executable and the simulator/demo targets
- registers GoogleTest and dashboard integration tests

If `VCPKG_ROOT` is defined and points to a valid `vcpkg` installation, the CMake script can detect the toolchain automatically. Passing the toolchain explicitly is still the safest setup.

## 4. Configure And Build

Open PowerShell in `grad-project-code/`.

### Configure

```powershell
$env:VCPKG_ROOT="C:\path\to\vcpkg"
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
```

### Build The Most Important Targets

```powershell
cmake --build build --config Debug --target SimulatorDLL ProtocolTests TestAPILoader TestRandomGen
```

You can also build the main executable:

```powershell
cmake --build build --config Debug --target GradProject
```

## 5. Primary Targets And Their Roles

### `GradProject`

Main executable target. Useful as a repository deliverable, but the current `main` and `ApplicationRuntime` path is thinner than the simulator workflow.

### `SimulatorDLL`

Most important live-demo target. It powers the Python dashboard and exposes the richest demonstration flow.

### `ProtocolTests`

Primary GoogleTest suite covering protocol-related behavior including runtime parsing, encrypted datagram handling, hidden-node behavior, and overlay logic.

### `TestAPILoader`

Focused loader sanity checks.

### `TestRandomGen`

Randomness helper tests.

### `DashboardIntegration`

Python smoke test that exercises simulator-backed dashboard scenarios.

## 6. Run Automated Tests

After building:

```powershell
ctest --test-dir build -C Debug --output-on-failure
```

The repository registers at least these CTest entries:

- `ProtocolTests`
- `TestAPILoader`
- `TestRandomGen`
- `DashboardIntegration` when Python is available

## 7. Best Demonstration Path

For faculty review, the best demonstration path is the simulator dashboard rather than the bare executable.

### Launch

```powershell
.\demo\start_demo.ps1 -BuildDir .\build
```

Optional flags:

- `-Port <n>`
- `-NoBrowser`

The launcher:

- looks for `SimulatorDLL.dll`
- starts `demo/dashboard/server.py`
- waits until the dashboard is reachable
- opens the local dashboard URL unless browser launch is disabled

## 8. Dashboard Scenarios

The dashboard server exposes these named scenarios in code:

- `overlay`
- `join_growth`
- `message_flow`
- `cover_random_walk`
- `replication_demo`
- `ads_recovery`
- `offline_recovery`
- `overflow_join`
- `hierarchy_scope`
- `hidden_circuit_lab`

These scenarios are valuable because they let examiners observe system behavior without manually orchestrating many nodes.

## 9. Suggested Demo Script For The Viva

Use a short, structured live demo:

1. Show overlay creation with `overlay`.
2. Add visible traffic using `message_flow`.
3. Show privacy behavior with `cover_random_walk`.
4. Show resilience with `offline_recovery`.
5. If time allows, show anonymity research work with `hidden_circuit_lab`.

This sequence tells a coherent story:

- network formation
- secure communication
- privacy-enhancing behavior
- resilience
- advanced anonymity research direction

## 10. Known Runtime Caveat

The repository contains a main executable, but the richer demonstration path today is the simulator and dashboard. The current `src/main.cpp` simply constructs `ApplicationRuntime` and calls `run()`, while `ApplicationRuntime::run()` is still relatively light compared with `PeerRouter` plus the simulator-backed dashboard flow.

That should be documented honestly in the report. It is not a weakness if explained correctly; it simply means the project currently demonstrates most of its depth through the simulator path.

## 11. Recommended Build Verification Checklist

Before handing the project to a supervisor:

1. configure the project from a clean build directory
2. build `SimulatorDLL` and `ProtocolTests`
3. run `ctest --output-on-failure`
4. launch the dashboard
5. verify at least `overlay`, `message_flow`, and `offline_recovery`

## 12. Troubleshooting

### `vcpkg toolchain not found`

Set `VCPKG_ROOT` correctly or pass `-DCMAKE_TOOLCHAIN_FILE=...` explicitly.

### `phnt headers not found`

Install `phnt` through `vcpkg` for the correct triplet.

### `SimulatorDLL.dll was not found`

Build `SimulatorDLL` first:

```powershell
cmake --build build --config Debug --target SimulatorDLL
```

### Dashboard integration test missing

Make sure Python 3 is installed and discoverable by CMake.

## 13. What To Show In Screenshots

For the book/report, capture:

- initial overlay topology
- node join and growth behavior
- message flow between peers
- cover traffic or random-walk scenario state
- offline recovery or replication behavior
- hidden-circuit scenario trace if available

## 14. Related Documentation

- [Project Overview](PROJECT_OVERVIEW.md)
- [Implementation Matrix](IMPLEMENTATION_MATRIX.md)
- [Experiments Guide](EXPERIMENTS.md)
