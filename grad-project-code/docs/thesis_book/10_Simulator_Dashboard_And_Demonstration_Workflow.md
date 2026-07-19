# Chapter 10: Simulator, Dashboard, And Demonstration Workflow

## 10.1 Why The Demo Layer Deserves Its Own Chapter

The simulator and dashboard are not side notes. They are the most practical and faculty-friendly way to observe the system. Because the plain runtime path is still incomplete, the simulator DLL plus dashboard form the main live demonstration environment. That makes this chapter essential to the final book.

## 10.2 High-Level Demo Architecture

The demonstration stack consists of:

- `SimulatorDLL` built from the C++ codebase
- `demo/dashboard/simulator_bridge.py` as the ctypes bridge
- `demo/dashboard/server.py` as the HTTP controller and scenario engine
- static UI files in `demo/dashboard/ui/`
- `demo/start_demo.ps1` as the launcher

The architecture can be explained as:

```text
Browser UI
  -> Python HTTP dashboard server
      -> ctypes bridge
          -> SimulatorDLL
              -> in-process simulated nodes and protocol state
```

This design gives faculty an easy way to inspect the overlay without manually starting many processes or reading raw logs.

## 10.3 What The Launcher Does

`demo/start_demo.ps1` performs several useful tasks:

- resolves the freshest built `SimulatorDLL.dll`
- resolves a usable Python 3 launcher
- creates runtime directories
- kills previously running dashboard servers
- starts the Python dashboard server hidden in the background
- waits for the HTTP endpoint to become ready
- optionally opens the browser automatically

This is important because it turns a complex prototype into a repeatable demo workflow.

## 10.4 Simulator Bridge

The Python bridge loads the DLL and binds several exported functions:

- create controller
- destroy controller
- send JSON command
- get controller snapshot
- free returned strings

This means the C++ demo controller speaks JSON over a local in-process API boundary. The final report can present this as a clean separation between:

- systems implementation in C++
- orchestration and presentation in Python

## 10.5 Dashboard Controller Responsibilities

The dashboard controller in `server.py` is a substantial piece of logic. It handles:

- simulator initialization
- node naming and placement helpers
- state snapshots
- scenario execution
- runtime-option toggles
- log access
- browser-client lease management
- automatic shutdown when the last browser tab disconnects

This is much more than a static webpage. It is a control plane for the prototype.

## 10.6 Runtime Options Exposed Through The Dashboard

The simulator layer supports options such as:

- offline DHT mode
- bypass timers
- demo traffic encryption on or off
- runtime root path
- host binding
- random seed override

This is useful in the final book because it shows that the demonstration environment can intentionally shift between deterministic testing and more realistic timing.

## 10.7 Main Dashboard Scenarios

The dashboard exposes scenario names including:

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

Each scenario is report-worthy because it demonstrates a different subsystem.

## 10.8 What Each Scenario Demonstrates

### Overlay

Shows basic group formation, placement, member views, and live topology.

### Join Growth

Shows how the network grows when more nodes are introduced over time.

### Message Flow

Shows that protected application data can be sent between named nodes.

### Cover Random Walk

Shows traffic-oriented behavior related to cover traffic and randomized discovery.

### Replication Demo

Shows persistence behavior and placement metadata together.

### ADS Recovery

Shows that the ADS layer can write, read back, and recover persisted content.

### Offline Recovery

Shows node stopping, restarting, and topology recovery behavior.

### Overflow Join

Shows what happens when group capacity limits force new structural placement behavior.

### Hierarchy Scope

Shows own-group, parent-group, and grandparent-group visibility.

### Hidden Circuit Lab

Shows introduction points, rendezvous logic, path traces, and relay-oriented hidden communication concepts.

## 10.9 HTTP API Surface

The dashboard server exposes endpoints such as:

- `/api/state/summary`
- `/api/state`
- `/api/nodes/details`
- `/api/node/<name>/log`
- `/api/node/start`
- `/api/node/<name>/stop`
- `/api/node/<name>/restart`
- `/api/node/<name>/command`
- `/api/scenario/<scenario>`
- `/api/shutdown`
- `/api/sim/options`
- `/api/traffic/lab`
- `/api/reset`

This is a strong indicator that the project includes a real operator-facing layer rather than only backend logic.

## 10.10 What The Dashboard UI Contributes Academically

The UI helps with:

- making topology visible
- showing placement and hierarchy behavior
- exposing live node states
- showing recent traffic
- making hidden-circuit concepts easier to explain
- reducing the cognitive burden on faculty during demos

In a viva, this matters a lot. A good interface can make a complex system understandable in minutes.

## 10.11 Why The Demo Path Is The Best Submission Path

Because the plain `GradProject` executable is still not fully integrated, the report should recommend the dashboard-driven simulator as the primary evaluation and demonstration path. This is not a workaround to hide weakness. It is a legitimate part of the repository with:

- live control
- repeatable scenarios
- integration tests
- detailed snapshots
- support for traffic and hierarchy visualization

## 10.12 Recommended Faculty Demo Flow

The final book should recommend a short live demonstration sequence:

1. launch dashboard
2. run overlay scenario
3. add nodes until hierarchy becomes visible
4. run message flow
5. run ADS recovery or replication demo
6. run hidden circuit lab
7. show recent logs and topology differences

This sequence covers decentralization, security controls, persistence, and anonymity features in one session.

## 10.13 Why This Chapter Strengthens The Book

A strong project book does not only say what the system does; it shows how examiners can observe it. The dashboard and simulator chapter therefore bridges the gap between code and evaluation. It proves that the project was built to be demonstrated, not only compiled.
