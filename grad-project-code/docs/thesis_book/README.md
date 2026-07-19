# Thesis Book Source Set

This folder is the new primary source set for the graduation-project book. It replaces the earlier short notes that were not detailed enough for an academic report. The material here is based on a direct audit of the repository as it exists on May 19, 2026, and it is written to help you produce a book in the 80 to 150 page range without needing to invent missing technical detail later.

## How to use this folder

1. Treat these chapters as the canonical narrative for the project book.
2. Treat the older high-level files in `docs/` as supporting references only.
3. Keep the language in the final book honest about what is implemented, what is prototype-grade, and what is future work.
4. Add screenshots, figures, tables, test output excerpts, and dashboard captures on top of these chapters to increase clarity and page count.

## Recommended chapter order

1. `01_Abstract_And_Executive_Summary.md`
2. `02_Problem_Context_And_Objectives.md`
3. `03_Requirements_Threat_Model_And_Scope.md`
4. `04_System_Architecture_And_Component_Design.md`
5. `05_Runtime_Execution_Transport_And_Message_Flow.md`
6. `06_Cryptography_Identity_And_Admission_Control.md`
7. `07_Group_Management_Gossip_And_Reconnection.md`
8. `08_Anonymity_Mechanisms_Circuits_And_Hidden_Services.md`
9. `09_Persistence_ADS_DHT_And_Resource_Handling.md`
10. `10_Simulator_Dashboard_And_Demonstration_Workflow.md`
11. `11_Module_By_Module_Implementation_Reference.md`
12. `12_Testing_Validation_And_Evaluation.md`
13. `13_Security_Assessment_Limitations_And_Future_Work.md`
14. `14_Project_Book_Assembly_Guide.md`
15. `15_Protocol_Message_Reference.md`
16. `16_Dashboard_Scenario_Catalog.md`
17. `17_Appendix_Tables_And_Ready_Made_Report_Material.md`

## What this book should claim

The strongest accurate project description is:

> A decentralized anonymous peer-to-peer overlay research prototype for secure group-based communication that combines invitation-gated admission, post-quantum identity and authentication, heartbeat-based liveness management, gossip and random-walk-assisted discovery, normalized cover traffic, NAT-aware reconnection, and a prototype hidden-service path, supported by a simulator dashboard and automated tests.

That description is both ambitious and defensible.

## What this book should not claim

The final report should not say that the repository is:

- a production anonymity network
- a fully finished onion-routing platform
- globally resistant to a full passive internet-scale adversary
- completely integrated through the standalone `GradProject` runtime executable
- an implemented AI system

The code audit shows that the richest working path is the simulator DLL plus the Python dashboard, while the plain runtime entry path remains comparatively thin.

## Page-planning guidance

This source set is intentionally longer than the previous notes and is designed to support a full book. A practical page distribution is:

- 6 to 10 pages for introduction, motivation, objectives, and requirements
- 15 to 25 pages for architecture and implementation
- 15 to 25 pages for protocol, cryptography, and anonymity mechanisms
- 10 to 18 pages for persistence, dashboard, and simulator workflow
- 10 to 20 pages for testing, experiments, evaluation, and limitations
- 8 to 15 pages for figures, tables, screenshots, appendices, and references

If you format the final report with standard university margins, 12-point body text, figure captions, tables, and code snippets, the material in this folder should comfortably expand into the requested range.

## Recommended additions in the final submitted book

Add the following on top of these markdown chapters:

- a title page, declaration, acknowledgements, Arabic abstract if required by your university, table of contents, list of figures, and list of tables
- screenshots from the dashboard scenarios such as overlay growth, hidden circuit lab, ADS recovery, and offline recovery
- protocol sequence diagrams drawn in draw.io, Mermaid, or Visio
- one or two tables comparing the original design idea with the final implemented system
- a contribution matrix if this is a team project
- references to post-quantum cryptography, overlay networks, Tor-style hidden services, and Sybil-resistance literature

## Repository truths that must shape the writing

- `main.cpp` collects command-line arguments but does not pass them into `ApplicationRuntime`.
- `ApplicationRuntime::run()` still ends with placeholder behavior and does not yet fully wire the live runtime path.
- The simulator-first workflow through `SimulatorDLL` and `demo/dashboard/server.py` is the best faculty demonstration path.
- The test suite is meaningful and passed from the current build on May 19, 2026 using `ctest --test-dir build -C Debug --output-on-failure`.
- The public-key identity, invitation authentication, and handshake are post-quantum oriented through `ML-DSA-65` and `ML-KEM-768`.
- The transport protects post-session datagrams with AES-256-CTR plus HMAC-SHA256 derived from the session secret, not a single AEAD construction.

Use those truths consistently throughout the final report.
