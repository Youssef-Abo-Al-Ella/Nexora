# Synthetic Tor-Like Baseline Pack

A fully synthetic, **offline** traffic dataset used to evaluate the overlay's
traffic-analysis-resistance behavior. It does **not** touch the real Tor
network, live onion services, or any production endpoints.

## Regenerating the data

The raw captures are **not committed** (they are large and fully reproducible).
Generate them locally with the included tool:

```powershell
.\_tools\generate_tor_like_baseline.ps1
```

## Scenarios

| Scenario | Seed | Packets |
|----------|------|---------|
| `browsing_heavy` | 1401 | ~34,000 |
| `hidden_service_heavy` | 1402 | ~68,000 |
| `mixed` | 1403 | ~46,000 |

## Output per scenario

Each generated scenario folder contains:

- `traffic.pcap` — packet capture
- `packets.jsonl` — per-packet records
- `flows.csv` — flow-level features
- `minute_features.csv` — per-minute aggregates
- `summary.json` — scenario summary
- `dataset_manifest.md` — provenance manifest
- `analysis_guide.md` — how to read the data

Because seeds are fixed, regeneration is deterministic and reproducible.
