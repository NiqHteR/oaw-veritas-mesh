# OAW-VERITAS v1.1 - Declarative Open Agentic Web Multi-Agent Mesh, Sly-Data Vault & SHA-256 Merkle Engine

[![CI: 32 Unit Tests](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml)
[![Live Browser App](https://img.shields.io/badge/Live_Open_Agentic_Web-HTML5_Command_Center-00d2ff)](https://niqhter.github.io/oaw-veritas-mesh/)
[![Agent Network Schema](https://img.shields.io/badge/Schema-OAWP--1.0_.JSON_Draft_2020--12-22c55e)](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](LICENSE)

Built for the **Devpost / Cognizant Open Agentic Web Challenge** (`$10,000` Prize Pool).

- **Live Bilingual (EN/TR) Browser Command Center:** **[https://niqhter.github.io/oaw-veritas-mesh/](https://niqhter.github.io/oaw-veritas-mesh/)**
- **Root Declarative `.json` Agent Network:** **[`agent_network.json`](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)**
- **Open Web Discovery Endpoints:** **[`.well-known/agent.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent.json)** | **[`.well-known/agent-network.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent-network.json)** | **[`llms.txt`](https://niqhter.github.io/oaw-veritas-mesh/llms.txt)**
- **Formal JSON Schema (Draft 2020-12):** **[`schemas/open_agentic_network.schema.json`](https://niqhter.github.io/oaw-veritas-mesh/schemas/open_agentic_network.schema.json)**

![OAW-VERITAS Cover](assets/gallery/00_Devpost_Cover_Thumbnail_3x2.png)

## 1. Architecture Highlights
1. **Declarative `.json` Agent Network (`OAWP-1.0`):** Hot-swappable 5-agent DAG manifests across **4 domains** (Supply-Chain, Multi-Cloud FinOps GPU, Clinical Cold-Chain GxP, and Municipal Water-Climate Resilience) aligned with Cognizant Neuro-SAN, A2A JSON-RPC 2.0, and MCP deterministic tool contracts.
2. **Sly-Data Vault & Chaos Self-Healing:** Private tenant credentials remain isolated via opaque `sly_ref://` capability handles (`0` secret bytes leaked across 800 A2A envelopes), while LinUCB `.well-known` routing quarantines Byzantine or timed-out nodes.
3. **Monte Carlo CVaR95 Pareto, Exact $2^K$ Shapley & SHA-256 Merkle Tamper Proofing:** Client-verifiable cryptographic audit receipts and interactive 1-byte tamper detection in both browser JavaScript and Python CLI.

![Pareto & Shapley](assets/gallery/01_Pareto_CVaR95_and_Shapley_Attribution_3x2.png)

## 2. 160-Episode Synthetic Multi-Domain Benchmark (`seed=2027`)

| Metric | OAW-VERITAS v1.1 Mesh | Static Single-Agent Baseline |
| :--- | :---: | :---: |
| **OAWP-1.0 `.json` Schema & Acyclic DAG Compliance** | `160/160` | N/A |
| **Simulated Chaos Fault Recovery (120 Fault Episodes)** | `120/120` | `12/120` |
| **Mean Modeled Pareto Cost-Risk-Carbon Lift** | `+39.89%` | `0.0%` |
| **Sly-Data Secret-Leakage Audit (800 A2A Hops)** | `0 B leaked` (`160/160`) | Unisolated |

![Benchmark](assets/gallery/02_160Episode_Benchmark_and_SelfHealing_3x2.png)

## 3. Quickstart
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 scripts/run_oaw_cli.py --fault byzantine_drift
PYTHONPATH=src python3 scripts/run_oaw_cli.py --benchmark
```

## 4. License
Released under the **MIT License** (`LICENSE`).
