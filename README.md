# OAW-VERITAS v1.3 - Declarative `.JSON` & Cognizant Neuro-SAN `.HOCON` Open Agentic Web Mesh

[![CI: 40 Unit Tests](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml)
[![Live Browser App](https://img.shields.io/badge/Live_Open_Agentic_Web-HTML5_Command_Center-00d2ff)](https://niqhter.github.io/oaw-veritas-mesh/)
[![Agent Network Schema](https://img.shields.io/badge/Schema-OAWP--1.0_.JSON_%26_Neuro--SAN_.HOCON-22c55e)](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](LICENSE)

Built for the **Devpost / Cognizant Open Agentic Web Challenge** (`$10,000` Prize Pool).

- **Live Bilingual (EN/TR) Browser Command Center (+ Auto-Demo Tour):** **[https://niqhter.github.io/oaw-veritas-mesh/](https://niqhter.github.io/oaw-veritas-mesh/)**
- **Root Declarative `.json` Agent Network:** **[`agent_network.json`](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)**
- **Cognizant Neuro-SAN `.hocon` Registry:** **[`registries/manifest.hocon`](https://niqhter.github.io/oaw-veritas-mesh/registries/manifest.hocon)**
- **Open Web Discovery & Public Keys:** **[`.well-known/agent.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent.json)** | **[`.well-known/agent-network.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent-network.json)** | **[`.well-known/jwks.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/jwks.json)** | **[`llms.txt`](https://niqhter.github.io/oaw-veritas-mesh/llms.txt)**
- **Formal JSON Schema (Draft 2020-12):** **[`schemas/open_agentic_network.schema.json`](https://niqhter.github.io/oaw-veritas-mesh/schemas/open_agentic_network.schema.json)**

![OAW-VERITAS Cover](assets/gallery/00_Devpost_Cover_Thumbnail_3x2.png)

## 1. Key Capabilities in V1.3
1. **Bidirectional Cognizant Neuro-SAN (`.hocon` <-> `OAWP-1.0 .json`) Bridge:** Transpiles declarative `.json` agent networks into Neuro-SAN `.hocon` registries (`front_man`, `allow.to_upstream.sly_data`, coded MCP tools) both in Python (`src/oaw_veritas/neuro_san_bridge.py`) and live in the browser.
2. **Cross-Network Federated Nash & Kalai-Smorodinsky Bargaining (`5` Meshes):** Composes Supply-Chain, Multi-Cloud FinOps GPU, Clinical Cold-Chain GxP, and Municipal Water-Climate networks into a federated super-mesh (`Nash Geometric Surplus = 84.4315`, `Kalai-Smorodinsky Fairness = 0.7134`).
3. **Sly-Data Vault, Chaos Self-Healing & WebCrypto ECDSA P-256 Merkle Proofs:** Seals private credentials behind `sly_ref://` handles (`0` bytes leaked across `1,000` A2A envelopes), quarantines Byzantine/timed-out nodes via LinUCB routing, and signs 5-hop SHA-256 Merkle roots via browser WebCrypto `ES256` (`ECDSA P-256`).

![Pareto & Shapley](assets/gallery/01_Pareto_CVaR95_and_Shapley_Attribution_3x2.png)

## 2. 200-Episode Synthetic 5-Mesh Benchmark (`seed=2027`)

| Metric | OAW-VERITAS v1.3 Mesh | Static Single-Agent Baseline |
| :--- | :---: | :---: |
| **OAWP-1.0 `.json` Schema, `.hocon` & Acyclic DAG Compliance** | `200/200` | N/A |
| **Simulated Chaos Fault Recovery (150 Fault Episodes)** | `150/150` | `15/150` |
| **Mean Modeled Pareto Cost-Risk-Carbon Lift** | `+41.22%` | `0.0%` |
| **Sly-Data Secret-Leakage Audit (1,000 A2A Hops)** | `0 B leaked` (`200/200`) | Unisolated |

![200-Episode Benchmark](assets/gallery/02_200Episode_5Domain_Benchmark_and_Federation_3x2.png)

## 3. Quickstart
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 scripts/run_oaw_cli.py --fault byzantine_drift
PYTHONPATH=src python3 scripts/run_oaw_cli.py --benchmark
```

## 4. License
Released under the **MIT License** (`LICENSE`).
