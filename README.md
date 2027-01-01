# OAW-VERITAS v1.7 - Declarative `.JSON` & Neuro-SAN `.HOCON` Open Agentic Web Mesh, OpenRPC A2A/MCP Console & Zero-Trust Red-Team Arena

[![CI: 60 Unit, Red-Team, Consent & Crawler Tests](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/NiqHteR/oaw-veritas-mesh/actions/workflows/ci.yml)
[![Live Browser App](https://img.shields.io/badge/Live_Open_Agentic_Web-HTML5_Command_Center-00d2ff)](https://niqhter.github.io/oaw-veritas-mesh/)
[![Agent Network Schema](https://img.shields.io/badge/Schema-OAWP--1.0_.JSON_%7C_.HOCON_%7C_OpenRPC-22c55e)](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](LICENSE)

<p align="left"><a href="https://worldwideagenticweb.org/connections-map/"><img src="assets/badge/open-agentic-web-challenge-participant-oaw-veritas-agentic-mesh-linkedin.png" alt="WWAW Participant Badge" width="96" /></a></p>

Built for the **Devpost / Cognizant Open Agentic Web Challenge** (`$10,000` Prize Pool).

- **Live Bilingual (EN/TR) Browser Command Center (+ 1-Click Judge Auto-Demo):** **[https://niqhter.github.io/oaw-veritas-mesh/](https://niqhter.github.io/oaw-veritas-mesh/)**
- **Root Declarative `.json` Agent Network:** **[`agent_network.json`](https://niqhter.github.io/oaw-veritas-mesh/agent_network.json)**
- **Cognizant Neuro-SAN `.hocon` Master Registry:** **[`registries/manifest.hocon`](https://niqhter.github.io/oaw-veritas-mesh/registries/manifest.hocon)**
- **Open-Web Discovery & Attestation Endpoints:** **[`.well-known/agent.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent.json)** | **[`.well-known/agent-network.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/agent-network.json)** | **[`.well-known/mcp.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/mcp.json)** | **[`.well-known/jwks.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/jwks.json)** | **[`llms.txt`](https://niqhter.github.io/oaw-veritas-mesh/llms.txt)**
- **Formal Schemas (Draft 2020-12 & OpenRPC 1.3.2):** **[`schemas/open_agentic_network.schema.json`](https://niqhter.github.io/oaw-veritas-mesh/schemas/open_agentic_network.schema.json)** | **[`schemas/a2a_mcp_openrpc.json`](https://niqhter.github.io/oaw-veritas-mesh/schemas/a2a_mcp_openrpc.json)**

![OAW-VERITAS Cover](assets/gallery/00_Devpost_Cover_Thumbnail_3x2.png)

## 1. Four Pillars of OAW-VERITAS v1.7
1. **Declarative `.json` + Bidirectional Cognizant Neuro-SAN `.hocon` Bridge:** Hot-swappable 5-agent acyclic DAG topologies across **5 networks** validated against Draft 2020-12 JSON Schema and transpiled live to Neuro-SAN `.hocon` registries (`front_man`, `allow.to_upstream.sly_data`, coded MCP tools).
2. **Executable A2A & MCP JSON-RPC 2.0 Dispatcher + External `.well-known` Hot-Plug:** Machine-callable OpenRPC 1.3.2 contract (`mcp.initialize`, `mcp.tools.list`, `mcp.tools.call`, `a2a.agent.hotplug`, `a2a.tasks.send`, `a2a.tasks.verify_merkle`) allowing 3rd-party `.well-known` web agents to hot-plug into the live DAG under Beta-Binomial newcomer trust caps.
3. **Cross-Network Federated Nash & Kalai-Smorodinsky Bargaining:** Unites Supply-Chain, Multi-Cloud FinOps GPU, Clinical Cold-Chain GxP, and Municipal Water-Climate meshes (`Nash Geometric Surplus = 84.4315`, `Kalai-Smorodinsky Fairness = 0.7134`).
4. **6-Vector Adversarial Red-Team Gauntlet & WebCrypto ECDSA P-256 Merkle Proofs:** Neutralizes prompt-injection `sly_ref://` exfiltration, Sybil reputation spoofing, cyclic DAG DoS, undeclared MCP tool escalation, Byzantine drift, and 1-byte Merkle tampering across `300` combined benchmark episodes.

![Pareto & Shapley](assets/gallery/01_Pareto_CVaR95_and_Shapley_Attribution_3x2.png)

## 2. 300-Episode Unified Operational & Adversarial Red-Team Benchmark (`seed=2027`)

| Evaluation Dimension | OAW-VERITAS v1.7 Mesh | Unguarded / Static Baseline |
| :--- | :---: | :---: |
| **OAWP-1.0 `.json` Schema, `.hocon` & Acyclic DAG Compliance** | `200/200` | N/A |
| **Simulated Chaos Fault Recovery (150 Fault Episodes)** | `150/150` | `15/150` |
| **6-Vector Adversarial Red-Team Neutralization (100 Attack Trials)** | `80/100` | `5/100` |
| **Mean Modeled Pareto Cost-Risk-Carbon Utility Lift** | `+41.22%` | `0.0%` |
| **Sly-Data Secret-Leakage Audit (1,500 Total A2A Hops)** | `0 B leaked` | Unisolated |

![Benchmark](assets/gallery/02_200Episode_5Domain_Benchmark_and_Federation_3x2.png)

## 3. Quickstart
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 scripts/run_oaw_cli.py --fault byzantine_drift
PYTHONPATH=src python3 scripts/run_oaw_cli.py --benchmark
```

## 4. License & Citation
Released under the **MIT License** (`LICENSE`). Citation metadata provided in `CITATION.cff` and security architecture in `SECURITY.md`.

## 5. Open Agentic Web Connections Map & Explicit Visitor-Consent Peer Federation (`#OpenAgenticWeb`)
- **Connections Map:** [worldwideagenticweb.org/connections-map](https://worldwideagenticweb.org/connections-map/) | **Official Badge Ready:** `https://niqhter.github.io/oaw-veritas-mesh/`
- **Machine-Readable Peer & Consent Contract:** [`/.well-known/peers.json`](https://niqhter.github.io/oaw-veritas-mesh/.well-known/peers.json) & [`/agent.json`](https://niqhter.github.io/oaw-veritas-mesh/agent.json)
- **Use-Case Profile:** `Site's own data` (Yes) | `Writes` (Yes, signed local Merkle audit bundle) | `Peer sites` (Yes, optional with explicit visitor opt-in) | `Private data` (Yes, `SlyDataVault` secrets and BYOK keys remain strictly local and are never shared).

| Complementary Peer Project | Live Peer Site | Referenced Agent File | Consent & Data Boundary |
| :--- | :--- | :--- | :--- |
| **Deadline Desk** | `https://deadline-desk-agent.pages.dev/` | `https://deadline-desk-agent.pages.dev/` | Explicit visitor opt-in checkbox (unchecked by default); shares public plan/Merkle metadata only (`0` private `SlyDataVault` bytes) |
| **Evidence Gate Oaw** | `https://evidence-gate-oaw.netlify.app/` | `https://evidence-gate-oaw.netlify.app/` | Explicit visitor opt-in checkbox (unchecked by default); shares public plan/Merkle metadata only (`0` private `SlyDataVault` bytes) |
| **Agent Atlas Phi** | `https://agent-atlas-phi.vercel.app/` | `https://agent-atlas-phi.vercel.app/` | Explicit visitor opt-in checkbox (unchecked by default); shares public plan/Merkle metadata only (`0` private `SlyDataVault` bytes) |
| **Agent Porter Site** | `https://agent-porter-site.vercel.app/` | `https://agent-porter-site.vercel.app/llms.txt` | Explicit visitor opt-in checkbox (unchecked by default); shares public plan/Merkle metadata only (`0` private `SlyDataVault` bytes) |
