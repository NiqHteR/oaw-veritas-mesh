# -*- coding: utf-8 -*-
from __future__ import annotations

import math
from typing import Dict, List

from .merkle_orchestrator import canonical_sha256, compute_merkle_root, execute_agent_network


def build_federated_supermesh_manifest(gh_user: str, gh_repo: str) -> Dict[str, object]:
    pages_base = f"https://{gh_user.lower()}.github.io/{gh_repo}"
    repo_url = f"https://github.com/{gh_user}/{gh_repo}"
    return {
        "$schema": f"{pages_base}/schemas/open_agentic_network.schema.json",
        "protocol": "OAWP-1.0",
        "standard_alignment": [
            "Open-Agentic-Web-1.0",
            "Cognizant-Neuro-SAN-Declarative-Agent-Network",
            "A2A-WellKnown-AgentCard-1.0",
            "MCP-Deterministic-Tool-Contract-1.0",
            "Cross-Network-Federated-Nash-Bargaining-1.0",
        ],
        "network_id": "oaw-veritas-federated-supermesh-v1.3",
        "name": "OAW-VERITAS Cross-Domain Federated Open-Web Super-Mesh",
        "domain": "federated_open_web_supermesh",
        "version": "1.3.0",
        "license": "MIT",
        "public_web_url": f"{pages_base}/",
        "repository_url": repo_url,
        "default_mission": "Federate Clinical Cold-Chain GxP cargo, Intermodal Med-Rail Supply-Chain routing, Nordic Green GPU FinOps telemetry, and Municipal Solar-Water Autoclave sterilization under a unified cross-network SLA and Nash-fair carbon cap.",
        "discovery_endpoints": {
            "agent_card": f"{pages_base}/.well-known/agent.json",
            "agent_network": f"{pages_base}/.well-known/agent-network.json",
            "json_schema": f"{pages_base}/schemas/open_agentic_network.schema.json",
            "llms_index": f"{pages_base}/llms.txt",
        },
        "front_man": "nexus_front_orchestrator",
        "default_sla": {
            "max_budget_usd": 0.09,
            "max_latency_ms": 1800,
            "cvar_alpha": 0.05,
            "require_merkle_receipt": True,
        },
        "sly_data_policy": {
            "isolation_mode": "opaque_capability_handle",
            "redact_from_public_prompts": True,
            "protected_keys": [
                "tenant_api_secret",
                "erp_bearer_token",
                "patient_cohort_salt",
                "scada_hmac_secret",
            ],
        },
        "federated_subnetworks": [
            f"{pages_base}/networks/supply_chain_resilience.json",
            f"{pages_base}/networks/finops_cloud_arbitrage.json",
            f"{pages_base}/networks/clinical_regulatory_procurement.json",
            f"{pages_base}/networks/urban_water_climate_resilience.json",
        ],
        "agents": [
            {
                "id": "nexus_front_orchestrator",
                "role": "Federated Super-Mesh Front-Man & Cross-Domain SLA Allocator",
                "tier": "orchestrator",
                "capabilities": ["intent_dag_synthesis", "cross_mesh_sla_split", "sly_data_vault_sealing"],
                "downstream": ["discovery_registry_scout", "pareto_cvar_solver"],
                "tools": ["sly_data_handle_mint", "dag_topological_planner"],
                "cost_per_call_usd": 0.009,
                "base_latency_ms": 145,
                "reliability_prior": 0.994,
            },
            {
                "id": "discovery_registry_scout",
                "role": "Cross-Origin .well-known Mesh Federation & LinUCB Router",
                "tier": "discovery",
                "capabilities": ["federated_well_known_discovery", "linucb_contextual_bandit", "hot_failover_routing"],
                "downstream": ["pareto_cvar_solver", "sentinel_policy_auditor"],
                "tools": ["well_known_manifest_verifier", "linucb_endpoint_scorer"],
                "cost_per_call_usd": 0.011,
                "base_latency_ms": 185,
                "reliability_prior": 0.988,
            },
            {
                "id": "pareto_cvar_solver",
                "role": "Nash-Kalai-Smorodinsky Cooperative Pareto & CVaR95 Coalition Solver",
                "tier": "solver",
                "capabilities": ["nash_bargaining_equilibrium", "monte_carlo_cvar95", "exact_coalition_shapley"],
                "downstream": ["sentinel_policy_auditor", "veritas_consensus_synthesizer"],
                "tools": ["cvar_pareto_optimizer", "shapley_coalition_valuator"],
                "cost_per_call_usd": 0.014,
                "base_latency_ms": 225,
                "reliability_prior": 0.991,
            },
            {
                "id": "sentinel_policy_auditor",
                "role": "Cross-Domain Sly-Data Zero-Leak & Conformal Policy Guard",
                "tier": "auditor",
                "capabilities": ["sly_data_zero_leak_audit", "mondrian_conformal_set", "byzantine_quarantine"],
                "downstream": ["veritas_consensus_synthesizer"],
                "tools": ["mondrian_conformal_calibrator", "zero_leak_envelope_inspector"],
                "cost_per_call_usd": 0.010,
                "base_latency_ms": 155,
                "reliability_prior": 0.995,
            },
            {
                "id": "veritas_consensus_synthesizer",
                "role": "Federated BFT Log-Odds Notary & Signed Merkle Super-Root Sealer",
                "tier": "synthesizer",
                "capabilities": ["bft_log_odds_consensus", "sha256_merkle_notarization", "jwk_receipt_attestation"],
                "downstream": [],
                "tools": ["sha256_merkle_tree_sealer"],
                "cost_per_call_usd": 0.008,
                "base_latency_ms": 120,
                "reliability_prior": 0.997,
            },
        ],
        "external_web_endpoints": [
            {"id": "ext_fed_supply_rail_mesh", "label": "Federated Med-Rail & Maritime AIS Sub-Mesh", "endpoint": f"{pages_base}/networks/supply_chain_resilience.json", "reliability": 0.979, "latency_ms": 145, "cost_usd": 0.006, "cap_vec": [0.96, 0.95, 0.93, 0.97]},
            {"id": "ext_fed_finops_nordic_mesh", "label": "Federated Nordic Hydro-GPU FinOps Sub-Mesh", "endpoint": f"{pages_base}/networks/finops_cloud_arbitrage.json", "reliability": 0.983, "latency_ms": 130, "cost_usd": 0.005, "cap_vec": [0.95, 0.97, 0.96, 0.98]},
            {"id": "ext_fed_clinical_water_mesh", "label": "Federated EMA GxP & Municipal Solar-Water Sub-Mesh", "endpoint": f"{pages_base}/networks/clinical_regulatory_procurement.json", "reliability": 0.981, "latency_ms": 140, "cost_usd": 0.006, "cap_vec": [0.97, 0.96, 0.95, 0.97]},
        ],
        "candidate_action_space": [
            {"plan_id": "S1_NASH_FEDERATED_QUAD_MESH", "title": "Nash-Balanced Izmir Rail + Nordic Hydro GPU + GxP Micro-Depot + Solar Water", "base_cost_k": 108.4, "cost_vol_k": 5.2, "lead_days": 5.4, "carbon_tons": 17.6, "disruption_prob": 0.022},
            {"plan_id": "S2_KALAI_LOW_CARBON_COALITION", "title": "Kalai-Smorodinsky Min-CO2 Rail-Solar-Greywater Federated Coalition", "base_cost_k": 111.8, "cost_vol_k": 4.9, "lead_days": 5.8, "carbon_tons": 15.2, "disruption_prob": 0.019},
            {"plan_id": "S3_EXPRESS_AIR_ONDEMAND_SILOS", "title": "Uncoordinated Express Air + On-Demand Single-AZ Silos", "base_cost_k": 172.0, "cost_vol_k": 14.5, "lead_days": 4.5, "carbon_tons": 68.4, "disruption_prob": 0.088},
            {"plan_id": "S4_SILOED_STATUS_QUO_BASELINE", "title": "Non-Federated Legacy Siloed Operations (Disagreement Baseline)", "base_cost_k": 156.5, "cost_vol_k": 29.0, "lead_days": 11.4, "carbon_tons": 52.8, "disruption_prob": 0.275},
        ],
        "a2a_channels": [
            {"channel_id": "ch_front_to_scout", "source": "nexus_front_orchestrator", "target": "discovery_registry_scout", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/DiscoveryTaskEnvelope"},
            {"channel_id": "ch_front_to_solver", "source": "nexus_front_orchestrator", "target": "pareto_cvar_solver", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/OptimizationEnvelope"},
            {"channel_id": "ch_scout_to_solver", "source": "discovery_registry_scout", "target": "pareto_cvar_solver", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/VerifiedTelemetryEnvelope"},
            {"channel_id": "ch_scout_to_auditor", "source": "discovery_registry_scout", "target": "sentinel_policy_auditor", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/EndpointAttestationEnvelope"},
            {"channel_id": "ch_solver_to_auditor", "source": "pareto_cvar_solver", "target": "sentinel_policy_auditor", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/ParetoDecisionEnvelope"},
            {"channel_id": "ch_solver_to_synth", "source": "pareto_cvar_solver", "target": "veritas_consensus_synthesizer", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/ParetoDecisionEnvelope"},
            {"channel_id": "ch_auditor_to_synth", "source": "sentinel_policy_auditor", "target": "veritas_consensus_synthesizer", "protocol": "A2A-JSONRPC-2.0", "schema_contract": "#/definitions/ConformalAuditVerdictEnvelope"},
        ],
        "mcp_tools": [
            {"name": "sly_data_handle_mint", "transport": "inproc-vault", "deterministic": True, "input_fields": ["private_payload"], "output_fields": ["opaque_handle", "redacted_keys_count"]},
            {"name": "dag_topological_planner", "transport": "inproc-jsonrpc", "deterministic": True, "input_fields": ["mission_text", "sla"], "output_fields": ["ordered_stages", "budget_split"]},
            {"name": "well_known_manifest_verifier", "transport": "https-json", "deterministic": True, "input_fields": ["endpoint_url", "schema_id"], "output_fields": ["schema_valid", "capabilities"]},
            {"name": "linucb_endpoint_scorer", "transport": "inproc-math", "deterministic": True, "input_fields": ["context_vec", "endpoints", "alpha_ucb"], "output_fields": ["ranked_endpoints", "ucb_scores"]},
            {"name": "cvar_pareto_optimizer", "transport": "inproc-math", "deterministic": True, "input_fields": ["candidate_plans", "risk_aversion", "seed"], "output_fields": ["pareto_ids", "recommended_plan", "cvar95"]},
            {"name": "shapley_coalition_valuator", "transport": "inproc-math", "deterministic": True, "input_fields": ["coalition_payoffs"], "output_fields": ["shapley_values", "efficiency_gap"]},
            {"name": "mondrian_conformal_calibrator", "transport": "inproc-math", "deterministic": True, "input_fields": ["plan_scores", "alpha"], "output_fields": ["conformal_prediction_set", "empirical_coverage"]},
            {"name": "zero_leak_envelope_inspector", "transport": "inproc-guard", "deterministic": True, "input_fields": ["a2a_envelopes", "vault_secrets"], "output_fields": ["leaked_bytes", "passed"]},
            {"name": "sha256_merkle_tree_sealer", "transport": "webcrypto-sha256", "deterministic": True, "input_fields": ["a2a_envelopes"], "output_fields": ["leaf_hashes", "merkle_root"]},
        ],
    }


def execute_cross_network_federation(
    sub_manifests: Dict[str, Dict[str, object]],
    risk_aversion: float = 0.55,
    inject_fault: str = "none",
    seed: int = 2027,
) -> Dict[str, object]:
    # Executes multiple independent declarative .json agent networks as a federated coalition
    member_results: List[Dict[str, object]] = []
    sub_roots: List[str] = []
    gains: List[float] = []

    for idx, (d_key, m_obj) in enumerate(sub_manifests.items()):
        res = execute_agent_network(
            m_obj,
            risk_aversion=risk_aversion,
            inject_fault=(inject_fault if idx == 0 else "none"),
            seed=seed + 17 * idx,
        )
        ranked = res["optimization"]["ranked_plans"]
        best_loss = float(ranked[0]["composite_loss"])
        disagree_loss = float(ranked[-1]["composite_loss"])
        gain = max(1e-4, disagree_loss - best_loss)
        min_mean = min(float(p["mean_cost_k"]) for p in ranked)
        utopia_gain = max(gain * 1.08, disagree_loss - 0.82 * min_mean)

        gains.append(gain)
        sub_roots.append(str(res["consensus"]["merkle_root"]))
        member_results.append(
            {
                "domain": d_key,
                "network_id": res["network_id"],
                "selected_plan": res["optimization"]["recommended_plan"]["plan_id"],
                "utility_lift_pct": res["optimization"]["utility_lift_vs_baseline_pct"],
                "surplus_gain": round(gain, 4),
                "kalai_ratio": round(gain / utopia_gain, 4),
                "merkle_root": res["consensus"]["merkle_root"],
                "self_healed": res["fault_recovery"]["self_healed"],
                "sly_zero_leak": res["sly_data_audit"]["passed"],
            }
        )

    nash_log_sum = sum(math.log(g) for g in gains)
    nash_geometric_surplus = math.exp(nash_log_sum / max(1, len(gains)))

    ratios = [float(m["kalai_ratio"]) for m in member_results]
    kalai_smorodinsky_fairness = min(ratios) / max(max(ratios), 1e-9)

    total_gain = sum(gains)
    for m in member_results:
        m["sla_budget_share_pct"] = round(100.0 * float(m["surplus_gain"]) / max(total_gain, 1e-9), 2)

    super_merkle_root = compute_merkle_root(sub_roots)
    federation_commitment = canonical_sha256(
        {"sub_roots": sub_roots, "super_merkle_root": super_merkle_root, "nash_surplus": round(nash_geometric_surplus, 5)}
    )

    return {
        "protocol": "OAWP-1.0-FEDERATED",
        "participating_networks": len(member_results),
        "nash_geometric_surplus": round(nash_geometric_surplus, 4),
        "kalai_smorodinsky_fairness_index": round(kalai_smorodinsky_fairness, 4),
        "mean_federated_lift_pct": round(sum(float(m["utility_lift_pct"]) for m in member_results) / len(member_results), 2),
        "super_merkle_root": super_merkle_root,
        "federation_commitment_sha256": federation_commitment,
        "all_sly_zero_leak": all(bool(m["sly_zero_leak"]) for m in member_results),
        "members": member_results,
    }
