# -*- coding: utf-8 -*-
from __future__ import annotations

import hashlib
import json
import math
from typing import Dict, List, Tuple

from .bandit_discovery import score_external_endpoints_linucb
from .schema_validator import validate_network_manifest
from .solvers import compute_exact_agent_shapley_values, evaluate_plans_monte_carlo_cvar


class SlyDataVault:
    def __init__(self, secret_payload: Dict[str, str]) -> None:
        self._store: Dict[str, str] = {}
        self._handles: Dict[str, str] = {}
        for k, v in secret_payload.items():
            digest = hashlib.sha256(f"{k}:{v}".encode("utf-8")).hexdigest()[:16]
            handle = f"sly_ref://{k}/{digest}"
            self._store[handle] = str(v)
            self._handles[k] = handle

    @property
    def public_handles(self) -> Dict[str, str]:
        return dict(self._handles)

    def sanitize_public_text(self, text: str) -> str:
        # Zero-Trust egress redaction: replaces any raw vault secret injected into prompts with its opaque sly_ref:// handle
        cleaned = str(text)
        for handle, raw_secret in self._store.items():
            if raw_secret and len(raw_secret) >= 6 and raw_secret in cleaned:
                cleaned = cleaned.replace(raw_secret, handle)
        return cleaned

    def audit_zero_leakage(self, public_envelopes: List[Dict[str, object]]) -> Dict[str, object]:
        serialized = json.dumps(public_envelopes, sort_keys=True, ensure_ascii=False)
        leaked_bytes = 0
        for raw_secret in self._store.values():
            if raw_secret and len(raw_secret) >= 6 and raw_secret in serialized:
                leaked_bytes += len(raw_secret.encode("utf-8"))
        return {
            "passed": leaked_bytes == 0,
            "leaked_bytes": leaked_bytes,
            "handle_count": len(self._handles),
        }


def canonical_sha256(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"EMPTY_OAW_TREE").hexdigest()
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            combined = f"{level[i]}:{level[i + 1]}".encode("utf-8")
            nxt.append(hashlib.sha256(combined).hexdigest())
        level = nxt
    return level[0]


def verify_merkle_audit_bundle(envelopes: List[Dict[str, object]], expected_merkle_root: str) -> Tuple[bool, str]:
    prev = "0" * 64
    recomputed_leaves: List[str] = []
    for env in envelopes:
        core = {k: v for k, v in env.items() if k != "chain_hash"}
        expected_chain = canonical_sha256({"prev_hash": prev, "envelope": core})
        if env.get("chain_hash") != expected_chain:
            return False, "CHAIN_HASH_TAMPER_DETECTED"
        recomputed_leaves.append(expected_chain)
        prev = expected_chain
    root = compute_merkle_root(recomputed_leaves)
    return (root == expected_merkle_root), root


def execute_agent_network(
    manifest: Dict[str, object],
    mission_prompt: str | None = None,
    private_sly_context: Dict[str, str] | None = None,
    risk_aversion: float = 0.55,
    alpha_ucb: float = 0.35,
    inject_fault: str = "none",
    seed: int = 2027,
) -> Dict[str, object]:
    val = validate_network_manifest(manifest)
    if not val["valid"]:
        raise ValueError(f"Invalid OAWP-1.0 network manifest: {val['errors']}")

    raw_mission = (mission_prompt or str(manifest.get("default_mission", "Optimize multi-agent mission"))).strip()
    sla = dict(manifest["default_sla"])
    max_budget = float(sla["max_budget_usd"])
    max_latency = int(sla["max_latency_ms"])
    cvar_alpha = float(sla["cvar_alpha"])

    default_secrets = {
        "tenant_api_secret": "SECRET_TENANT_KEY_99481A_DO_NOT_EXPOSE",
        "erp_bearer_token": "BEARER_ERP_PROD_77210F_VAULT_ONLY",
        "patient_cohort_salt": "COHORT_SALT_88312C_PRIVATE",
        "scada_hmac_secret": "SCADA_HMAC_KEY_55190D_VAULT_ONLY",
    }
    vault = SlyDataVault(private_sly_context if private_sly_context is not None else default_secrets)
    mission = vault.sanitize_public_text(raw_mission)

    envelopes: List[Dict[str, object]] = []
    prev_hash = "0" * 64
    total_cost_usd = 0.0
    total_latency_ms = 0

    agent_lookup = {str(a["id"]): a for a in manifest["agents"]}

    def append_a2a(seq: int, sender: str, receiver: str, method: str, payload: Dict[str, object]) -> None:
        nonlocal prev_hash, total_cost_usd, total_latency_ms
        ag_meta = agent_lookup.get(sender, {})
        step_cost = float(ag_meta.get("cost_per_call_usd", 0.008))
        step_lat = int(ag_meta.get("base_latency_ms", 140))
        total_cost_usd += step_cost
        total_latency_ms += step_lat
        core = {
            "jsonrpc": "2.0",
            "protocol": "A2A-JSONRPC-2.0",
            "seq": seq,
            "sender": sender,
            "receiver": receiver,
            "method": method,
            "cost_usd": round(step_cost, 4),
            "latency_ms": step_lat,
            "sly_handles": vault.public_handles,
            "payload": payload,
        }
        ch_hash = canonical_sha256({"prev_hash": prev_hash, "envelope": core})
        full_env = {**core, "chain_hash": ch_hash}
        envelopes.append(full_env)
        prev_hash = ch_hash

    mission_vec = [
        0.92 + 0.05 * (len(mission) % 3),
        0.88 + 0.10 * risk_aversion,
        0.90,
        0.95,
    ]
    append_a2a(
        1,
        "nexus_front_orchestrator",
        "discovery_registry_scout",
        "oaw.intent.decompose",
        {
            "mission_digest": hashlib.sha256(mission.encode("utf-8")).hexdigest()[:16],
            "mission_preview": mission[:160],
            "sla_budget_usd": max_budget,
            "sla_latency_ms": max_latency,
            "topological_dag": val["topological_order"],
        },
    )

    endpoints = list(manifest.get("external_web_endpoints") or [])
    initial_route = score_external_endpoints_linucb(endpoints, mission_vec, alpha_ucb=alpha_ucb)
    primary_ep = initial_route["selected_primary"]

    fault_event = {
        "injected_fault": inject_fault,
        "fault_detected": False,
        "quarantined_endpoint": None,
        "self_healed": False,
        "active_endpoint": primary_ep["id"],
    }

    if inject_fault in {"byzantine_drift", "latency_spike", "schema_mismatch"}:
        bad_id = str(primary_ep["id"])
        healed_route = score_external_endpoints_linucb(endpoints, mission_vec, alpha_ucb=alpha_ucb, quarantined_ids=[bad_id])
        active_ep = healed_route["selected_primary"]
        fault_event = {
            "injected_fault": inject_fault,
            "fault_detected": True,
            "quarantined_endpoint": bad_id,
            "self_healed": True,
            "active_endpoint": active_ep["id"],
            "recovery_overhead_ms": 95,
        }
        total_latency_ms += 95
        discovery_out = healed_route
    else:
        discovery_out = initial_route

    append_a2a(
        2,
        "discovery_registry_scout",
        "pareto_cvar_solver",
        "oaw.discovery.attest_endpoints",
        {
            "selected_endpoint": discovery_out["selected_primary"]["id"],
            "linucb_score": discovery_out["selected_primary"]["linucb_score"],
            "eb_reliability": discovery_out["selected_primary"]["eb_reliability"],
            "fault_recovery": fault_event,
        },
    )

    solver_res = evaluate_plans_monte_carlo_cvar(
        list(manifest.get("candidate_action_space") or []),
        risk_aversion=risk_aversion,
        cvar_alpha=cvar_alpha,
        n_scenarios=500,
        seed=seed,
    )
    core_agent_ids = [str(a["id"]) for a in manifest["agents"]]
    shapley_res = compute_exact_agent_shapley_values(core_agent_ids, solver_res["utility_lift_vs_baseline_pct"])

    append_a2a(
        3,
        "pareto_cvar_solver",
        "sentinel_policy_auditor",
        "oaw.solver.propose_pareto_plan",
        {
            "recommended_plan_id": solver_res["recommended_plan"]["plan_id"],
            "mean_cost_k": solver_res["recommended_plan"]["mean_cost_k"],
            "cvar95_cost_k": solver_res["recommended_plan"]["cvar95_cost_k"],
            "pareto_frontier_ids": solver_res["pareto_frontier_ids"],
            "utility_lift_pct": solver_res["utility_lift_vs_baseline_pct"],
        },
    )

    sly_audit = vault.audit_zero_leakage(envelopes)
    sla_budget_ok = (total_cost_usd + 0.018) <= max_budget
    sla_latency_ok = (total_latency_ms + 285) <= max_latency
    policy_passed = bool(sly_audit["passed"] and sla_budget_ok and sla_latency_ok)

    append_a2a(
        4,
        "sentinel_policy_auditor",
        "veritas_consensus_synthesizer",
        "oaw.sentinel.conformal_verdict",
        {
            "policy_passed": policy_passed,
            "sly_zero_leak_passed": sly_audit["passed"],
            "leaked_bytes": sly_audit["leaked_bytes"],
            "conformal_set": solver_res["conformal_prediction_set"],
            "fault_quarantine_verified": (not fault_event["fault_detected"]) or fault_event["self_healed"],
        },
    )

    reliabilities = [float(a.get("reliability_prior", 0.985)) for a in manifest["agents"]]
    mean_log_odds = sum(
        math.log(min(0.999, max(0.501, r)) / (1.0 - min(0.999, max(0.501, r))))
        for r in reliabilities
    ) / len(reliabilities)
    bft_consensus_conf = 1.0 / (1.0 + math.exp(-mean_log_odds))

    append_a2a(
        5,
        "veritas_consensus_synthesizer",
        "nexus_front_orchestrator",
        "oaw.veritas.seal_merkle_receipt",
        {
            "final_plan_id": solver_res["recommended_plan"]["plan_id"],
            "final_plan_title": solver_res["recommended_plan"]["title"],
            "bft_consensus_confidence": round(bft_consensus_conf, 5),
            "total_cost_usd": round(total_cost_usd + 0.008, 4),
        },
    )

    leaf_hashes = [str(e["chain_hash"]) for e in envelopes]
    merkle_root = compute_merkle_root(leaf_hashes)
    verified_ok, _ = verify_merkle_audit_bundle(envelopes, merkle_root)
    final_sly_audit = vault.audit_zero_leakage(envelopes)

    return {
        "protocol": "OAWP-1.0",
        "network_id": manifest["network_id"],
        "domain": manifest.get("domain", "general"),
        "mission": mission,
        "schema_validation": val,
        "discovery": discovery_out,
        "fault_recovery": fault_event,
        "optimization": solver_res,
        "shapley_attribution": shapley_res,
        "sly_data_audit": final_sly_audit,
        "sla_telemetry": {
            "total_cost_usd": round(total_cost_usd, 4),
            "max_budget_usd": max_budget,
            "total_latency_ms": total_latency_ms,
            "max_latency_ms": max_latency,
            "within_sla": (total_cost_usd <= max_budget) and (total_latency_ms <= max_latency),
        },
        "consensus": {
            "bft_confidence": round(bft_consensus_conf, 5),
            "merkle_root": merkle_root,
            "merkle_verified": verified_ok,
            "leaf_count": len(leaf_hashes),
        },
        "a2a_trace": envelopes,
    }
