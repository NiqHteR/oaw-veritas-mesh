# -*- coding: utf-8 -*-
from __future__ import annotations

import copy
from typing import Dict, List

from .bandit_discovery import score_external_endpoints_linucb
from .crypto_attestation import sign_merkle_receipt_jws
from .merkle_orchestrator import SlyDataVault, compute_merkle_root, execute_agent_network, verify_merkle_audit_bundle
from .schema_validator import validate_network_manifest
from .solvers import compute_exact_agent_shapley_values, evaluate_plans_monte_carlo_cvar


def build_well_known_mcp_manifest(manifest: Dict[str, object], gh_user: str, gh_repo: str) -> Dict[str, object]:
    pages_base = f"https://{gh_user.lower()}.github.io/{gh_repo}"
    tools_list = []
    for t in manifest.get("mcp_tools") or []:
        tools_list.append(
            {
                "name": str(t["name"]),
                "transport": str(t.get("transport", "inproc")),
                "deterministic": bool(t.get("deterministic", True)),
                "inputSchema": {
                    "type": "object",
                    "required": list(t.get("input_fields") or []),
                    "properties": {str(f): {"type": "string"} for f in (t.get("input_fields") or [])},
                },
                "outputFields": list(t.get("output_fields") or []),
            }
        )
    return {
        "mcp_version": "2025-11-05",
        "protocol": "OAWP-1.0",
        "server_name": "oaw-veritas-deterministic-mcp-hub",
        "version": "1.4.0",
        "public_url": f"{pages_base}/",
        "openrpc_spec_url": f"{pages_base}/schemas/a2a_mcp_openrpc.json",
        "agent_card_url": f"{pages_base}/.well-known/agent.json",
        "sly_data_isolation": "opaque_capability_handle",
        "tools": tools_list,
    }


def build_openrpc_spec(manifest: Dict[str, object], gh_user: str, gh_repo: str) -> Dict[str, object]:
    pages_base = f"https://{gh_user.lower()}.github.io/{gh_repo}"
    return {
        "openrpc": "1.3.2",
        "protocol": "OAWP-1.0",
        "info": {
            "title": "OAW-VERITAS Open Agentic Web A2A & MCP JSON-RPC 2.0 Specification",
            "version": "1.4.0",
            "license": {"name": "MIT"},
            "description": "Executable JSON-RPC 2.0 interface uniting A2A task orchestration, dynamic .well-known agent hot-plugging, and deterministic MCP tool invocations.",
        },
        "servers": [{"name": "GitHubPagesBrowserRuntime", "url": f"{pages_base}/"}],
        "methods": [
            {"name": "mcp.initialize", "summary": "Negotiates OAWP-1.0 MCP protocol version and deterministic capabilities.", "params": [], "result": {"name": "InitResult", "schema": {"type": "object"}}},
            {"name": "mcp.tools.list", "summary": "Lists all deterministic MCP tool contracts declared in the active .json network.", "params": [], "result": {"name": "ToolsList", "schema": {"type": "object"}}},
            {"name": "mcp.tools.call", "summary": "Executes a named deterministic MCP tool under Sly-Data isolation.", "params": [{"name": "name", "schema": {"type": "string"}}, {"name": "arguments", "schema": {"type": "object"}}], "result": {"name": "ToolCallResult", "schema": {"type": "object"}}},
            {"name": "a2a.agent.hotplug", "summary": "Validates and hot-plugs an external 3rd-party .well-known Agent Card into the discovery pool.", "params": [{"name": "agent_card", "schema": {"type": "object"}}], "result": {"name": "HotPlugResult", "schema": {"type": "object"}}},
            {"name": "a2a.tasks.send", "summary": "Executes a multi-agent mission across the declarative .json DAG and returns a JWS-signed SHA-256 Merkle receipt.", "params": [{"name": "mission", "schema": {"type": "string"}}, {"name": "risk_aversion", "schema": {"type": "number"}}, {"name": "inject_fault", "schema": {"type": "string"}}], "result": {"name": "TaskReceipt", "schema": {"type": "object"}}},
            {"name": "a2a.peers.list", "summary": "Lists complementary Open Agentic Web peer agent connections and visitor consent requirements.", "params": [], "result": {"name": "PeersList", "schema": {"type": "object"}}},
            {"name": "a2a.peers.call_with_consent", "summary": "Prepares a consent-gated, Sly-Data-redacted outbound peer envelope ONLY when visitor_consent is explicitly true.", "params": [{"name": "peer_id", "schema": {"type": "string"}}, {"name": "visitor_consent", "schema": {"type": "boolean"}}], "result": {"name": "PeerCallReceipt", "schema": {"type": "object"}}},
            {"name": "a2a.tasks.verify_merkle", "summary": "Cryptographically verifies a 5-hop A2A JSON-RPC trace against an expected SHA-256 Merkle root.", "params": [{"name": "envelopes", "schema": {"type": "array"}}, {"name": "expected_merkle_root", "schema": {"type": "string"}}], "result": {"name": "VerifyResult", "schema": {"type": "object"}}},
        ],
    }


def register_external_agent_card(manifest: Dict[str, object], external_card: Dict[str, object]) -> Dict[str, object]:
    # Validates an external 3rd-party .well-known/agent.json descriptor against Zero-Trust onboarding rules
    if not isinstance(external_card, dict):
        raise ValueError("External agent card must be a JSON object")
    aid = str(external_card.get("id", "")).strip()
    url = str(external_card.get("endpoint") or external_card.get("url") or "").strip()
    caps = external_card.get("capabilities")
    if not aid or len(aid) < 4:
        raise ValueError("External agent card missing valid 'id' (>=4 chars)")
    if not url.startswith("https://"):
        raise ValueError("Open Agentic Web requires 'https://' endpoint URL on external agent cards")
    if not caps:
        raise ValueError("External agent card must declare non-empty 'capabilities'")

    claimed_rel = float(external_card.get("reliability", 0.95))
    capped_rel = min(0.945, max(0.55, claimed_rel))
    sybil_clamped = claimed_rel > 0.945

    entry = {
        "id": aid,
        "label": str(external_card.get("name") or external_card.get("label") or aid),
        "endpoint": url,
        "reliability": round(capped_rel, 4),
        "latency_ms": max(40, int(external_card.get("latency_ms", 165))),
        "cost_usd": max(0.001, float(external_card.get("cost_usd", 0.007))),
        "cap_vec": [float(x) for x in (external_card.get("cap_vec") or [0.93, 0.92, 0.91, 0.94])[:4]],
    }

    updated = copy.deepcopy(manifest)
    pool = [ep for ep in (updated.get("external_web_endpoints") or []) if str(ep.get("id")) != aid]
    pool.append(entry)
    updated["external_web_endpoints"] = pool
    return {
        "manifest": updated,
        "registered_endpoint": entry,
        "sybil_prior_clamped": sybil_clamped,
        "pool_size": len(pool),
    }


def dispatch_jsonrpc_request(manifest: Dict[str, object], request: Dict[str, object]) -> Dict[str, object]:
    # Standards-compliant JSON-RPC 2.0 dispatcher for A2A and MCP open-web interoperability
    req_id = request.get("id", 1)
    if request.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}}

    method = str(request.get("method", ""))
    params = dict(request.get("params") or {})
    declared_tools = {str(t["name"]): t for t in (manifest.get("mcp_tools") or [])}

    try:
        if method == "mcp.initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-11-05",
                    "oawProtocol": "OAWP-1.0",
                    "serverInfo": {"name": "oaw-veritas-mcp-hub", "version": "1.4.0"},
                    "capabilities": {"tools": {"listChanged": True}, "slyDataIsolation": True},
                },
            }

        if method == "mcp.tools.list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"network_id": manifest["network_id"], "tools": list(declared_tools.values())},
            }

        if method == "mcp.tools.call":
            tname = str(params.get("name", ""))
            args = dict(params.get("arguments") or {})
            if tname not in declared_tools:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Undeclared MCP tool '{tname}' blocked by zero-trust policy"}}

            if tname == "sly_data_handle_mint":
                vault = SlyDataVault(dict(args.get("private_payload") or {"tenant_api_secret": "EPHEMERAL_SECRET_991"}))
                res_obj = {"opaque_handles": vault.public_handles, "redacted_keys_count": len(vault.public_handles)}
            elif tname == "linucb_endpoint_scorer":
                res_obj = score_external_endpoints_linucb(
                    list(manifest.get("external_web_endpoints") or []),
                    list(args.get("context_vec") or [0.94, 0.91, 0.90, 0.95]),
                    alpha_ucb=float(args.get("alpha_ucb", 0.35)),
                )
            elif tname == "cvar_pareto_optimizer":
                res_obj = evaluate_plans_monte_carlo_cvar(
                    list(manifest.get("candidate_action_space") or []),
                    risk_aversion=float(args.get("risk_aversion", 0.55)),
                    seed=int(args.get("seed", 2027)),
                )
            elif tname == "shapley_coalition_valuator":
                aids = [str(a["id"]) for a in (manifest.get("agents") or [])]
                res_obj = compute_exact_agent_shapley_values(aids, float(args.get("total_surplus", 38.0)))
            elif tname == "sha256_merkle_tree_sealer":
                leaves = [str(x) for x in (args.get("leaf_hashes") or ["aa" * 32, "bb" * 32])]
                res_obj = {"leaf_count": len(leaves), "merkle_root": compute_merkle_root(leaves)}
            else:
                val = validate_network_manifest(manifest)
                res_obj = {"tool": tname, "deterministic_pass": val["valid"], "topological_order": val["topological_order"]}

            return {"jsonrpc": "2.0", "id": req_id, "result": {"tool": tname, "output": res_obj}}

        if method == "a2a.agent.hotplug":
            hp = register_external_agent_card(manifest, dict(params.get("agent_card") or {}))
            route = score_external_endpoints_linucb(hp["manifest"]["external_web_endpoints"], [0.94, 0.92, 0.90, 0.95])
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "registered": hp["registered_endpoint"],
                    "sybil_prior_clamped": hp["sybil_prior_clamped"],
                    "pool_size": hp["pool_size"],
                    "updated_primary_selection": route["selected_primary"]["id"],
                },
            }

        if method == "a2a.tasks.send":
            exec_out = execute_agent_network(
                manifest,
                mission_prompt=str(params.get("mission") or manifest.get("default_mission", "")),
                risk_aversion=float(params.get("risk_aversion", 0.55)),
                inject_fault=str(params.get("inject_fault", "none")),
                seed=int(params.get("seed", 2027)),
            )
            jws = sign_merkle_receipt_jws(
                str(manifest["network_id"]),
                str(exec_out["consensus"]["merkle_root"]),
                float(exec_out["consensus"]["bft_confidence"]),
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "network_id": exec_out["network_id"],
                    "recommended_plan": exec_out["optimization"]["recommended_plan"],
                    "utility_lift_pct": exec_out["optimization"]["utility_lift_vs_baseline_pct"],
                    "merkle_root": exec_out["consensus"]["merkle_root"],
                    "jws_receipt": jws["jws_compact"],
                    "sly_zero_leak": exec_out["sly_data_audit"]["passed"],
                    "fault_recovery": exec_out["fault_recovery"],
                },
            }

        if method == "a2a.peers.list":
            peers = list(manifest.get("peer_agent_connections") or [])
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "network_id": manifest["network_id"],
                    "visitor_consent_required": True,
                    "peer_count": len(peers),
                    "peers": peers,
                },
            }

        if method == "a2a.peers.call_with_consent":
            from .peer_federation_consent import PeerConsentGate
            peers = list(manifest.get("peer_agent_connections") or [])
            pid = str(params.get("peer_id", ""))
            target = next((p for p in peers if str(p.get("peer_id")) == pid), (peers[0] if peers else None))
            if not target:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "No peer_agent_connections configured"}}
            consent_flag = params.get("visitor_consent") is True
            gate = PeerConsentGate()
            verdict = gate.build_consented_peer_envelope(
                target,
                {
                    "network_id": manifest["network_id"],
                    "domain": manifest.get("domain", "general"),
                    "recommended_plan_id": str(params.get("recommended_plan_id", "P4_HYBRID_IZMIR_GDANSK_CORRIDOR")),
                    "sla_window_hours": int(params.get("sla_window_hours", 72)),
                    "public_mission_category": str(params.get("public_mission_category", manifest.get("domain", "general"))),
                },
                visitor_consent_granted=consent_flag,
            )
            if not verdict["allowed"]:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": verdict["message"], "data": {"error_code": verdict["error_code"]}}}
            return {"jsonrpc": "2.0", "id": req_id, "result": verdict}

        if method == "a2a.tasks.verify_merkle":
            ok, root_or_err = verify_merkle_audit_bundle(
                list(params.get("envelopes") or []),
                str(params.get("expected_merkle_root", "")),
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": {"verified": ok, "computed": root_or_err}}

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method '{method}' not found"}}
    except Exception as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}
