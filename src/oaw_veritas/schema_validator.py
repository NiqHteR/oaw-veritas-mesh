# -*- coding: utf-8 -*-
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

REQUIRED_TOP_KEYS = {
    "protocol",
    "network_id",
    "name",
    "version",
    "license",
    "discovery_endpoints",
    "front_man",
    "default_sla",
    "sly_data_policy",
    "agents",
    "a2a_channels",
    "mcp_tools",
}

ALLOWED_LICENSES = {"MIT", "Apache-2.0", "BSD-3-Clause"}
ALLOWED_TIERS = {"orchestrator", "discovery", "solver", "auditor", "synthesizer", "external_web_endpoint"}


def verify_dag_acyclicity_and_reachability(agents: List[Dict[str, object]], front_man: str) -> Tuple[bool, List[str], List[str]]:
    errors: List[str] = []
    adj: Dict[str, List[str]] = {}
    for ag in agents:
        aid = str(ag.get("id", "")).strip()
        adj[aid] = [str(x) for x in (ag.get("downstream") or [])]

    if front_man not in adj:
        errors.append(f"front_man '{front_man}' is not present in agents[]")
        return False, [], errors

    for src, targets in adj.items():
        for dst in targets:
            if dst not in adj:
                errors.append(f"agent '{src}' references unknown downstream agent '{dst}'")

    if errors:
        return False, [], errors

    indeg: Dict[str, int] = {k: 0 for k in adj}
    for src, targets in adj.items():
        for dst in targets:
            indeg[dst] += 1

    queue: List[str] = sorted([k for k, d in indeg.items() if d == 0])
    topo_order: List[str] = []
    while queue:
        curr = queue.pop(0)
        topo_order.append(curr)
        for nxt in adj[curr]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
                queue.sort()

    if len(topo_order) != len(adj):
        errors.append("Cycle detected in agent downstream graph; OAWP-1.0 requires an acyclic execution DAG")
        return False, topo_order, errors

    visited: Set[str] = set()
    stack = [front_man]
    while stack:
        node = stack.pop()
        if node in visited:
            continue
        visited.add(node)
        for nxt in adj.get(node, []):
            if nxt not in visited:
                stack.append(nxt)

    unreachable = sorted(set(adj.keys()) - visited)
    if unreachable:
        errors.append(f"Unreachable agents from front_man '{front_man}': {unreachable}")
        return False, topo_order, errors

    return True, topo_order, []


def validate_network_manifest(manifest: Dict[str, object]) -> Dict[str, object]:
    errors: List[str] = []
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["Manifest root must be a JSON object"], "topological_order": []}

    missing = sorted(REQUIRED_TOP_KEYS - set(manifest.keys()))
    if missing:
        errors.append(f"Missing required top-level keys: {missing}")

    if manifest.get("protocol") != "OAWP-1.0":
        errors.append(f"Unsupported protocol '{manifest.get('protocol')}'; expected 'OAWP-1.0'")

    ver = str(manifest.get("version", ""))
    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", ver):
        errors.append(f"Invalid semantic version '{ver}'")

    lic = str(manifest.get("license", ""))
    if lic not in ALLOWED_LICENSES:
        errors.append(f"License '{lic}' must be an OSI open-source license in {sorted(ALLOWED_LICENSES)}")

    sla = manifest.get("default_sla")
    if not isinstance(sla, dict):
        errors.append("default_sla must be an object")
    else:
        if float(sla.get("max_budget_usd", 0.0)) <= 0.0:
            errors.append("default_sla.max_budget_usd must be > 0")
        if int(sla.get("max_latency_ms", 0)) < 100:
            errors.append("default_sla.max_latency_ms must be >= 100")
        cvar_a = float(sla.get("cvar_alpha", 0.0))
        if not (0.01 <= cvar_a <= 0.25):
            errors.append("default_sla.cvar_alpha must be within [0.01, 0.25]")
        if sla.get("require_merkle_receipt") is not True:
            errors.append("default_sla.require_merkle_receipt must be True for verifiable agentic web execution")

    sly = manifest.get("sly_data_policy")
    if not isinstance(sly, dict) or sly.get("isolation_mode") != "opaque_capability_handle" or sly.get("redact_from_public_prompts") is not True:
        errors.append("sly_data_policy must enforce opaque_capability_handle with redact_from_public_prompts=True")

    agents = manifest.get("agents")
    topo_order: List[str] = []
    agent_ids: Set[str] = set()
    tool_names: Set[str] = set()

    mcp_tools = manifest.get("mcp_tools")
    if not isinstance(mcp_tools, list) or len(mcp_tools) < 2:
        errors.append("mcp_tools must contain at least 2 tool contracts")
    else:
        for t in mcp_tools:
            if isinstance(t, dict) and t.get("name"):
                tool_names.add(str(t["name"]))

    if not isinstance(agents, list) or len(agents) < 3:
        errors.append("agents[] must contain at least 3 collaborating agents")
    else:
        for ag in agents:
            if not isinstance(ag, dict):
                errors.append("Each entry in agents[] must be an object")
                continue
            aid = str(ag.get("id", "")).strip()
            if not aid:
                errors.append("Agent missing non-empty 'id'")
            elif aid in agent_ids:
                errors.append(f"Duplicate agent id '{aid}'")
            agent_ids.add(aid)
            if ag.get("tier") not in ALLOWED_TIERS:
                errors.append(f"Agent '{aid}' has invalid tier '{ag.get('tier')}'")
            for tn in ag.get("tools", []) or []:
                if tool_names and str(tn) not in tool_names:
                    errors.append(f"Agent '{aid}' references undeclared MCP tool '{tn}'")

        if not errors:
            dag_ok, topo_order, dag_errs = verify_dag_acyclicity_and_reachability(agents, str(manifest.get("front_man", "")))
            if not dag_ok:
                errors.extend(dag_errs)

    channels = manifest.get("a2a_channels")
    if not isinstance(channels, list) or len(channels) < 2:
        errors.append("a2a_channels[] must contain at least 2 A2A contracts")
    else:
        for ch in channels:
            if not isinstance(ch, dict):
                continue
            src = str(ch.get("source", ""))
            dst = str(ch.get("target", ""))
            if agent_ids and (src not in agent_ids or dst not in agent_ids):
                errors.append(f"Channel '{ch.get('channel_id')}' links undeclared agent(s): {src} -> {dst}")
            if ch.get("protocol") != "A2A-JSONRPC-2.0":
                errors.append(f"Channel '{ch.get('channel_id')}' must use 'A2A-JSONRPC-2.0'")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "agent_count": len(agent_ids),
        "tool_count": len(tool_names),
        "topological_order": topo_order,
    }
