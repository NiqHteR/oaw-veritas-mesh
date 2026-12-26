#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from oaw_veritas.benchmark_suite import run_multi_domain_benchmark
from oaw_veritas.merkle_orchestrator import execute_agent_network

DOMAINS = (
    "supply_chain_resilience",
    "finops_cloud_arbitrage",
    "clinical_regulatory_procurement",
    "urban_water_climate_resilience",
    "federated_open_web_supermesh",
)


def main() -> None:
    ap = argparse.ArgumentParser(description="OAW-VERITAS v1.1 Open Agentic Web CLI")
    ap.add_argument("--manifest", default=str(REPO_ROOT / "agent_network.json"))
    ap.add_argument("--mission", default="")
    ap.add_argument("--fault", default="none", choices=["none", "byzantine_drift", "latency_spike", "schema_mismatch"])
    ap.add_argument("--benchmark", action="store_true")
    args = ap.parse_args()

    if args.benchmark:
        manifests = {
            name: json.loads((REPO_ROOT / "networks" / f"{name}.json").read_text(encoding="utf-8"))
            for name in DOMAINS
        }
        rep = run_multi_domain_benchmark(manifests)
        print(json.dumps(rep, indent=2))
        return

    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
    out = execute_agent_network(manifest, mission_prompt=args.mission or None, inject_fault=args.fault)
    print(
        f"[OAW-VERITAS v1.1 OK] Network={out['network_id']} | Plan={out['optimization']['recommended_plan']['plan_id']} "
        f"| Lift=+{out['optimization']['utility_lift_vs_baseline_pct']}% | Healed={out['fault_recovery']['self_healed']} "
        f"| Merkle={out['consensus']['merkle_root'][:16]}..."
    )


if __name__ == "__main__":
    main()
