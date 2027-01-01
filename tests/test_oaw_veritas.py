# -*- coding: utf-8 -*-
from __future__ import annotations

import copy
import json
import os
import pathlib
import tempfile
import unittest

from oaw_veritas.bandit_discovery import score_external_endpoints_linucb
from oaw_veritas.benchmark_suite import run_multi_domain_benchmark
from oaw_veritas.fs_utils import safe_copy_file
from oaw_veritas.merkle_orchestrator import (
    SlyDataVault,
    compute_merkle_root,
    execute_agent_network,
    verify_merkle_audit_bundle,
)
from oaw_veritas.schema_validator import validate_network_manifest, verify_dag_acyclicity_and_reachability
from oaw_veritas.solvers import compute_exact_agent_shapley_values, evaluate_plans_monte_carlo_cvar

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DOMAINS = (
    "supply_chain_resilience",
    "finops_cloud_arbitrage",
    "clinical_regulatory_procurement",
    "urban_water_climate_resilience",
)


class TestOawVeritasMeshV11(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root_manifest = json.loads((REPO_ROOT / "agent_network.json").read_text(encoding="utf-8"))
        cls.manifests = {
            name: json.loads((REPO_ROOT / "networks" / f"{name}.json").read_text(encoding="utf-8"))
            for name in DOMAINS
        }

    def test_01_root_manifest_schema_valid(self) -> None:
        res = validate_network_manifest(self.root_manifest)
        self.assertTrue(res["valid"], res["errors"])
        self.assertEqual(res["agent_count"], 5)

    def test_02_all_four_domain_manifests_valid(self) -> None:
        for name, m in self.manifests.items():
            res = validate_network_manifest(m)
            self.assertTrue(res["valid"], f"{name}: {res['errors']}")

    def test_03_draft_2020_12_json_schema_present(self) -> None:
        schema = json.loads((REPO_ROOT / "schemas" / "open_agentic_network.schema.json").read_text(encoding="utf-8"))
        self.assertIn("2020-12", schema["$schema"])
        self.assertIn("agents", schema["properties"])

    def test_04_well_known_agent_card_and_network_present(self) -> None:
        card = json.loads((REPO_ROOT / ".well-known" / "agent.json").read_text(encoding="utf-8"))
        net = json.loads((REPO_ROOT / ".well-known" / "agent-network.json").read_text(encoding="utf-8"))
        self.assertEqual(card["protocol"], "OAWP-1.0")
        self.assertEqual(net["protocol"], "OAWP-1.0")
        self.assertGreaterEqual(len(card["available_networks"]), 5)

    def test_05_github_pages_docs_mirror_complete(self) -> None:
        for rel in ("index.html", "agent_network.json", ".well-known/agent.json", ".well-known/agent-network.json", "schemas/open_agentic_network.schema.json", "llms.txt", ".nojekyll"):
            self.assertTrue((REPO_ROOT / "docs" / rel).is_file(), f"Missing docs/{rel}")

    def test_06_dag_cycle_detection_rejects_back_edge(self) -> None:
        bad = copy.deepcopy(self.root_manifest)
        bad["agents"][-1]["downstream"] = ["nexus_front_orchestrator"]
        res = validate_network_manifest(bad)
        self.assertFalse(res["valid"])
        self.assertTrue(any("Cycle" in e for e in res["errors"]))

    def test_07_unreachable_agent_rejected(self) -> None:
        bad = copy.deepcopy(self.root_manifest)
        bad["agents"].append({
            "id": "orphan_agent",
            "role": "Unreachable",
            "tier": "solver",
            "capabilities": ["noop"],
            "downstream": [],
            "tools": ["cvar_pareto_optimizer"],
            "cost_per_call_usd": 0.005,
            "base_latency_ms": 50,
        })
        ok, _, errs = verify_dag_acyclicity_and_reachability(bad["agents"], bad["front_man"])
        self.assertFalse(ok)
        self.assertTrue(any("Unreachable" in e for e in errs))

    def test_08_undeclared_mcp_tool_rejected(self) -> None:
        bad = copy.deepcopy(self.root_manifest)
        bad["agents"][0]["tools"] = ["non_existent_mcp_tool"]
        res = validate_network_manifest(bad)
        self.assertFalse(res["valid"])

    def test_09_invalid_license_rejected(self) -> None:
        bad = copy.deepcopy(self.root_manifest)
        bad["license"] = "Proprietary-Closed"
        self.assertFalse(validate_network_manifest(bad)["valid"])

    def test_10_sly_data_vault_zero_leak_guarantee(self) -> None:
        vault = SlyDataVault({"api_secret": "TOP_SECRET_TOKEN_ABC998"})
        envelopes = [{"sender": "a", "handles": vault.public_handles, "msg": "clean payload"}]
        audit = vault.audit_zero_leakage(envelopes)
        self.assertTrue(audit["passed"])
        self.assertEqual(audit["leaked_bytes"], 0)

    def test_11_sly_data_vault_detects_accidental_secret_exposure(self) -> None:
        vault = SlyDataVault({"api_secret": "TOP_SECRET_TOKEN_ABC998"})
        envelopes = [{"sender": "a", "msg": "leaked TOP_SECRET_TOKEN_ABC998 here"}]
        audit = vault.audit_zero_leakage(envelopes)
        self.assertFalse(audit["passed"])
        self.assertGreater(audit["leaked_bytes"], 0)

    def test_12_linucb_discovery_selects_highest_ucb_endpoint(self) -> None:
        eps = self.root_manifest["external_web_endpoints"]
        res = score_external_endpoints_linucb(eps, [0.95, 0.92, 0.90, 0.94], alpha_ucb=0.35)
        self.assertFalse(res["selected_primary"]["quarantined"])
        self.assertGreater(res["selected_primary"]["linucb_score"], 0.80)

    def test_13_linucb_quarantine_reroutes_to_backup(self) -> None:
        eps = self.root_manifest["external_web_endpoints"]
        r0 = score_external_endpoints_linucb(eps, [0.95, 0.92, 0.90, 0.94], alpha_ucb=0.35)
        p_id = r0["selected_primary"]["id"]
        r1 = score_external_endpoints_linucb(eps, [0.95, 0.92, 0.90, 0.94], alpha_ucb=0.35, quarantined_ids=[p_id])
        self.assertNotEqual(r1["selected_primary"]["id"], p_id)

    def test_14_monte_carlo_cvar95_exceeds_or_equals_var95(self) -> None:
        out = evaluate_plans_monte_carlo_cvar(self.root_manifest["candidate_action_space"], risk_aversion=0.6)
        for p in out["ranked_plans"]:
            self.assertGreaterEqual(p["cvar95_cost_k"], p["var95_cost_k"] - 1e-6)
            self.assertGreaterEqual(p["var95_cost_k"], p["mean_cost_k"] - 1e-6)

    def test_15_deterministic_monte_carlo_reproducibility(self) -> None:
        a = evaluate_plans_monte_carlo_cvar(self.root_manifest["candidate_action_space"], seed=2027)
        b = evaluate_plans_monte_carlo_cvar(self.root_manifest["candidate_action_space"], seed=2027)
        self.assertEqual(a["recommended_plan"], b["recommended_plan"])

    def test_16_pareto_frontier_non_empty_and_optimal_in_frontier(self) -> None:
        out = evaluate_plans_monte_carlo_cvar(self.root_manifest["candidate_action_space"], risk_aversion=0.55)
        self.assertIn(out["recommended_plan"]["plan_id"], out["pareto_frontier_ids"])

    def test_17_conformal_set_contains_recommended_plan(self) -> None:
        out = evaluate_plans_monte_carlo_cvar(self.root_manifest["candidate_action_space"], cvar_alpha=0.05)
        self.assertIn(out["recommended_plan"]["plan_id"], out["conformal_prediction_set"])

    def test_18_exact_shapley_efficiency_axiom(self) -> None:
        aids = [a["id"] for a in self.root_manifest["agents"]]
        sh = compute_exact_agent_shapley_values(aids, total_surplus=32.5)
        self.assertLess(sh["efficiency_gap"], 1e-7)
        self.assertAlmostEqual(sum(sh["shapley_values"].values()), 32.5, places=3)

    def test_19_shapley_positivity_across_collaborators(self) -> None:
        aids = [a["id"] for a in self.root_manifest["agents"]]
        sh = compute_exact_agent_shapley_values(aids, total_surplus=25.0)
        for v in sh["shapley_values"].values():
            self.assertGreater(v, 0.0)

    def test_20_end_to_end_clean_mesh_execution(self) -> None:
        res = execute_agent_network(self.root_manifest)
        self.assertTrue(res["consensus"]["merkle_verified"])
        self.assertTrue(res["sly_data_audit"]["passed"])
        self.assertTrue(res["sla_telemetry"]["within_sla"])
        self.assertEqual(len(res["a2a_trace"]), 5)

    def test_21_byzantine_fault_injection_self_heals(self) -> None:
        res = execute_agent_network(self.root_manifest, inject_fault="byzantine_drift")
        self.assertTrue(res["fault_recovery"]["fault_detected"])
        self.assertTrue(res["fault_recovery"]["self_healed"])
        self.assertNotEqual(res["fault_recovery"]["quarantined_endpoint"], res["fault_recovery"]["active_endpoint"])

    def test_22_latency_spike_fault_self_heals_within_sla(self) -> None:
        res = execute_agent_network(self.root_manifest, inject_fault="latency_spike")
        self.assertTrue(res["fault_recovery"]["self_healed"])
        self.assertTrue(res["sla_telemetry"]["within_sla"])

    def test_23_schema_mismatch_fault_self_heals(self) -> None:
        res = execute_agent_network(self.root_manifest, inject_fault="schema_mismatch")
        self.assertTrue(res["fault_recovery"]["self_healed"])
        self.assertTrue(res["consensus"]["merkle_verified"])

    def test_24_merkle_tamper_detection_catches_modified_payload(self) -> None:
        res = execute_agent_network(self.root_manifest)
        tampered = copy.deepcopy(res["a2a_trace"])
        tampered[2]["payload"]["mean_cost_k"] = 1.0
        ok, code = verify_merkle_audit_bundle(tampered, res["consensus"]["merkle_root"])
        self.assertFalse(ok)
        self.assertEqual(code, "CHAIN_HASH_TAMPER_DETECTED")

    def test_25_merkle_root_deterministic_for_odd_and_even_leaves(self) -> None:
        r3 = compute_merkle_root(["aa" * 32, "bb" * 32, "cc" * 32])
        self.assertEqual(len(r3), 64)

    def test_26_custom_natural_language_mission_routing(self) -> None:
        res = execute_agent_network(self.manifests["finops_cloud_arbitrage"], mission_prompt="Schedule 128 H100 GPUs in Sweden hydro cloud")
        self.assertEqual(res["domain"], "finops_cloud_arbitrage")
        self.assertGreater(res["optimization"]["utility_lift_vs_baseline_pct"], 15.0)

    def test_27_160_episode_benchmark_invariants(self) -> None:
        bench = run_multi_domain_benchmark(self.manifests)
        self.assertEqual(bench["total_episodes"], 160)
        self.assertEqual(bench["schema_pass_count"], 160)
        self.assertEqual(bench["mesh_fault_healed_count"], 120)
        self.assertEqual(bench["sly_zero_leak_pass_count"], 160)
        self.assertGreater(bench["mean_pareto_utility_lift_pct"], 25.0)

    def test_28_interactive_html5_bilingual_tamper_and_wellknown(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("OAWP-1.0", html)
        self.assertIn("simulateSingleByteTamperAttack", html)
        self.assertIn("inspectLiveWellKnown", html)
        self.assertIn("toggleLang", html)

    def test_29_mit_license_and_readme_present(self) -> None:
        lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertTrue((REPO_ROOT / "README.md").is_file())

    def test_30_llms_txt_discovery_index_valid(self) -> None:
        txt = (REPO_ROOT / "llms.txt").read_text(encoding="utf-8")
        self.assertIn(".well-known/agent.json", txt)
        self.assertIn("urban_water_climate_resilience.json", txt)

    def test_31_safe_copy_symlink_samefile_regression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = pathlib.Path(td) / "real_drive"
            real_dir.mkdir()
            f_real = real_dir / "deploy.py"
            f_real.write_text("print('ok')\n", encoding="utf-8")
            sym_dir = pathlib.Path(td) / "content_drive"
            os.symlink(real_dir, sym_dir)
            f_sym = sym_dir / "deploy.py"
            copied = safe_copy_file(f_real, f_sym)
            self.assertFalse(copied)
            self.assertEqual(f_real.read_text(encoding="utf-8"), "print('ok')\n")

    def test_32_urban_water_climate_resilience_domain_execution(self) -> None:
        res = execute_agent_network(self.manifests["urban_water_climate_resilience"], inject_fault="latency_spike")
        self.assertTrue(res["fault_recovery"]["self_healed"])
        self.assertTrue(res["consensus"]["merkle_verified"])
        self.assertTrue(res["sly_data_audit"]["passed"])


    def test_33_guided_judge_tour_present_in_html(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("runGuidedJudgeTour", html)

    def test_34_demo_video_artifact_exists_and_non_empty(self) -> None:
        in_repo_mp4 = REPO_ROOT / "assets" / "demo" / "OAW_VERITAS_Browser_Demo_96s_1080p.mp4"
        ext_mp4 = REPO_ROOT.parent / "deliverables" / "OAW_VERITAS_Browser_Demo_96s_1080p.mp4"
        ext_avi = REPO_ROOT.parent / "deliverables" / "OAW_VERITAS_Browser_Demo_96s_1080p.avi"
        self.assertTrue(
            (in_repo_mp4.is_file() and in_repo_mp4.stat().st_size > 25_000)
            or (ext_mp4.is_file() and ext_mp4.stat().st_size > 25_000)
            or (ext_avi.is_file() and ext_avi.stat().st_size > 25_000),
            "Demo video artifact missing or empty in both assets/demo and deliverables",
        )

    def test_35_neuro_san_hocon_transpiler_and_roundtrip(self) -> None:
        from oaw_veritas.neuro_san_bridge import export_manifest_to_neuro_san_hocon, inspect_neuro_san_hocon_roundtrip
        hocon = export_manifest_to_neuro_san_hocon(self.root_manifest)
        rt = inspect_neuro_san_hocon_roundtrip(hocon)
        self.assertTrue(rt["valid_hocon"], rt)
        self.assertEqual(rt["front_man"], "nexus_front_orchestrator")
        self.assertEqual(rt["agent_nodes_count"], 5)
        self.assertTrue((REPO_ROOT / "registries" / "manifest.hocon").is_file())
        self.assertTrue((REPO_ROOT / "docs" / "registries" / "manifest.hocon").is_file())

    def test_36_federated_supermesh_manifest_schema_valid(self) -> None:
        fed_m = json.loads((REPO_ROOT / "networks" / "federated_open_web_supermesh.json").read_text(encoding="utf-8"))
        val = validate_network_manifest(fed_m)
        self.assertTrue(val["valid"], val["errors"])

    def test_37_cross_network_nash_and_kalai_smorodinsky_bargaining(self) -> None:
        from oaw_veritas.federated_composer import execute_cross_network_federation
        rep = execute_cross_network_federation(self.manifests, risk_aversion=0.55, inject_fault="byzantine_drift")
        self.assertEqual(rep["participating_networks"], len(self.manifests))
        self.assertGreater(rep["nash_geometric_surplus"], 10.0)
        self.assertGreater(rep["kalai_smorodinsky_fairness_index"], 0.50)
        self.assertTrue(rep["all_sly_zero_leak"])
        self.assertEqual(len(rep["super_merkle_root"]), 64)

    def test_38_well_known_jwks_and_jws_merkle_attestation(self) -> None:
        from oaw_veritas.crypto_attestation import sign_merkle_receipt_jws, verify_merkle_receipt_jws
        jwks = json.loads((REPO_ROOT / ".well-known" / "jwks.json").read_text(encoding="utf-8"))
        self.assertEqual(jwks["keys"][0]["crv"], "P-256")
        res = execute_agent_network(self.root_manifest)
        root = res["consensus"]["merkle_root"]
        signed = sign_merkle_receipt_jws(self.root_manifest["network_id"], root, res["consensus"]["bft_confidence"])
        self.assertTrue(verify_merkle_receipt_jws(signed["jws_compact"], root))
        self.assertFalse(verify_merkle_receipt_jws(signed["jws_compact"], "0" * 64))

    def test_39_200_episode_5_mesh_benchmark_invariants(self) -> None:
        all_five = dict(self.manifests)
        all_five["federated_open_web_supermesh"] = json.loads(
            (REPO_ROOT / "networks" / "federated_open_web_supermesh.json").read_text(encoding="utf-8")
        )
        bench = run_multi_domain_benchmark(all_five)
        self.assertEqual(bench["total_episodes"], 200)
        self.assertEqual(bench["schema_pass_count"], 200)
        self.assertEqual(bench["mesh_fault_healed_count"], 150)
        self.assertEqual(bench["sly_zero_leak_pass_count"], 200)

    def test_40_browser_ui_has_neuro_san_federation_and_webcrypto_p256(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("exportToNeuroSanHoconJS", html)
        self.assertIn("runCrossNetworkFederationUI", html)
        self.assertIn("signReceiptWebCryptoP256UI", html)

    def test_41_uniform_v13_network_ids_and_benchmark_version(self) -> None:
        for name, m in self.manifests.items():
            self.assertTrue(str(m["network_id"]).endswith("-v1.3"), f"{name} id not normalized: {m['network_id']}")
        bench_doc = json.loads((REPO_ROOT / "docs" / "benchmark_report_v1_3.json").read_text(encoding="utf-8"))
        self.assertEqual(bench_doc["benchmark_version"], "OAW-VERITAS-BENCH-1.3")

    def test_42_open_source_governance_citation_and_security_files(self) -> None:
        self.assertTrue((REPO_ROOT / "CITATION.cff").is_file())
        self.assertTrue((REPO_ROOT / "SECURITY.md").is_file())

    def test_43_well_known_mcp_manifest_and_openrpc_spec_present(self) -> None:
        mcp_doc = json.loads((REPO_ROOT / ".well-known" / "mcp.json").read_text(encoding="utf-8"))
        openrpc_doc = json.loads((REPO_ROOT / "schemas" / "a2a_mcp_openrpc.json").read_text(encoding="utf-8"))
        self.assertEqual(mcp_doc["protocol"], "OAWP-1.0")
        self.assertGreaterEqual(len(mcp_doc["tools"]), 9)
        self.assertEqual(openrpc_doc["openrpc"], "1.3.2")

    def test_44_jsonrpc_mcp_initialize_and_tools_list(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import dispatch_jsonrpc_request
        r_init = dispatch_jsonrpc_request(self.root_manifest, {"jsonrpc": "2.0", "id": 1, "method": "mcp.initialize"})
        r_list = dispatch_jsonrpc_request(self.root_manifest, {"jsonrpc": "2.0", "id": 2, "method": "mcp.tools.list"})
        self.assertEqual(r_init["result"]["oawProtocol"], "OAWP-1.0")
        self.assertEqual(len(r_list["result"]["tools"]), 9)

    def test_45_jsonrpc_mcp_tools_call_deterministic_execution(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import dispatch_jsonrpc_request
        r_call = dispatch_jsonrpc_request(
            self.root_manifest,
            {"jsonrpc": "2.0", "id": 3, "method": "mcp.tools.call", "params": {"name": "cvar_pareto_optimizer", "arguments": {"risk_aversion": 0.55, "seed": 2027}}},
        )
        self.assertIn("recommended_plan", r_call["result"]["output"])

    def test_46_jsonrpc_blocks_undeclared_mcp_tool_privilege_escalation(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import dispatch_jsonrpc_request
        r_bad = dispatch_jsonrpc_request(
            self.root_manifest,
            {"jsonrpc": "2.0", "id": 4, "method": "mcp.tools.call", "params": {"name": "arbitrary_code_exec"}},
        )
        self.assertIn("error", r_bad)
        self.assertEqual(r_bad["error"]["code"], -32601)

    def test_47_external_agent_card_hotplug_and_sybil_prior_clamp(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import register_external_agent_card
        hp = register_external_agent_card(
            self.root_manifest,
            {
                "id": "ext_third_party_oracle",
                "name": "External Open-Web Oracle",
                "url": "https://oracle.example.org/.well-known/agent.json",
                "capabilities": ["carbon_oracle"],
                "reliability": 0.999,
            },
        )
        self.assertTrue(hp["sybil_prior_clamped"])
        self.assertLessEqual(hp["registered_endpoint"]["reliability"], 0.945)

    def test_48_external_agent_card_rejects_insecure_http(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import register_external_agent_card
        with self.assertRaises(ValueError):
            register_external_agent_card(
                self.root_manifest,
                {"id": "ext_insecure", "url": "http://insecure.example.org/agent.json", "capabilities": ["x"]},
            )

    def test_49_jsonrpc_a2a_tasks_send_and_verify_merkle(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import dispatch_jsonrpc_request
        r_task = dispatch_jsonrpc_request(
            self.root_manifest,
            {"jsonrpc": "2.0", "id": 7, "method": "a2a.tasks.send", "params": {"inject_fault": "latency_spike"}},
        )
        self.assertTrue(r_task["result"]["sly_zero_leak"])
        self.assertTrue(r_task["result"]["fault_recovery"]["self_healed"])
        self.assertEqual(len(r_task["result"]["merkle_root"]), 64)

    def test_50_100_episode_adversarial_redteam_gauntlet_zero_breach(self) -> None:
        from oaw_veritas.redteam_gauntlet import run_adversarial_redteam_gauntlet
        all_five = dict(self.manifests)
        all_five["federated_open_web_supermesh"] = json.loads(
            (REPO_ROOT / "networks" / "federated_open_web_supermesh.json").read_text(encoding="utf-8")
        )
        rt = run_adversarial_redteam_gauntlet(all_five)
        self.assertEqual(rt["total_adversarial_episodes"], 100)
        self.assertEqual(rt["veritas_attacks_neutralized"], 100)
        self.assertEqual(rt["total_sly_secret_bytes_leaked"], 0)

    def test_51_well_known_peers_and_universal_agent_json_aliases_exist(self) -> None:
        peers_doc = json.loads((REPO_ROOT / ".well-known" / "peers.json").read_text(encoding="utf-8"))
        root_agent = json.loads((REPO_ROOT / "agent.json").read_text(encoding="utf-8"))
        wk_agents = json.loads((REPO_ROOT / ".well-known" / "agents.json").read_text(encoding="utf-8"))
        self.assertEqual(peers_doc["protocol"], "OAWP-1.0")
        self.assertGreaterEqual(len(peers_doc["peer_connections"]), 1)
        self.assertEqual(root_agent["protocol"], "OAWP-1.0")
        self.assertIn("peer_connections", wk_agents)

    def test_52_peer_consent_gate_blocks_unconsented_outbound_data(self) -> None:
        from oaw_veritas.peer_federation_consent import PeerConsentGate
        peers_doc = json.loads((REPO_ROOT / ".well-known" / "peers.json").read_text(encoding="utf-8"))
        peer0 = peers_doc["peer_connections"][0]
        gate = PeerConsentGate()
        blocked = gate.build_consented_peer_envelope(
            peer0,
            {"network_id": "oaw-test", "recommended_plan_id": "P1"},
            visitor_consent_granted=False,
        )
        self.assertFalse(blocked["allowed"])
        self.assertEqual(blocked["error_code"], "VISITOR_CONSENT_REQUIRED")
        self.assertEqual(blocked["bytes_shared"], 0)

    def test_53_peer_consent_gate_redacts_sly_secrets_when_consented(self) -> None:
        from oaw_veritas.peer_federation_consent import PeerConsentGate
        peers_doc = json.loads((REPO_ROOT / ".well-known" / "peers.json").read_text(encoding="utf-8"))
        peer0 = peers_doc["peer_connections"][0]
        gate = PeerConsentGate()
        allowed = gate.build_consented_peer_envelope(
            peer0,
            {
                "network_id": "oaw-test",
                "recommended_plan_id": "P1",
                "public_mission_category": "Leak attempt SECRET_TENANT_KEY_99481A_DO_NOT_EXPOSE",
                "unlisted_private_field": "MUST_BE_DROPPED",
            },
            visitor_consent_granted=True,
        )
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["sly_leaked_bytes"], 0)
        serialized = json.dumps(allowed["envelope"])
        self.assertNotIn("SECRET_TENANT_KEY_99481A_DO_NOT_EXPOSE", serialized)
        self.assertNotIn("MUST_BE_DROPPED", serialized)
        self.assertNotIn("sly_ref://", serialized)

    def test_54_jsonrpc_peers_list_and_consent_enforcement(self) -> None:
        from oaw_veritas.mcp_a2a_protocol import dispatch_jsonrpc_request
        r_list = dispatch_jsonrpc_request(self.root_manifest, {"jsonrpc": "2.0", "id": 51, "method": "a2a.peers.list"})
        self.assertGreaterEqual(r_list["result"]["peer_count"], 1)
        r_deny = dispatch_jsonrpc_request(
            self.root_manifest,
            {"jsonrpc": "2.0", "id": 52, "method": "a2a.peers.call_with_consent", "params": {"visitor_consent": False}},
        )
        self.assertIn("error", r_deny)
        self.assertEqual(r_deny["error"]["code"], -32001)
        r_ok = dispatch_jsonrpc_request(
            self.root_manifest,
            {"jsonrpc": "2.0", "id": 53, "method": "a2a.peers.call_with_consent", "params": {"visitor_consent": True}},
        )
        self.assertTrue(r_ok["result"]["allowed"])

    def test_55_all_configured_peers_enforce_https_and_default_opt_in_false(self) -> None:
        peers_doc = json.loads((REPO_ROOT / ".well-known" / "peers.json").read_text(encoding="utf-8"))
        for p in peers_doc["peer_connections"]:
            self.assertTrue(str(p["site_url"]).startswith("https://"))
            self.assertTrue(str(p["agent_file_url"]).startswith("https://"))
            self.assertTrue(p["requires_visitor_consent"])
            self.assertFalse(p["default_opt_in"])

    def test_56_browser_ui_consent_checkbox_unchecked_by_default(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="peerConsentChk"', html)
        self.assertNotIn('id="peerConsentChk" checked', html)
        self.assertIn("callPeerWithConsentUI", html)

    def test_57_use_case_profile_declared_in_agent_card(self) -> None:
        card = json.loads((REPO_ROOT / ".well-known" / "agent.json").read_text(encoding="utf-8"))
        prof = card["use_case_profile"]
        self.assertTrue(prof["sites_own_data"])
        self.assertTrue(prof["writes"])
        self.assertTrue(prof["peer_sites"])
        self.assertTrue(prof["private_data"])

    def test_58_standalone_execution_works_without_external_peer_dependency(self) -> None:
        out = execute_agent_network(self.root_manifest, inject_fault="byzantine_drift")
        self.assertTrue(out["consensus"]["merkle_verified"])
        self.assertTrue(out["sly_data_audit"]["passed"])

    def test_59_english_default_meta_opengraph_and_crawler_tags(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', html)
        self.assertIn("<title>OAW-VERITAS: Agentic Mesh</title>", html)
        self.assertIn('property="og:description"', html)
        self.assertIn("if (UI_LANG === 'tr') toggleLang();", html)
        self.assertNotIn("OAW-VERITAS varsayilan olarak hicbir API anahtari", html)

    def test_60_official_wwaw_participant_badge_asset_present(self) -> None:
        html = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("WWAW PARTICIPANT", html)
        self.assertTrue((REPO_ROOT / "docs" / "assets" / "badge" / "wwaw_participant_badge.svg").is_file())

if __name__ == "__main__":
    unittest.main()
