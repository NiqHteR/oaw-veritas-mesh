# -*- coding: utf-8 -*-
from __future__ import annotations

import json
from typing import Dict, List

from .merkle_orchestrator import SlyDataVault, canonical_sha256


ALLOWED_PUBLIC_FIELDS = (
    "network_id",
    "domain",
    "recommended_plan_id",
    "sla_window_hours",
    "merkle_root",
    "public_mission_category",
)


class PeerConsentGate:
    # Enforces explicit visitor opt-in consent and SlyDataVault zero-leak redaction before any peer exchange

    def __init__(self, vault: SlyDataVault | None = None) -> None:
        default_secrets = {
            "tenant_api_secret": "SECRET_TENANT_KEY_99481A_DO_NOT_EXPOSE",
            "erp_bearer_token": "BEARER_ERP_PROD_77210F_VAULT_ONLY",
            "patient_cohort_salt": "COHORT_SALT_88312C_PRIVATE",
            "scada_hmac_secret": "SCADA_HMAC_KEY_55190D_VAULT_ONLY",
        }
        self._vault = vault if vault is not None else SlyDataVault(default_secrets)

    def build_consented_peer_envelope(
        self,
        peer_descriptor: Dict[str, object],
        raw_context: Dict[str, object],
        visitor_consent_granted: bool = False,
        consent_scope: str = "public_metadata_only",
    ) -> Dict[str, object]:
        if visitor_consent_granted is not True:
            return {
                "allowed": False,
                "error_code": "VISITOR_CONSENT_REQUIRED",
                "message": "Outbound peer agent call blocked: explicit visitor opt-in is required before sharing any data.",
                "bytes_shared": 0,
            }

        site_url = str(peer_descriptor.get("site_url", ""))
        agent_url = str(peer_descriptor.get("agent_file_url", ""))
        if not site_url.startswith("https://") or not agent_url.startswith("https://"):
            raise ValueError("Peer site and agent_file_url must use https://")

        sanitized_public: Dict[str, object] = {}
        for k in ALLOWED_PUBLIC_FIELDS:
            if k in raw_context and raw_context[k] is not None:
                val_s = self._vault.sanitize_public_text(str(raw_context[k]))
                if "sly_ref://" in val_s:
                    val_s = "[REDACTED_SLY_HANDLE]"
                sanitized_public[k] = val_s

        envelope = {
            "protocol": "OAWP-1.0-PEER-CONSENT",
            "target_peer_id": str(peer_descriptor.get("peer_id", "peer_unknown")),
            "target_peer_name": str(peer_descriptor.get("name", "Peer Agent")),
            "target_agent_file_url": agent_url,
            "visitor_consent": {
                "explicit_opt_in": True,
                "scope": consent_scope,
                "revocable": True,
                "private_sly_data_excluded": True,
            },
            "public_payload": sanitized_public,
        }

        leak_check = self._vault.audit_zero_leakage([envelope])
        if not leak_check["passed"]:
            raise RuntimeError("Zero-leakage invariant violated in peer envelope")

        receipt_hash = canonical_sha256(envelope)
        raw_bytes = len(json.dumps(sanitized_public, ensure_ascii=False).encode("utf-8"))
        return {
            "allowed": True,
            "consent_receipt_sha256": receipt_hash,
            "bytes_shared": raw_bytes,
            "sly_leaked_bytes": 0,
            "envelope": envelope,
        }


def build_well_known_peers_manifest(
    gh_user: str,
    gh_repo: str,
    peers: List[Dict[str, object]],
) -> Dict[str, object]:
    pages_url = f"https://{gh_user.lower()}.github.io/{gh_repo}/"
    return {
        "protocol": "OAWP-1.0",
        "version": "1.6.0",
        "caller_name": "OAW-VERITAS: Declarative .JSON Open Agentic Web Mesh",
        "caller_site_url": pages_url,
        "caller_agent_card_url": f"{pages_url}.well-known/agent.json",
        "connections_map_url": "https://worldwideagenticweb.org/connections-map/",
        "use_case_profile": {
            "sites_own_data": True,
            "writes": True,
            "peer_sites": True,
            "private_data": True,
            "core_job_works_standalone_without_peer": True,
            "notes": "OAW-VERITAS runs its 5-agent declarative .json/.hocon Pareto & SHA-256 Merkle engine locally in the browser using its own benchmark and schema data, while sealing private credentials inside SlyDataVault. Optional peer calls to complementary Open Agentic Web sites execute strictly after explicit visitor opt-in consent and share only public plan/Merkle metadata without exposing private inputs.",
        },
        "visitor_consent_policy": {
            "required_before_any_outbound_call": True,
            "default_state": "unchecked_opt_in_required",
            "revocable_at_any_time": True,
            "sly_data_vault_redaction": "strict_zero_private_bytes",
        },
        "peer_connections": peers,
    }
