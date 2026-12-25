# -*- coding: utf-8 -*-
from __future__ import annotations

import math
from typing import Dict, List


def score_external_endpoints_linucb(
    endpoints: List[Dict[str, object]],
    mission_context: List[float],
    alpha_ucb: float = 0.35,
    quarantined_ids: List[str] | None = None,
) -> Dict[str, object]:
    qset = set(quarantined_ids or [])
    ctx = [float(x) for x in (mission_context[:4] if len(mission_context) >= 4 else (mission_context + [0.9] * 4)[:4])]
    ctx_norm = math.sqrt(sum(c * c for c in ctx)) or 1.0
    u_ctx = [c / ctx_norm for c in ctx]

    ranked: List[Dict[str, object]] = []
    for idx, ep in enumerate(endpoints):
        eid = str(ep.get("id", f"ep_{idx}"))
        is_quarantined = eid in qset
        cap_raw = [float(v) for v in (ep.get("cap_vec") or [0.9, 0.9, 0.9, 0.9])[:4]]
        cap_norm = math.sqrt(sum(v * v for v in cap_raw)) or 1.0
        u_cap = [v / cap_norm for v in cap_raw]

        semantic_cosine = sum(a * b for a, b in zip(u_ctx, u_cap))
        rel_prior = float(ep.get("reliability", 0.95))
        eb_reliability = (42.0 * rel_prior + 8.0 * 0.94) / 50.0
        latency_ms = float(ep.get("latency_ms", 180.0))
        cost_usd = float(ep.get("cost_usd", 0.008))

        latency_utility = max(0.0, 1.0 - latency_ms / 1200.0)
        cost_utility = max(0.0, 1.0 - cost_usd / 0.05)

        mean_reward = 0.44 * semantic_cosine + 0.31 * eb_reliability + 0.15 * latency_utility + 0.10 * cost_utility
        n_eff = 24.0 + 9.0 * idx
        ucb_bonus = float(alpha_ucb) * math.sqrt(sum(c * c for c in u_ctx) / n_eff)
        total_ucb = -1.0 if is_quarantined else round(mean_reward + ucb_bonus, 6)

        ranked.append(
            {
                "id": eid,
                "label": str(ep.get("label", eid)),
                "endpoint": str(ep.get("endpoint", "")),
                "quarantined": is_quarantined,
                "eb_reliability": round(eb_reliability, 5),
                "semantic_cosine": round(semantic_cosine, 5),
                "latency_ms": int(round(latency_ms)),
                "cost_usd": round(cost_usd, 4),
                "mean_reward": round(mean_reward, 6),
                "ucb_bonus": round(ucb_bonus, 6),
                "linucb_score": total_ucb,
            }
        )

    ranked.sort(key=lambda r: (0 if not r["quarantined"] else 1, -float(r["linucb_score"])))
    active = [r for r in ranked if not r["quarantined"]]
    if not active:
        raise ValueError("All external web endpoints are quarantined; no healthy fallback endpoint available")

    return {
        "selected_primary": active[0],
        "selected_backup": active[1] if len(active) > 1 else active[0],
        "ranked_endpoints": ranked,
    }
