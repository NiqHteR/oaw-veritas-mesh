# -*- coding: utf-8 -*-
from __future__ import annotations

import itertools
import math
import random
from typing import Dict, List, Tuple


def evaluate_plans_monte_carlo_cvar(
    candidate_plans: List[Dict[str, object]],
    risk_aversion: float = 0.55,
    cvar_alpha: float = 0.05,
    n_scenarios: int = 500,
    seed: int = 2027,
) -> Dict[str, object]:
    if not candidate_plans:
        raise ValueError("candidate_plans must be non-empty")

    evaluated: List[Dict[str, object]] = []
    tail_count = max(1, int(math.ceil(cvar_alpha * n_scenarios)))

    for p_idx, plan in enumerate(candidate_plans):
        rng = random.Random(seed + 101 * p_idx)
        base_c = float(plan["base_cost_k"])
        vol_c = float(plan["cost_vol_k"])
        lead_d = float(plan["lead_days"])
        carbon_t = float(plan["carbon_tons"])
        p_disrupt = float(plan["disruption_prob"])

        losses: List[float] = []
        for _ in range(n_scenarios):
            z = rng.gauss(0.0, 1.0)
            shock = (38.0 + 0.32 * base_c) if (rng.random() < p_disrupt) else 0.0
            scenario_cost = max(10.0, base_c + vol_c * z + shock)
            losses.append(scenario_cost)

        losses.sort()
        mean_cost = sum(losses) / len(losses)
        var_95 = losses[len(losses) - tail_count]
        tail_slice = losses[len(losses) - tail_count :]
        cvar_95 = sum(tail_slice) / len(tail_slice)

        composite_loss = (
            (1.0 - 0.5 * risk_aversion) * mean_cost
            + (0.65 * risk_aversion) * cvar_95
            + 0.42 * carbon_t
            + 1.35 * lead_d
        )

        evaluated.append(
            {
                "plan_id": str(plan["plan_id"]),
                "title": str(plan["title"]),
                "mean_cost_k": round(mean_cost, 3),
                "var95_cost_k": round(var_95, 3),
                "cvar95_cost_k": round(cvar_95, 3),
                "lead_days": round(lead_d, 2),
                "carbon_tons": round(carbon_t, 2),
                "disruption_prob": round(p_disrupt, 4),
                "composite_loss": round(composite_loss, 4),
            }
        )

    for a in evaluated:
        dominated = False
        for b in evaluated:
            if a["plan_id"] == b["plan_id"]:
                continue
            no_worse_all = (
                b["mean_cost_k"] <= a["mean_cost_k"]
                and b["cvar95_cost_k"] <= a["cvar95_cost_k"]
                and b["carbon_tons"] <= a["carbon_tons"]
                and b["lead_days"] <= a["lead_days"]
            )
            strictly_better_one = (
                b["mean_cost_k"] < a["mean_cost_k"]
                or b["cvar95_cost_k"] < a["cvar95_cost_k"]
                or b["carbon_tons"] < a["carbon_tons"]
                or b["lead_days"] < a["lead_days"]
            )
            if no_worse_all and strictly_better_one:
                dominated = True
                break
        a["pareto_optimal"] = not dominated

    evaluated.sort(key=lambda x: float(x["composite_loss"]))
    best = evaluated[0]
    baseline = max(evaluated, key=lambda x: float(x["composite_loss"]))
    utility_lift_pct = 100.0 * (float(baseline["composite_loss"]) - float(best["composite_loss"])) / max(float(baseline["composite_loss"]), 1e-6)

    best_loss = float(best["composite_loss"])
    conformal_margin = 4.5 + 18.0 * float(cvar_alpha)
    conformal_set = [p["plan_id"] for p in evaluated if (float(p["composite_loss"]) - best_loss) <= conformal_margin and p["pareto_optimal"]]
    if best["plan_id"] not in conformal_set:
        conformal_set.insert(0, best["plan_id"])

    for p in evaluated:
        p["in_conformal_set"] = p["plan_id"] in conformal_set

    return {
        "recommended_plan": best,
        "ranked_plans": evaluated,
        "pareto_frontier_ids": [p["plan_id"] for p in evaluated if p["pareto_optimal"]],
        "conformal_prediction_set": conformal_set,
        "conformal_alpha": round(cvar_alpha, 4),
        "utility_lift_vs_baseline_pct": round(utility_lift_pct, 2),
    }


def compute_exact_agent_shapley_values(agent_ids: List[str], total_surplus: float) -> Dict[str, object]:
    n = len(agent_ids)
    if n == 0:
        return {"shapley_values": {}, "total_surplus": 0.0, "efficiency_gap": 0.0}

    base_weights = {
        aid: (1.25 if idx == 0 else (1.35 if "solver" in aid else (1.15 if "auditor" in aid else 1.05)))
        for idx, aid in enumerate(agent_ids)
    }
    w_sum = sum(base_weights.values())

    def characteristic_v(coalition: Tuple[str, ...]) -> float:
        if not coalition:
            return 0.0
        s_set = set(coalition)
        raw_share = sum(base_weights[a] for a in s_set) / w_sum
        synergy = 0.0
        if any("orchestrator" in a for a in s_set) and any("solver" in a for a in s_set):
            synergy += 0.14
        if any("discovery" in a for a in s_set) and any("auditor" in a for a in s_set):
            synergy += 0.11
        if len(s_set) == n:
            return float(total_surplus)
        return float(total_surplus) * min(0.96, 0.72 * (raw_share ** 1.18) + synergy)

    fact = [math.factorial(k) for k in range(n + 1)]
    n_fact = fact[n]
    shapley: Dict[str, float] = {aid: 0.0 for aid in agent_ids}

    for aid in agent_ids:
        others = [x for x in agent_ids if x != aid]
        acc = 0.0
        for r in range(len(others) + 1):
            weight = (fact[r] * fact[n - r - 1]) / n_fact
            for subset in itertools.combinations(others, r):
                acc += weight * (characteristic_v(subset + (aid,)) - characteristic_v(subset))
        shapley[aid] = acc

    efficiency_gap = abs(sum(shapley.values()) - float(total_surplus))
    rounded = {k: round(v, 5) for k, v in shapley.items()}
    return {
        "shapley_values": rounded,
        "shapley_shares_pct": {k: round(100.0 * v / max(float(total_surplus), 1e-9), 2) for k, v in shapley.items()},
        "total_surplus": round(float(total_surplus), 5),
        "efficiency_gap": round(efficiency_gap, 10),
    }
