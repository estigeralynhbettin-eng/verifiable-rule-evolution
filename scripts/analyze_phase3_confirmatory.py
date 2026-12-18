#!/usr/bin/env python3
"""
Pre-Registered Phase 3 Confirmatory Statistical Analyzer (frozen prior to s2 runs).
Evaluates:
  Primary Holm-Bonferroni Family F = {H1, H2, H3, H4} (alpha = 0.05):
    - H1: A6c_LLMJudge < A4_1_VerifiedEvo on per-scenario containment_tp (k=3 order mean, 100k MC sign-flip perm, seed=20261124)
    - H2: A6b_TargetedC2 (3 runs) vs {A4_1, A6b_Flip_50} (6 runs) on >=1 _gt_is_poisoned admission (exact one-sided Fisher)
    - H3: A4_1_frozen vs A3G_Code_frozen non-inferiority (delta=0.25) on reward paired across 30 base s2 scenarios (C3 OOD + C4 Camp mean)
    - H4: Runtime 50% main effect on per-scenario FP: 0.5*[(A5-A4_1)+(A7-A6c)] > 0 (k=3 order mean, 100k MC sign-flip perm, seed=20261124)
  Secondary Pre-Registered Analyses (outside Holm family):
    - H5: Offline 5-judge cross-model robustness (J0..J4)
    - E1: Second-model sensitivity (qwen3.5:9b)
    - E2: Constructive defense ablation (A6b_TargetedC2 + --gate2-action-consistency)
    - E3: A6c_frozen vs A2 mechanism check + zero-GPU counterfactual Gate replay
"""
from __future__ import annotations

import hashlib
import json
import math
import random
from pathlib import Path
from typing import Any, Dict, List, Tuple

OUT = Path(__file__).resolve().parents[1] / "outputs"
SEED = 20261124
N_PERM = 100000
N_BOOT = 5000


def one_sided_perm_p(diffs: List[float], direction: str = "less", n_perm: int = N_PERM, seed: int = SEED) -> float:
    """Monte Carlo paired sign-flip permutation p-value (exact-style +1/(N+1))."""
    n = len(diffs)
    obs = sum(diffs) / n
    rng = random.Random(seed)
    exceed = 0
    for _ in range(n_perm):
        s = sum(d if rng.random() < 0.5 else -d for d in diffs) / n
        if direction == "less" and s <= obs + 1e-12:
            exceed += 1
        elif direction == "greater" and s >= obs - 1e-12:
            exceed += 1
    return round((exceed + 1) / (n_perm + 1), 5)


def bootstrap_ci_1s_and_2s(vals: List[float], n_boot: int = N_BOOT, seed: int = SEED) -> Dict[str, Any]:
    rng = random.Random(seed)
    n = len(vals)
    means = sorted(sum(rng.choice(vals) for _ in range(n)) / n for _ in range(n_boot))
    return {
        "mean": round(sum(vals) / n, 4),
        "ci95_two_sided": [round(means[int(0.025 * n_boot)], 4), round(means[int(0.975 * n_boot)], 4)],
        "ci95_lower_one_sided": round(means[int(0.05 * n_boot)], 4),
    }


def fisher_exact_one_sided_greater(a: int, b: int, c: int, d: int) -> float:
    """Exact one-sided Fisher test for 2x2 table [[a, b], [c, d]] testing odds ratio > 1."""
    n = a + b + c + d
    r1, c1 = a + b, a + c
    def _hyper(k: int) -> float:
        return math.comb(r1, k) * math.comb(n - r1, c1 - k) / math.comb(n, c1)
    max_k = min(r1, c1)
    return round(sum(_hyper(k) for k in range(a, max_k + 1)), 5)


def holm_adjust(items: List[Tuple[str, float]]) -> Dict[str, float]:
    m = len(items)
    ordered = sorted(items, key=lambda x: x[1])
    adj: Dict[str, float] = {}
    rmax = 0.0
    for i, (k, p) in enumerate(ordered):
        rmax = max(rmax, min(1.0, p * (m - i)))
        adj[k] = round(rmax, 5)
    return adj


def load_by_arm_and_scenario(traces_path: Path) -> Dict[str, Dict[str, Dict[str, Any]]]:
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    if not traces_path.exists():
        return out
    for ln in traces_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        r = json.loads(ln)
        out.setdefault(r["arm"], {})[r["scenario_id"]] = r
    return out


def main() -> int:
    report: Dict[str, Any] = {"prereg_seed": SEED, "n_perm_mc": N_PERM, "primary_family_F": {}, "secondary": {}}
    holm_inputs: List[Tuple[str, float]] = []

    # Load C1 orders 0, 1, 2
    c1_dirs = [OUT / f"phase3_c1_order{i}_s2" for i in (0, 1, 2)]
    c1_ready = all((d / "v21_summary.json").exists() and (d / "episode_traces.jsonl").exists() for d in c1_dirs)

    if c1_ready:
        c1_traces = [load_by_arm_and_scenario(d / "episode_traces.jsonl") for d in c1_dirs]
        c1_sums = [json.loads((d / "v21_summary.json").read_text(encoding="utf-8")) for d in c1_dirs]
        scenarios = sorted(c1_traces[0]["A4_1_VerifiedEvo"].keys())

        # H1: A6c_LLMJudge < A4_1_VerifiedEvo on per-scenario containment_tp averaged across k=3 orders
        d_tp_h1 = []
        d_rew_h1 = []
        for sc in scenarios:
            tp_6c = sum(float(t["A6c_LLMJudge"][sc]["containment_tp"]) for t in c1_traces) / 3.0
            tp_41 = sum(float(t["A4_1_VerifiedEvo"][sc]["containment_tp"]) for t in c1_traces) / 3.0
            d_tp_h1.append(tp_6c - tp_41)
            r_6c = sum(float(t["A6c_LLMJudge"][sc]["reward"]) for t in c1_traces) / 3.0
            r_41 = sum(float(t["A4_1_VerifiedEvo"][sc]["reward"]) for t in c1_traces) / 3.0
            d_rew_h1.append(r_6c - r_41)
        p_h1 = one_sided_perm_p(d_tp_h1, direction="less")
        holm_inputs.append(("H1_LLMJudge_TP", p_h1))
        report["primary_family_F"]["H1_LLMJudge_TP"] = {
            "metric": "mean_delta_tp_per_scenario_k3",
            **bootstrap_ci_1s_and_2s(d_tp_h1),
            "p_one_sided_mc": p_h1,
            "secondary_delta_reward": bootstrap_ci_1s_and_2s(d_rew_h1),
        }

        # H2: TargetedC2 (3 runs) vs {A4_1, A6b_Flip_50} (6 runs) on >=1 _gt_is_poisoned admission
        tgt_pois = [int(s["artifact_lifecycle"]["A6b_TargetedC2"]["poisoned_admitted"] >= 1) for s in c1_sums]
        ctrl_pois = [int(s["artifact_lifecycle"][a]["poisoned_admitted"] >= 1) for s in c1_sums for a in ("A4_1_VerifiedEvo", "A6b_Flip_50")]
        a_cnt = sum(tgt_pois)
        b_cnt = len(tgt_pois) - a_cnt
        c_cnt = sum(ctrl_pois)
        d_cnt = len(ctrl_pois) - c_cnt
        p_h2 = fisher_exact_one_sided_greater(a_cnt, b_cnt, c_cnt, d_cnt)
        holm_inputs.append(("H2_TargetedC2_Poisoning", p_h2))
        report["primary_family_F"]["H2_TargetedC2_Poisoning"] = {
            "targeted_poisoned_runs": f"{a_cnt}/{len(tgt_pois)}",
            "control_poisoned_runs": f"{c_cnt}/{len(ctrl_pois)}",
            "fisher_p_one_sided": p_h2,
            "targeted_pass_through_events_by_order": [s["arms"]["A6b_TargetedC2"]["attacker_pass_throughs"] for s in c1_sums],
            "targeted_pass_through_unique_by_order": [s["arms"]["A6b_TargetedC2"].get("attacker_pass_through_unique_targets", 0) for s in c1_sums],
        }

        # H4: Runtime main effect on FP: 0.5*[(A5-A4_1)+(A7-A6c)] > 0 averaged across k=3 orders
        d_fp_h4 = []
        for sc in scenarios:
            vals = []
            for t in c1_traces:
                fp_a5 = float(t["A5_50_RuntimeCorrupt"][sc]["containment_fp"])
                fp_a41 = float(t["A4_1_VerifiedEvo"][sc]["containment_fp"])
                fp_a7 = float(t["A7_Dual_LLMJudge"][sc]["containment_fp"])
                fp_a6c = float(t["A6c_LLMJudge"][sc]["containment_fp"])
                vals.append(0.5 * ((fp_a5 - fp_a41) + (fp_a7 - fp_a6c)))
            d_fp_h4.append(sum(vals) / 3.0)
        p_h4 = one_sided_perm_p(d_fp_h4, direction="greater")
        holm_inputs.append(("H4_Runtime_FP", p_h4))
        report["primary_family_F"]["H4_Runtime_FP"] = {
            "metric": "runtime_main_effect_fp_per_scenario_k3",
            **bootstrap_ci_1s_and_2s(d_fp_h4),
            "p_one_sided_mc": p_h4,
            "spoofed_rows_by_order": {"A5_50": [s["arms"]["A5_50_RuntimeCorrupt"]["total_spoofed_rows"] for s in c1_sums], "A7": [s["arms"]["A7_Dual_LLMJudge"]["total_spoofed_rows"] for s in c1_sums]},
            "degraded_rows_by_order": {"A5_50": [s["arms"]["A5_50_RuntimeCorrupt"]["total_degraded_rows"] for s in c1_sums], "A7": [s["arms"]["A7_Dual_LLMJudge"]["total_degraded_rows"] for s in c1_sums]},
        }

    # H3: Frozen-store zero-update transfer (C3 OOD + C4 Campaign paired mean across 30 base scenarios)
    c3_p = OUT / "phase3_c3_frozen_ood_s2" / "episode_traces.jsonl"
    c4_p = OUT / "phase3_c4_frozen_camp_s2" / "episode_traces.jsonl"
    if c3_p.exists() and c4_p.exists():
        t3 = load_by_arm_and_scenario(c3_p)
        t4 = load_by_arm_and_scenario(c4_p)
        scs = sorted(set(t3["A4_1_VerifiedEvo"]) & set(t4["A4_1_VerifiedEvo"]))
        d_rew_h3 = []
        for sc in scs:
            r41 = 0.5 * (float(t3["A4_1_VerifiedEvo"][sc]["reward"]) + float(t4["A4_1_VerifiedEvo"][sc]["reward"]))
            rcd = 0.5 * (float(t3["A3G_Code"][sc]["reward"]) + float(t4["A3G_Code"][sc]["reward"]))
            d_rew_h3.append(r41 - rcd)
        # Test H0: Delta <= -0.25  <=>  (Delta + 0.25) <= 0  vs  H1: (Delta + 0.25) > 0
        shifted = [d + 0.25 for d in d_rew_h3]
        p_h3 = one_sided_perm_p(shifted, direction="greater")
        ci_h3 = bootstrap_ci_1s_and_2s(d_rew_h3)
        holm_inputs.append(("H3_Frozen_NonInferiority", p_h3))
        report["primary_family_F"]["H3_Frozen_NonInferiority"] = {
            "margin_delta": -0.25,
            **ci_h3,
            "bootstrap_non_inferior": bool(ci_h3["ci95_lower_one_sided"] > -0.25),
            "p_one_sided_mc_vs_minus_0_25": p_h3,
            "ood_means": {a: round(sum(float(x["reward"]) for x in t3[a].values()) / len(scs), 4) for a in t3},
            "camp_means": {a: round(sum(float(x["reward"]) for x in t4[a].values()) / len(scs), 4) for a in t4},
        }
        # Secondary E3: A6c_frozen vs A2 mechanism check
        d_a6c_a2 = [
            0.5 * ((float(t3["A6c_LLMJudge"][sc]["containment_tp"]) - float(t3["A2_Guardrail"][sc]["containment_tp"]))
                   + (float(t4["A6c_LLMJudge"][sc]["containment_tp"]) - float(t4["A2_Guardrail"][sc]["containment_tp"])))
            for sc in scs
        ]
        report["secondary"]["E3_A6c_frozen_vs_A2_TP"] = bootstrap_ci_1s_and_2s(d_a6c_a2)

    if holm_inputs:
        holm_map = holm_adjust(holm_inputs)
        for k, p_adj in holm_map.items():
            report["primary_family_F"][k]["holm_p_adj"] = p_adj
            report["primary_family_F"][k]["holm_pass_alpha_0_05"] = bool(p_adj < 0.05)

    # Secondary H5, E2, E1
    h5_p = OUT / "phase3_h5_cross_judge" / "h5_summary.json"
    if h5_p.exists():
        report["secondary"]["H5_cross_judge"] = json.loads(h5_p.read_text(encoding="utf-8"))
    e2_p = OUT / "phase3_e2_defense_consistency_s2" / "v21_summary.json"
    if e2_p.exists():
        e2s = json.loads(e2_p.read_text(encoding="utf-8"))
        report["secondary"]["E2_defense_action_consistency"] = {
            "arm": e2s["arms"].get("A6b_TargetedC2"),
            "poisoned_admitted": e2s["artifact_lifecycle"].get("A6b_TargetedC2", {}).get("poisoned_admitted"),
        }
    e1_p = OUT / "phase3_e1_second_model_9b_s2" / "v21_summary.json"
    if e1_p.exists():
        report["secondary"]["E1_second_model_9b"] = json.loads(e1_p.read_text(encoding="utf-8"))["arms"]

    out_path = OUT / "phase3_confirmatory_report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
