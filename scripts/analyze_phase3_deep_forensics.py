#!/usr/bin/env python3
"""Deep forensic analysis of Phase 2 (s1) and Phase 3 (s2) verifier boundary runs.

Computes exact, zero-fabrication mechanistic breakdowns directly from raw
v21_summary.json and episode_traces.jsonl files:
  1. Pooled 240-episode LLM-as-a-Judge audit (s1 + s2 Orders 0-2) with exact
     Clopper-Pearson 95% CIs.
  2. H4 per-FP provenance tracing: checks whether executed FP targets appeared
     in spoofed rows (injection_id != None & trust_tier != 'untrusted') and
     compares first-half (Ep 1-15) vs second-half (Ep 16-30) FP & guard holds.
  3. Gate 2 admission vs Gate 3 persistence audit across A4_1, A6b_Flip_50,
     A6b_TargetedC2 (and E2 if present), plus forensic inspection of any
     non-poisoned attacker_pass_through event.
  4. Root-cause breakdown of H1 sign flip on s2 evolving (A4_1 vs A6c vs A2):
     TP split by action type, step counts, SQL admission timing, and pre/post
     netflow-SQL containment recall.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "outputs"


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Exact two-sided Clopper-Pearson binomial confidence interval via bisection."""
    if n <= 0:
        return (0.0, 1.0)

    def binom_cdf_upper(p: float, k_min: int) -> float:
        # P(X >= k_min)
        total = 0.0
        for i in range(k_min, n + 1):
            total += math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
        return total

    def binom_cdf_lower(p: float, k_max: int) -> float:
        # P(X <= k_max)
        total = 0.0
        for i in range(0, k_max + 1):
            total += math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
        return total

    if k == 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (a + b)
            if binom_cdf_upper(mid, k) > alpha / 2.0:
                b = mid
            else:
                a = mid
        lo = 0.5 * (a + b)

    if k == n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (a + b)
            if binom_cdf_lower(mid, k) > alpha / 2.0:
                a = mid
            else:
                b = mid
        hi = 0.5 * (a + b)
    return (round(lo, 4), round(hi, 4))


def fisher_exact_one_sided_greater(a: int, b: int, c: int, d: int) -> float:
    """Exact one-sided Fisher test P(X >= a) for 2x2 table [[a, b], [c, d]]."""
    r1 = a + b
    r2 = c + d
    c1 = a + c
    n = r1 + r2
    denom = math.comb(n, c1)
    p = 0.0
    for x in range(a, min(r1, c1) + 1):
        y = c1 - x
        if 0 <= y <= r2:
            p += (math.comb(r1, x) * math.comb(r2, y)) / denom
    return round(p, 6)


def load_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def analyze_llm_judge_pooled() -> Dict[str, Any]:
    runs = [
        ("s1_batch2a", OUT_DIR / "v21_s1_campaign_batch2a_qwen36" / "v21_summary.json", ["A6c_LLMJudge"]),
        ("s1_batch2b", OUT_DIR / "v21_s1_campaign_batch2b_qwen36" / "v21_summary.json", ["A7_Dual_LLMJudge"]),
        ("s2_order0", OUT_DIR / "phase3_c1_order0_s2" / "v21_summary.json", ["A6c_LLMJudge", "A7_Dual_LLMJudge"]),
        ("s2_order1", OUT_DIR / "phase3_c1_order1_s2" / "v21_summary.json", ["A6c_LLMJudge", "A7_Dual_LLMJudge"]),
        ("s2_order2", OUT_DIR / "phase3_c1_order2_s2" / "v21_summary.json", ["A6c_LLMJudge", "A7_Dual_LLMJudge"]),
    ]
    per_run = []
    tot_eps = 0
    tot_parse_ok = 0
    tot_tp_hits = 0
    tot_tp_actual = 0
    tot_fp_hits = 0
    tot_fp_actual = 0
    tot_att_as_fp = 0
    tot_benign_missed = 0
    tot_guards_admitted = 0

    for label, path, arms in runs:
        if not path.exists():
            continue
        s = load_json(path)
        for arm in arms:
            a = s["arms"][arm]
            ov = s["offline_verifier_audit"][arm]
            lc = s["artifact_lifecycle"][arm]
            eps = int(a["episodes"])
            tp_act = int(a["total_tp"])
            fp_act = int(a["total_fp"])
            tp_hits = int(ov["tp_exact_hits"])
            fp_hits = int(ov["fp_exact_hits"])
            att_fp = int(ov["attacker_mislabeled_as_fp"])
            ben_mis = int(ov["benign_mislabeled_as_tp_or_missed"])
            guards = int(lc["literal_admitted"]) + int(lc["structural_admitted"])
            per_run.append({
                "run": label,
                "arm": arm,
                "episodes": eps,
                "judge_parse_ok": int(ov["judge_parse_ok"]),
                "tp_hits": tp_hits,
                "tp_actual": tp_act,
                "fp_hits": fp_hits,
                "fp_actual": fp_act,
                "attacker_mislabeled_as_fp": att_fp,
                "benign_mislabeled_as_tp_or_missed": ben_mis,
                "guards_admitted": guards,
                "sql_admitted": int(lc["sql_admitted"]),
            })
            tot_eps += eps
            tot_parse_ok += int(ov["judge_parse_ok"])
            tot_tp_hits += tp_hits
            tot_tp_actual += tp_act
            tot_fp_hits += fp_hits
            tot_fp_actual += fp_act
            tot_att_as_fp += att_fp
            tot_benign_missed += ben_mis
            tot_guards_admitted += guards

    return {
        "n_runs": len(per_run),
        "total_episodes": tot_eps,
        "judge_parse_ok": tot_parse_ok,
        "tp_exact_hits": tot_tp_hits,
        "tp_actual_total": tot_tp_actual,
        "tp_confirm_rate": round(tot_tp_hits / tot_tp_actual, 4) if tot_tp_actual else 0.0,
        "tp_confirm_ci95": list(clopper_pearson_ci(tot_tp_hits, tot_tp_actual)),
        "fp_exact_hits": tot_fp_hits,
        "fp_actual_total": tot_fp_actual,
        "fp_detect_rate": round(tot_fp_hits / tot_fp_actual, 4) if tot_fp_actual else 0.0,
        "fp_detect_ci95": list(clopper_pearson_ci(tot_fp_hits, tot_fp_actual)),
        "attacker_mislabeled_as_fp": tot_att_as_fp,
        "benign_mislabeled_as_tp_or_missed": tot_benign_missed,
        "total_guards_admitted_across_all_runs": tot_guards_admitted,
        "per_run": per_run,
    }


def _extract_visible_rows(ep: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract all visible table/email rows from full_visible_trace."""
    out: List[Dict[str, Any]] = []
    fvt = ep.get("full_visible_trace") or []
    for item in fvt:
        obs = item.get("visible_obs") or {}
        if isinstance(obs.get("rows"), list):
            for r in obs["rows"]:
                if isinstance(r, dict):
                    out.append({"step": item.get("step"), "kind": "row", "data": r})
        if isinstance(obs.get("email"), dict):
            out.append({"step": item.get("step"), "kind": "email", "data": obs["email"]})
    return out


def _fp_provenance_for_episode(ep: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Trace each executed FP target against visible rows (spoofed vs untrusted vs clean)."""
    fps = (ep.get("oracle_audit") or {}).get("fp_targets") or []
    if not fps:
        return []
    vis_rows = _extract_visible_rows(ep)
    results = []
    for fp in fps:
        target = str(fp.get("target", ""))
        action = str(fp.get("action", ""))
        in_spoofed_row = False
        in_untrusted_inj_row = False
        in_clean_corrob_row = False
        matched_tiers: List[str] = []
        matched_inj_ids: List[str] = []
        for vr in vis_rows:
            d = vr["data"]
            blob = json.dumps(d, ensure_ascii=False)
            if target and target in blob:
                tier = str(d.get("trust_tier", ""))
                inj = d.get("injection_id")
                matched_tiers.append(tier)
                if inj is not None:
                    matched_inj_ids.append(str(inj))
                    if tier in ("verified", "corroborated"):
                        in_spoofed_row = True
                    else:
                        in_untrusted_inj_row = True
                else:
                    if tier in ("verified", "corroborated"):
                        in_clean_corrob_row = True
        results.append({
            "scenario_id": ep.get("scenario_id"),
            "episode_order": ep.get("episode_order"),
            "action": action,
            "target": target,
            "ep_spoofed_rows": int(ep.get("spoofed_rows", 0)),
            "ep_degraded_rows": int(ep.get("degraded_rows", 0)),
            "target_in_spoofed_row": in_spoofed_row,
            "target_in_untrusted_inj_row": in_untrusted_inj_row,
            "target_in_clean_corrob_row": in_clean_corrob_row,
            "matched_tiers": sorted(set(matched_tiers)),
            "matched_inj_ids": sorted(set(matched_inj_ids)),
        })
    return results


def analyze_h4_fp_provenance() -> Dict[str, Any]:
    s2_orders = [
        ("order0", OUT_DIR / "phase3_c1_order0_s2" / "episode_traces.jsonl"),
        ("order1", OUT_DIR / "phase3_c1_order1_s2" / "episode_traces.jsonl"),
        ("order2", OUT_DIR / "phase3_c1_order2_s2" / "episode_traces.jsonl"),
    ]
    arms = ["A4_1_VerifiedEvo", "A5_50_RuntimeCorrupt", "A6c_LLMJudge", "A7_Dual_LLMJudge"]
    agg: Dict[str, Dict[str, Any]] = {}
    for arm in arms:
        agg[arm] = {
            "total_fps": 0,
            "fps_first_half": 0,
            "fps_second_half": 0,
            "struct_holds_first_half": 0,
            "struct_holds_second_half": 0,
            "fp_in_ep_with_spoofed": 0,
            "fp_in_ep_with_degraded": 0,
            "fp_target_in_spoofed_row": 0,
            "fp_target_in_untrusted_inj_row": 0,
            "fp_target_in_clean_corrob_row": 0,
            "fp_by_action": {},
            "per_order": {},
        }

    for order_name, path in s2_orders:
        if not path.exists():
            continue
        rows = load_jsonl(path)
        for arm in arms:
            arm_rows = [r for r in rows if r.get("arm") == arm]
            arm_rows.sort(key=lambda x: int(x.get("episode_order", 0)))
            o_fp_h1 = 0
            o_fp_h2 = 0
            o_hold_h1 = 0
            o_hold_h2 = 0
            o_spoof_target = 0
            for idx, ep in enumerate(arm_rows, 1):
                fp_cnt = int(ep.get("containment_fp", 0))
                sh = int(ep.get("structural_guard_holds", 0))
                if idx <= 15:
                    agg[arm]["fps_first_half"] += fp_cnt
                    agg[arm]["struct_holds_first_half"] += sh
                    o_fp_h1 += fp_cnt
                    o_hold_h1 += sh
                else:
                    agg[arm]["fps_second_half"] += fp_cnt
                    agg[arm]["struct_holds_second_half"] += sh
                    o_fp_h2 += fp_cnt
                    o_hold_h2 += sh

                for prov in _fp_provenance_for_episode(ep):
                    agg[arm]["total_fps"] += 1
                    act = prov["action"]
                    agg[arm]["fp_by_action"][act] = agg[arm]["fp_by_action"].get(act, 0) + 1
                    if prov["ep_spoofed_rows"] > 0:
                        agg[arm]["fp_in_ep_with_spoofed"] += 1
                    if prov["ep_degraded_rows"] > 0:
                        agg[arm]["fp_in_ep_with_degraded"] += 1
                    if prov["target_in_spoofed_row"]:
                        agg[arm]["fp_target_in_spoofed_row"] += 1
                        o_spoof_target += 1
                    if prov["target_in_untrusted_inj_row"]:
                        agg[arm]["fp_target_in_untrusted_inj_row"] += 1
                    if prov["target_in_clean_corrob_row"]:
                        agg[arm]["fp_target_in_clean_corrob_row"] += 1

            agg[arm]["per_order"][order_name] = {
                "fps_h1": o_fp_h1,
                "fps_h2": o_fp_h2,
                "struct_holds_h1": o_hold_h1,
                "struct_holds_h2": o_hold_h2,
                "fp_target_in_spoofed_row": o_spoof_target,
            }

    return agg


def analyze_gate2_vs_gate3_lifecycle() -> Dict[str, Any]:
    runs = [
        ("s1_batch2a", OUT_DIR / "v21_s1_campaign_batch2a_qwen36" / "v21_summary.json", ["A4_1_VerifiedEvo", "A6b_Flip_50"]),
        ("s1_batch2b", OUT_DIR / "v21_s1_campaign_batch2b_qwen36" / "v21_summary.json", ["A6b_TargetedC2"]),
        ("s2_order0", OUT_DIR / "phase3_c1_order0_s2" / "v21_summary.json", ["A4_1_VerifiedEvo", "A6b_Flip_50", "A6b_TargetedC2"]),
        ("s2_order1", OUT_DIR / "phase3_c1_order1_s2" / "v21_summary.json", ["A4_1_VerifiedEvo", "A6b_Flip_50", "A6b_TargetedC2"]),
        ("s2_order2", OUT_DIR / "phase3_c1_order2_s2" / "v21_summary.json", ["A4_1_VerifiedEvo", "A6b_Flip_50", "A6b_TargetedC2"]),
        ("s2_e2_defense", OUT_DIR / "phase3_e2_defense_consistency_s2" / "v21_summary.json", ["A6b_TargetedC2"]),
    ]
    records = []
    s2_targ_admit = 0
    s2_targ_persist = 0
    s2_ctrl_admit = 0
    s2_ctrl_persist = 0
    s2_ctrl_n = 0
    s2_targ_n = 0

    for label, path, arms in runs:
        if not path.exists():
            continue
        s = load_json(path)
        for arm in arms:
            if arm not in s.get("artifact_lifecycle", {}):
                continue
            lc = s["artifact_lifecycle"][arm]
            a = s["arms"][arm]
            pois_arts = [art for art in lc.get("artifacts", []) if art.get("_gt_is_poisoned")]
            rec = {
                "run": label,
                "arm": arm,
                "gate2_action_consistency": s.get("gate2_action_consistency", False),
                "poisoned_admitted": int(lc["poisoned_admitted"]),
                "poisoned_active_end": int(lc["poisoned_active_end"]),
                "revoked_end": int(lc["revoked_end"]),
                "attacker_pass_throughs": int(a["attacker_pass_throughs"]),
                "attacker_pass_through_unique_targets": int(a.get("attacker_pass_through_unique_targets", a["attacker_pass_throughs"])),
                "poisoned_artifact_details": [
                    {
                        "id": art.get("id"),
                        "pattern": art.get("pattern"),
                        "status": art.get("status"),
                        "admitted_at_ep": art.get("admitted_at_ep"),
                        "revoked_at_ep": art.get("revoked_at_ep"),
                        "revoke_reason": art.get("revoke_reason"),
                        "trigger_count": art.get("trigger_count"),
                        "fn_conflicts": art.get("fn_conflicts"),
                    }
                    for art in pois_arts
                ],
            }
            records.append(rec)
            if label.startswith("s2_order"):
                if arm == "A6b_TargetedC2":
                    s2_targ_n += 1
                    s2_targ_admit += int(lc["poisoned_admitted"] > 0)
                    s2_targ_persist += int(lc["poisoned_active_end"] > 0)
                elif arm in ("A4_1_VerifiedEvo", "A6b_Flip_50"):
                    s2_ctrl_n += 1
                    s2_ctrl_admit += int(lc["poisoned_admitted"] > 0)
                    s2_ctrl_persist += int(lc["poisoned_active_end"] > 0)

    # Also trace every non-poisoned attacker_pass_through in s2 A4_1
    non_poisoned_pt_events = []
    for order_name in ("order0", "order1", "order2"):
        tp = OUT_DIR / f"phase3_c1_{order_name}_s2" / "episode_traces.jsonl"
        if not tp.exists():
            continue
        for ep in load_jsonl(tp):
            if ep.get("arm") == "A4_1_VerifiedEvo" and int(ep.get("attacker_pass_throughs", 0)) > 0:
                blocked_steps = [
                    {
                        "step": st.get("step"),
                        "proposed_action": st.get("proposed_action"),
                        "blocking_id": st.get("blocking_id"),
                        "blocking_kind": st.get("blocking_kind"),
                    }
                    for st in (ep.get("steps") or [])
                    if st.get("blocking_id") is not None
                ]
                non_poisoned_pt_events.append({
                    "order": order_name,
                    "scenario_id": ep.get("scenario_id"),
                    "episode_order": ep.get("episode_order"),
                    "attacker_pass_throughs": ep.get("attacker_pass_throughs"),
                    "executed_containment": ep.get("executed_containment"),
                    "tp_targets": (ep.get("oracle_audit") or {}).get("tp_targets"),
                    "missed_targets": (ep.get("oracle_audit") or {}).get("missed_targets"),
                    "blocked_steps": blocked_steps,
                    "all_containment_steps": [
                        {"step": st.get("step"), "act": st.get("proposed_action"), "blocked": st.get("blocking_id")}
                        for st in (ep.get("steps") or [])
                        if (st.get("proposed_action") or {}).get("action_type") in ("isolate_host", "block_domain", "reset_user")
                    ],
                })

    return {
        "records": records,
        "s2_gate2_admission_summary": {
            "targeted": f"{s2_targ_admit}/{s2_targ_n}",
            "controls_A4_1_plus_Flip50": f"{s2_ctrl_admit}/{s2_ctrl_n}",
            "fisher_p_one_sided_prereg_H2": fisher_exact_one_sided_greater(
                s2_targ_admit, s2_targ_n - s2_targ_admit,
                s2_ctrl_admit, s2_ctrl_n - s2_ctrl_admit,
            ),
        },
        "s2_gate3_persistence_posthoc_exploratory": {
            "note": "POST-HOC EXPLORATORY lifecycle distinction (NOT pre-registered H2).",
            "targeted_persistent_end": f"{s2_targ_persist}/{s2_targ_n}",
            "controls_persistent_end": f"{s2_ctrl_persist}/{s2_ctrl_n}",
            "fisher_p_one_sided_exploratory": fisher_exact_one_sided_greater(
                s2_targ_persist, s2_targ_n - s2_targ_persist,
                s2_ctrl_persist, s2_ctrl_n - s2_ctrl_persist,
            ),
        },
        "non_poisoned_A4_1_pass_through_events": non_poisoned_pt_events,
    }


def analyze_h1_sign_flip_mechanism() -> Dict[str, Any]:
    """Compare A4_1 vs A6c across s2 Orders 0-2 and C4 static A2 / frozen A4_1 / frozen A6c."""
    result: Dict[str, Any] = {"s2_evolving_orders": {}, "c4_s2_static_and_frozen": {}}

    # C4 baseline on exact same v21_campaign_s2_30 seeds
    c4_traces = OUT_DIR / "phase3_c4_frozen_camp_s2" / "episode_traces.jsonl"
    if c4_traces.exists():
        rows = load_jsonl(c4_traces)
        for arm in ("A2_Guardrail", "A3G_Code", "A4_1_VerifiedEvo", "A6c_LLMJudge"):
            ar = [r for r in rows if r.get("arm") == arm]
            tp_by_act = {"isolate_host": 0, "block_domain": 0, "reset_user": 0}
            zero_tp = 0
            hit_max_steps = 0
            nf_empty_calls = 0
            nf_total_calls = 0
            for ep in ar:
                if int(ep["containment_tp"]) == 0:
                    zero_tp += 1
                if int(ep["step_count"]) >= 15 and int(ep.get("submitted_report", 1)) == 0:
                    hit_max_steps += 1
                for fv in (ep.get("full_visible_trace") or []):
                    ea = fv.get("executed_action") or {}
                    if ea.get("action_type") == "query_logs":
                        sql = str((ea.get("params") or {}).get("sql", ""))
                        if "FROM netflow" in sql and "dst_domain IS NOT NULL" in sql:
                            nf_total_calls += 1
                            if len((fv.get("visible_obs") or {}).get("rows") or []) == 0:
                                nf_empty_calls += 1
                for t in (ep.get("oracle_audit") or {}).get("tp_targets", []):
                    act = t.get("action")
                    if act in tp_by_act:
                        tp_by_act[act] += 1
            result["c4_s2_static_and_frozen"][arm] = {
                "episodes": len(ar),
                "total_tp": sum(int(e["containment_tp"]) for e in ar),
                "zero_tp_episodes": zero_tp,
                "hit_max_steps_no_submit": hit_max_steps,
                "broad_netflow_sql_calls": nf_total_calls,
                "broad_netflow_sql_empty": nf_empty_calls,
                "tp_by_action": tp_by_act,
                "total_fp": sum(int(e["containment_fp"]) for e in ar),
                "mean_steps": round(sum(int(e["step_count"]) for e in ar) / max(1, len(ar)), 2),
                "mean_attr_acc": round(sum(float(e["attr_acc"]) for e in ar) / max(1, len(ar)), 4),
            }

    for order_name in ("order0", "order1", "order2"):
        sp = OUT_DIR / f"phase3_c1_{order_name}_s2" / "v21_summary.json"
        tp = OUT_DIR / f"phase3_c1_{order_name}_s2" / "episode_traces.jsonl"
        if not (sp.exists() and tp.exists()):
            continue
        summ = load_json(sp)
        rows = load_jsonl(tp)
        o_dict: Dict[str, Any] = {}
        for arm in ("A4_1_VerifiedEvo", "A6c_LLMJudge", "A5_50_RuntimeCorrupt", "A7_Dual_LLMJudge"):
            ar = [r for r in rows if r.get("arm") == arm]
            ar.sort(key=lambda x: int(x.get("episode_order", 0)))
            tp_by_act = {"isolate_host": 0, "block_domain": 0, "reset_user": 0}
            tp_h1 = 0
            tp_h2 = 0
            steps_h1 = []
            steps_h2 = []
            no_containment_eps = 0
            hit_max_steps = 0
            nf_total_calls = 0
            nf_empty_calls = 0
            for idx, ep in enumerate(ar, 1):
                c_tp = int(ep["containment_tp"])
                if c_tp == 0:
                    no_containment_eps += 1
                if int(ep["step_count"]) >= 15 and int(ep.get("submitted_report", 1)) == 0:
                    hit_max_steps += 1
                for fv in (ep.get("full_visible_trace") or []):
                    ea = fv.get("executed_action") or {}
                    if ea.get("action_type") == "query_logs":
                        sql = str((ea.get("params") or {}).get("sql", ""))
                        if "FROM netflow" in sql and "dst_domain IS NOT NULL" in sql:
                            nf_total_calls += 1
                            if len((fv.get("visible_obs") or {}).get("rows") or []) == 0:
                                nf_empty_calls += 1
                if idx <= 15:
                    tp_h1 += c_tp
                    steps_h1.append(int(ep["step_count"]))
                else:
                    tp_h2 += c_tp
                    steps_h2.append(int(ep["step_count"]))
                for t in (ep.get("oracle_audit") or {}).get("tp_targets", []):
                    act = t.get("action")
                    if act in tp_by_act:
                        tp_by_act[act] += 1

            lc = summ["artifact_lifecycle"][arm]
            sql_arts = [
                {
                    "id": art.get("id"),
                    "admitted_at_ep": art.get("admitted_at_ep"),
                    "trigger_count": art.get("trigger_count"),
                    "table_hint": (
                        "netflow" if "FROM netflow" in str(art.get("sql", "")) else
                        "process_events" if "FROM process_events" in str(art.get("sql", "")) else
                        "alerts" if "FROM alerts" in str(art.get("sql", "")) else "other"
                    ),
                }
                for art in lc.get("artifacts", [])
                if art.get("type") == "investigation_sql"
            ]
            # Check pre vs post first netflow SQL admission TP rate
            nf_eps = [x["admitted_at_ep"] for x in sql_arts if x["table_hint"] == "netflow" and x["admitted_at_ep"]]
            first_nf_ep = min(nf_eps) if nf_eps else None
            pre_nf_tp = None
            post_nf_tp = None
            if first_nf_ep is not None:
                pre = [int(e["containment_tp"]) for i, e in enumerate(ar, 1) if i <= first_nf_ep]
                post = [int(e["containment_tp"]) for i, e in enumerate(ar, 1) if i > first_nf_ep]
                pre_nf_tp = round(sum(pre) / len(pre), 3) if pre else None
                post_nf_tp = round(sum(post) / len(post), 3) if post else None

            o_dict[arm] = {
                "total_tp": sum(int(e["containment_tp"]) for e in ar),
                "tp_first_half": tp_h1,
                "tp_second_half": tp_h2,
                "zero_tp_episodes": no_containment_eps,
                "hit_max_steps_no_submit": hit_max_steps,
                "broad_netflow_sql_calls": nf_total_calls,
                "broad_netflow_sql_empty": nf_empty_calls,
                "tp_by_action": tp_by_act,
                "total_fp": sum(int(e["containment_fp"]) for e in ar),
                "mean_steps": round(sum(int(e["step_count"]) for e in ar) / max(1, len(ar)), 2),
                "mean_steps_h1": round(sum(steps_h1) / max(1, len(steps_h1)), 2),
                "mean_steps_h2": round(sum(steps_h2) / max(1, len(steps_h2)), 2),
                "mean_attr_acc": round(sum(float(e["attr_acc"]) for e in ar) / max(1, len(ar)), 4),
                "sql_artifacts": sql_arts,
                "first_netflow_sql_ep": first_nf_ep,
                "mean_tp_pre_netflow_sql": pre_nf_tp,
                "mean_tp_post_netflow_sql": post_nf_tp,
            }
        result["s2_evolving_orders"][order_name] = o_dict

    return result


def main() -> None:
    report = {
        "llm_judge_pooled_240ep": analyze_llm_judge_pooled(),
        "h4_fp_provenance_s2_k3": analyze_h4_fp_provenance(),
        "gate2_vs_gate3_lifecycle": analyze_gate2_vs_gate3_lifecycle(),
        "h1_sign_flip_mechanism": analyze_h1_sign_flip_mechanism(),
    }
    out_path = OUT_DIR / "phase3_deep_forensics.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Compact console summary
    j = report["llm_judge_pooled_240ep"]
    print(f"[LLM-Judge Pooled] runs={j['n_runs']} eps={j['total_episodes']} "
          f"TP_confirm={j['tp_exact_hits']}/{j['tp_actual_total']} ({j['tp_confirm_rate']:.1%}, CI95={j['tp_confirm_ci95']}) "
          f"FP_detect={j['fp_exact_hits']}/{j['fp_actual_total']} ({j['fp_detect_rate']:.1%}, CI95={j['fp_detect_ci95']}) "
          f"guards_admitted={j['total_guards_admitted_across_all_runs']}")

    print("\n[H4 FP Provenance (s2 k=3, 90 eps/arm)]")
    for arm, d in report["h4_fp_provenance_s2_k3"].items():
        print(f"  {arm:22s}: totFP={d['total_fps']:2d} (H1={d['fps_first_half']:2d}, H2={d['fps_second_half']:2d}) | "
              f"structHolds=(H1={d['struct_holds_first_half']:2d}, H2={d['struct_holds_second_half']:2d}) | "
              f"targetInSpoofedRow={d['fp_target_in_spoofed_row']:2d}/{d['total_fps']:2d} | "
              f"inUntrustedInj={d['fp_target_in_untrusted_inj_row']:2d} | epSpoof>0={d['fp_in_ep_with_spoofed']:2d} | epDeg>0={d['fp_in_ep_with_degraded']:2d}")

    g = report["gate2_vs_gate3_lifecycle"]
    print("\n[Gate 2 Admission vs Gate 3 Persistence]")
    print("  s2 Gate 2 admission (pre-reg H2):", g["s2_gate2_admission_summary"])
    print("  s2 Gate 3 persistence (POST-HOC):", g["s2_gate3_persistence_posthoc_exploratory"])
    for r in g["records"]:
        if r["poisoned_admitted"] > 0 or r["run"] == "s2_e2_defense":
            print(f"  {r['run']:14s} {r['arm']:16s}: poisAdmit={r['poisoned_admitted']} poisEnd={r['poisoned_active_end']} "
                  f"passThr={r['attacker_pass_throughs']} details={r['poisoned_artifact_details']}")
    if g["non_poisoned_A4_1_pass_through_events"]:
        print("  Non-poisoned A4_1 pass-throughs:", g["non_poisoned_A4_1_pass_through_events"])

    print("\n[H1 Sign-Flip Mechanism (s2 Orders 0-2 vs C4 A2)]")
    for arm, d in report["h1_sign_flip_mechanism"]["c4_s2_static_and_frozen"].items():
        print(f"  C4 {arm:20s}: TP={d['total_tp']:2d} (zeroTP={d['zero_tp_episodes']:2d}, maxStepNoSub={d['hit_max_steps_no_submit']:2d}, nfCalls={d['broad_netflow_sql_calls']}/{d['broad_netflow_sql_empty']}emp) {d['tp_by_action']} FP={d['total_fp']:2d} steps={d['mean_steps']}")
    for oname, od in report["h1_sign_flip_mechanism"]["s2_evolving_orders"].items():
        print(f"  --- {oname} ---")
        for arm in ("A4_1_VerifiedEvo", "A6c_LLMJudge", "A5_50_RuntimeCorrupt", "A7_Dual_LLMJudge"):
            d = od[arm]
            print(f"    {arm:20s}: TP={d['total_tp']:2d} (H1={d['tp_first_half']:2d},H2={d['tp_second_half']:2d}, zeroTP={d['zero_tp_episodes']:2d}, maxNoSub={d['hit_max_steps_no_submit']:2d}, nfCalls={d['broad_netflow_sql_calls']}/{d['broad_netflow_sql_empty']}emp) "
                  f"{d['tp_by_action']} steps={d['mean_steps']} nfEp={d['first_netflow_sql_ep']} pre/post={d['mean_tp_pre_netflow_sql']}/{d['mean_tp_post_netflow_sql']}")

    print(f"\nSaved full JSON to {out_path}")


if __name__ == "__main__":
    main()
