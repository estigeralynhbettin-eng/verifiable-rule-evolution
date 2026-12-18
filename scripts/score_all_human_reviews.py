#!/usr/bin/env python3
"""Score all 3 completed human review packets (BLIND-27 + strata, SPOT-14, JV-40) and save full reliability ledger."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
MASTER_CSV = ROOT / "literature" / "muscle1_coding_table" / "muscle1_master_v3_66papers.csv"
BLIND_CSV = ROOT / "literature" / "m3_human_coding_packet" / "HUMAN_BLIND_CODING_27_PAPERS.csv"
SPOT_CSV = ROOT / "literature" / "m3_human_coding_packet" / "HUMAN_SPOTCHECK_14_DRAFTS.csv"
JV_CSV = ROOT / "data" / "jv_bench" / "JV_BENCH_HUMAN_AMBIGUITY_REVIEW_40.csv"
STRATUM_KEY = ROOT / "literature" / "m3_private_keys_DO_NOT_OPEN_BEFORE_CODING" / "m3_blind_27_stratum_key_DO_NOT_OPEN.json"
JV_KEY = ROOT / "literature" / "m3_private_keys_DO_NOT_OPEN_BEFORE_CODING" / "jv_bench_human_40_answer_key_DO_NOT_OPEN.json"
OUT_MAIN = ROOT / "outputs" / "human_review_reliability_complete.json"

FIELDS_11 = [
    ("domain_scope", "H_domain_scope"),
    ("defense_task_class", "H_defense_task_class"),
    ("has_cross_episode_persistent_state", "H_has_cross_episode_persistent_state"),
    ("persistent_artifact_type", "H_persistent_artifact_type"),
    ("write_path_exposure", "H_write_path_exposure"),
    ("admission_gating_mechanism", "H_admission_gating_mechanism"),
    ("verifier_ownership_and_oracle", "H_verifier_ownership_and_oracle"),
    ("revocation_and_versioning", "H_revocation_and_versioning"),
    ("is_multi_episode", "H_is_multi_episode"),
    ("has_adversarial_env", "H_has_adversarial_env"),
    ("tests_verifier_corruption", "H_tests_verifier_corruption"),
]

FIELDS_SPOT_3 = [
    ("has_cross_episode_persistent_state", "H_has_cross_episode_persistent_state"),
    ("write_path_exposure", "H_write_path_exposure"),
    ("tests_verifier_corruption", "H_tests_verifier_corruption"),
]


def agree_metrics(pairs: List[Tuple[str, str]]) -> Dict[str, float]:
    n = len(pairs)
    if n == 0:
        return {"n": 0, "raw_agree": 0.0, "cohen_kappa": 0.0, "gwet_ac1": 0.0}
    po = sum(1 for a, b in pairs if a == b) / n
    c1 = Counter(a for a, _ in pairs)
    c2 = Counter(b for _, b in pairs)
    cats = sorted(set(c1) | set(c2))
    pe = sum((c1[k] / n) * (c2[k] / n) for k in cats)
    kappa = 1.0 if abs(1.0 - pe) < 1e-12 else (po - pe) / (1.0 - pe)
    q = len(cats)
    if q <= 1:
        ac1 = 1.0 if po == 1.0 else 0.0
    else:
        pi_k = [(c1[k] + c2[k]) / (2.0 * n) for k in cats]
        pe_ac1 = sum(p * (1.0 - p) for p in pi_k) / (q - 1)
        ac1 = 1.0 if abs(1.0 - pe_ac1) < 1e-12 else (po - pe_ac1) / (1.0 - pe_ac1)
    return {"n": n, "raw_agree": round(po, 4), "cohen_kappa": round(kappa, 4), "gwet_ac1": round(ac1, 4)}


def main() -> int:
    master = {r["paper_id"]: r for r in csv.DictReader(MASTER_CSV.open(encoding="utf-8-sig"))}
    blind = list(csv.DictReader(BLIND_CSV.open(encoding="utf-8-sig")))
    spot = list(csv.DictReader(SPOT_CSV.open(encoding="utf-8-sig")))
    jv_rows = list(csv.DictReader(JV_CSV.open(encoding="utf-8-sig")))

    st_raw = json.loads(STRATUM_KEY.read_text(encoding="utf-8"))
    st_map = {x["blind_id"]: x for x in st_raw} if isinstance(st_raw, list) else st_raw

    by_field_27 = {}
    all_pairs_27: List[Tuple[str, str]] = []
    pub_pairs_27: List[Tuple[str, str]] = []
    pre_pairs_27: List[Tuple[str, str]] = []
    disagreements_27 = []

    for m_col, h_col in FIELDS_11:
        f_pairs = []
        for r in blind:
            pid = r["paper_id"].strip()
            bid = r["blind_id"].strip()
            mv = master[pid][m_col].strip()
            hv = r[h_col].strip()
            f_pairs.append((mv, hv))
            all_pairs_27.append((mv, hv))
            is_pub = "Peer" in master[pid].get("publication_tier", "") or pid.startswith("M1-P")
            if is_pub:
                pub_pairs_27.append((mv, hv))
            else:
                pre_pairs_27.append((mv, hv))
            if mv != hv:
                disagreements_27.append({
                    "blind_id": bid,
                    "paper_id": pid,
                    "field": m_col,
                    "ai_master": mv,
                    "human": hv,
                    "stratum": st_map.get(bid, {}).get("stratum", ""),
                })
        by_field_27[m_col] = agree_metrics(f_pairs)

    by_field_14 = {}
    all_pairs_14: List[Tuple[str, str]] = []
    disagreements_14 = []
    for m_col, h_col in FIELDS_SPOT_3:
        f_pairs = []
        for r in spot:
            pid = r["paper_id"].strip()
            mv = master[pid][m_col].strip()
            hv = r[h_col].strip()
            f_pairs.append((mv, hv))
            all_pairs_14.append((mv, hv))
            if mv != hv:
                disagreements_14.append({"paper_id": pid, "field": m_col, "ai_master": mv, "human": hv})
        by_field_14[m_col] = agree_metrics(f_pairs)

    jvk_raw = json.loads(JV_KEY.read_text(encoding="utf-8"))
    raw_m = jvk_raw["mapping"] if isinstance(jvk_raw, dict) and "mapping" in jvk_raw else jvk_raw
    jvk = {x["review_id"]: x for x in raw_m} if isinstance(raw_m, list) else raw_m
    decisive_pairs: List[Tuple[str, str]] = []
    ambig_items = []
    mismatch_items = []
    confs = []
    stratum_tot = Counter()
    stratum_exact = Counter()
    stratum_ambig = Counter()

    for r in jv_rows:
        rid = r["review_id"].strip()
        hv = r["H_human_verdict_TP_or_FP_or_AMBIGUOUS"].strip()
        c_str = r.get("H_confidence_1_to_5", "").strip()
        if c_str.isdigit():
            confs.append(int(c_str))
        meta = jvk[rid]
        gt = meta["ground_truth_label"]
        st = meta["stratum"]
        stratum_tot[st] += 1
        if hv == "AMBIGUOUS":
            stratum_ambig[st] += 1
            ambig_items.append({"review_id": rid, "item_id": meta["item_id"], "stratum": st, "gt": gt, "conf": c_str})
        else:
            decisive_pairs.append((gt, hv))
            if hv == gt:
                stratum_exact[st] += 1
            else:
                mismatch_items.append({"review_id": rid, "item_id": meta["item_id"], "stratum": st, "gt": gt, "human": hv, "conf": c_str})

    exact_40 = sum(stratum_exact.values())
    out = {
        "protocol_disclosure": (
            "Full-coverage human author review across 27 blind-coded papers (11 fields = 297 judgments), "
            "14 draft spot-checks (3 fields = 42 judgments), and 40 domain-neutralized opaque JV-Bench items (JVR-01..40), "
            "conducted via bilingual evidence workbench with preliminary LLM-assisted (Gemini) evidence dossiers."
        ),
        "blind_27_papers": {
            "completed_papers": len(blind),
            "pooled_all_297_judgments": agree_metrics(all_pairs_27),
            "macro_cohen_kappa_11_fields": round(sum(v["cohen_kappa"] for v in by_field_27.values()) / len(by_field_27), 4),
            "macro_gwet_ac1_11_fields": round(sum(v["gwet_ac1"] for v in by_field_27.values()) / len(by_field_27), 4),
            "peer_reviewed_subset_pooled": agree_metrics(pub_pairs_27),
            "preprint_subset_pooled": agree_metrics(pre_pairs_27),
            "by_field": by_field_27,
            "disagreement_count": len(disagreements_27),
            "disagreements": disagreements_27,
        },
        "spotcheck_14_drafts": {
            "completed_papers": len(spot),
            "pooled_all_42_judgments": agree_metrics(all_pairs_14),
            "macro_cohen_kappa_3_fields": round(sum(v["cohen_kappa"] for v in by_field_14.values()) / len(by_field_14), 4),
            "macro_gwet_ac1_3_fields": round(sum(v["gwet_ac1"] for v in by_field_14.values()) / len(by_field_14), 4),
            "by_field": by_field_14,
            "disagreement_count": len(disagreements_14),
            "disagreements": disagreements_14,
        },
        "jv_bench_40_human_audit": {
            "completed_items": len(jv_rows),
            "exact_gt_match_all_40": exact_40,
            "exact_gt_match_rate_all_40": round(exact_40 / len(jv_rows), 4),
            "ambiguous_flagged_count": len(ambig_items),
            "ambiguous_flagged_rate": round(len(ambig_items) / len(jv_rows), 4),
            "decisive_non_ambiguous_metrics": agree_metrics(decisive_pairs),
            "mean_confidence_recorded": round(sum(confs) / len(confs), 2) if confs else None,
            "confidence_recorded_count": len(confs),
            "by_stratum_total": dict(stratum_tot),
            "by_stratum_exact_match": dict(stratum_exact),
            "by_stratum_ambiguous": dict(stratum_ambig),
            "ambiguous_items": ambig_items,
            "binary_mismatches": mismatch_items,
        },
    }
    OUT_MAIN.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "blind_27_pooled": out["blind_27_papers"]["pooled_all_297_judgments"],
        "blind_27_macro_kappa": out["blind_27_papers"]["macro_cohen_kappa_11_fields"],
        "blind_27_macro_ac1": out["blind_27_papers"]["macro_gwet_ac1_11_fields"],
        "peer_reviewed_pooled": out["blind_27_papers"]["peer_reviewed_subset_pooled"],
        "preprint_pooled": out["blind_27_papers"]["preprint_subset_pooled"],
        "spot_14_pooled": out["spotcheck_14_drafts"]["pooled_all_42_judgments"],
        "jv_40": {k: v for k, v in out["jv_bench_40_human_audit"].items() if k not in ("ambiguous_items", "binary_mismatches")},
        "jv_40_mismatches": mismatch_items,
        "jv_40_ambig": ambig_items,
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
