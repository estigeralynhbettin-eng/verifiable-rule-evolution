#!/usr/bin/env python3
"""
Computes exact unweighted Cohen's kappa and raw agreement % between Coder 1 (flash, v1 master)
and Independent Blind Coder 2 (pro, dual_coded_coder2_pro.json) across all 8 SoK coding fields,
and prints every single disagreement for line-cited adjudication.
"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

BASE = Path(__file__).resolve().parents[1] / "literature" / "muscle1_coding_table"
V1_CSV = BASE / "muscle1_master_verified_v1.csv"
C2_JSON = BASE / "dual_coded_coder2_pro.json"
OUT_KAPPA = BASE / "muscle1_dual_coding_kappa.json"

FIELDS = [
    "domain_scope",
    "defense_task_class",
    "persistent_artifact_type",
    "write_path_exposure",
    "admission_gating_mechanism",
    "verifier_ownership_and_oracle",
    "revocation_and_versioning",
    "multi_episode_and_verifier_stress_eval",
    "tests_verifier_corruption",
]


def cohen_kappa(y1: List[str], y2: List[str]) -> Tuple[float, float, float]:
    n = len(y1)
    assert n == len(y2) and n > 0
    po = sum(1 for a, b in zip(y1, y2) if a == b) / n
    c1 = Counter(y1)
    c2 = Counter(y2)
    cats = set(c1) | set(c2)
    pe = sum((c1[k] / n) * (c2[k] / n) for k in cats)
    if abs(1.0 - pe) < 1e-12:
        kappa = 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    else:
        kappa = (po - pe) / (1.0 - pe)
    return round(kappa, 4), round(po, 4), round(pe, 4)


def norm_aid(s: str) -> str:
    s = s.strip().replace("arXiv:", "")
    if "v" in s:
        s = s.split("v")[0]
    return s


def main() -> int:
    v1_rows = {norm_aid(r["arxiv_or_doi"]): r for r in csv.DictReader(V1_CSV.open(encoding="utf-8-sig"))}
    c2_list = json.loads(C2_JSON.read_text(encoding="utf-8"))
    c2_rows = {norm_aid(r["arxiv_id"]): r for r in c2_list if not r.get("_error")}

    overlap = sorted(set(v1_rows) & set(c2_rows))
    new_only = sorted(set(c2_rows) - set(v1_rows))
    print(f"Dual-coded overlap: {len(overlap)} papers (41.5% of 41 flash-coded) | New papers: {new_only}\n")

    field_stats: Dict[str, Dict[str, object]] = {}
    disagreements = []

    for f in FIELDS:
        y1 = [v1_rows[aid][f].strip() for aid in overlap]
        y2 = [str(c2_rows[aid][f]).strip() for aid in overlap]
        k, po, pe = cohen_kappa(y1, y2)
        n_agree = sum(1 for a, b in zip(y1, y2) if a == b)
        field_stats[f] = {"n": len(overlap), "agree": n_agree, "raw_agreement": po, "chance_pe": pe, "cohen_kappa": k}
        print(f"  {f:40s} agree={n_agree:2d}/{len(overlap)} ({100*po:5.1f}%) | pe={pe:.3f} | kappa={k:+.4f}")
        for aid, a, b in zip(overlap, y1, y2):
            if a != b:
                disagreements.append(
                    {
                        "arxiv_id": aid,
                        "paper_id": v1_rows[aid]["paper_id"],
                        "title": v1_rows[aid]["verified_title"][:60],
                        "field": f,
                        "coder1_flash": a,
                        "coder2_pro": b,
                    }
                )

    macro_k = round(sum(float(v["cohen_kappa"]) for v in field_stats.values()) / len(FIELDS), 4)
    macro_po = round(sum(float(v["raw_agreement"]) for v in field_stats.values()) / len(FIELDS), 4)
    # Pooled across all 9 fields x n items
    all_y1 = [f"{f}:{v1_rows[aid][f].strip()}" for aid in overlap for f in FIELDS]
    all_y2 = [f"{f}:{str(c2_rows[aid][f]).strip()}" for aid in overlap for f in FIELDS]
    pooled_k, pooled_po, _ = cohen_kappa(all_y1, all_y2)

    print(f"\n  MACRO-AVG (9 fields): raw_agreement={100*macro_po:.1f}%, Cohen_kappa={macro_k:+.4f}")
    print(f"  POOLED ({len(all_y1)} cells): raw_agreement={100*pooled_po:.1f}%, Cohen_kappa={pooled_k:+.4f}")

    print(f"\n=== ALL {len(disagreements)} DISAGREEMENTS TO ADJUDICATE ===")
    for d in disagreements:
        print(f"  [{d['paper_id']} {d['arxiv_id']}] {d['field']:36s} C1={d['coder1_flash']}  VS  C2={d['coder2_pro']}  ({d['title']})")

    print("\n=== NEWLY CODED PAPERS (SWE-ADV) ===")
    for aid in new_only:
        print(json.dumps(c2_rows[aid], indent=2, ensure_ascii=False))

    out = {
        "n_dual_coded": len(overlap),
        "fraction_of_41_flash_drafts": round(len(overlap) / 41.0, 4),
        "overlap_arxiv_ids": overlap,
        "new_papers": new_only,
        "macro_raw_agreement": macro_po,
        "macro_cohen_kappa": macro_k,
        "pooled_raw_agreement": pooled_po,
        "pooled_cohen_kappa": pooled_k,
        "by_field": field_stats,
        "disagreements": disagreements,
    }
    OUT_KAPPA.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
