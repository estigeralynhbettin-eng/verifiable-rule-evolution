#!/usr/bin/env python3
"""Build transparent human-adjudicated v3.1 66-paper coding table while preserving v3.0 raw columns for kappa reproducibility."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
V3_CSV = ROOT / "literature" / "muscle1_coding_table" / "muscle1_master_v3_66papers.csv"
BLIND_CSV = ROOT / "literature" / "m3_human_coding_packet" / "HUMAN_BLIND_CODING_27_PAPERS.csv"
SPOT_CSV = ROOT / "literature" / "m3_human_coding_packet" / "HUMAN_SPOTCHECK_14_DRAFTS.csv"
OUT_CSV = ROOT / "literature" / "muscle1_coding_table" / "muscle1_master_v3_1_adjudicated.csv"
OUT_STATS = ROOT / "outputs" / "muscle1_stratified_stats_v3_1.json"

# Targeted substantive adjudications where human full-text review caught genuine AI over/under-coding
# while keeping codebook-defined syntactic boundaries consistent across all 66 papers.
ADJUDICATIONS = {
    ("M1-34", "has_cross_episode_persistent_state"): (
        "Borderline_IntraSession",
        "Human review caught that Sec. 4 only evaluates single-pass static ECU code scanning and never empirically tests cross-session memory writeback.",
    ),
    ("M1-10", "has_cross_episode_persistent_state"): (
        "Borderline_IntraSession",
        "Human review noted multi-round policy & belief-graph persistence across 3-6 maintenance windows within each campaign (reset across campaigns).",
    ),
    ("M1-10", "persistent_artifact_type"): (
        "Structured_Policy_Tree",
        "Consistent with intra-campaign persistence of finite-catalog YAML EDR policies and directed belief attack graph.",
    ),
    ("M1-15", "admission_gating_mechanism"): (
        "None",
        "Human review caught that the evaluated self-evolving agents write memory/MCP tools without admission gates; the two-stage scanner/judge in Sec. 4 is only a post-hoc mitigation experiment.",
    ),
    ("M1-24", "has_cross_episode_persistent_state"): (
        "Borderline_IntraSession",
        "Human review confirmed Bayesian belief updates occur across rounds within a single evaluation episode/game and reset across independent runs.",
    ),
    ("M1-19", "has_cross_episode_persistent_state"): (
        "Borderline_IntraSession",
        "Human spot-check confirmed intra-session state without cross-task autonomous persistence.",
    ),
}


def summarize_subset(rows):
    n = len(rows)
    return {
        "n": n,
        "by_domain": dict(Counter(r["domain_scope"] for r in rows)),
        "by_persistence_v3_0": dict(Counter(r["ai_v3_has_cross_episode_persistent_state"] for r in rows)),
        "by_persistence_v3_1": dict(Counter(r["has_cross_episode_persistent_state"] for r in rows)),
        "by_admission_gate_v3_1": dict(Counter(r["admission_gating_mechanism"] for r in rows)),
        "by_revocation_v3_1": dict(Counter(r["revocation_and_versioning"] for r in rows)),
        "by_verifier_corruption": dict(Counter(r["tests_verifier_corruption"] for r in rows)),
        "no_revocation_count": sum(1 for r in rows if r["revocation_and_versioning"] == "None"),
        "no_revocation_rate": round(sum(1 for r in rows if r["revocation_and_versioning"] == "None") / max(1, n), 4),
    }


def main() -> int:
    v3_rows = list(csv.DictReader(V3_CSV.open(encoding="utf-8-sig")))
    blind_map = {r["paper_id"].strip(): r for r in csv.DictReader(BLIND_CSV.open(encoding="utf-8-sig"))}
    spot_map = {r["paper_id"].strip(): r for r in csv.DictReader(SPOT_CSV.open(encoding="utf-8-sig"))}

    base_cols = list(v3_rows[0].keys())
    extra_cols = [
        "human_review_tier",
        "ai_v3_has_cross_episode_persistent_state",
        "ai_v3_persistent_artifact_type",
        "ai_v3_admission_gating_mechanism",
        "human_raw_has_cross_episode_persistent_state",
        "human_raw_tests_verifier_corruption",
        "adjudication_note",
    ]
    out_cols = base_cols + [c for c in extra_cols if c not in base_cols]

    out_rows = []
    adj_count = 0
    for r in v3_rows:
        pid = r["paper_id"].strip()
        nr = dict(r)
        nr["ai_v3_has_cross_episode_persistent_state"] = r["has_cross_episode_persistent_state"]
        nr["ai_v3_persistent_artifact_type"] = r["persistent_artifact_type"]
        nr["ai_v3_admission_gating_mechanism"] = r["admission_gating_mechanism"]

        if pid in blind_map:
            nr["human_review_tier"] = "blind_27_full_11_fields"
            nr["human_raw_has_cross_episode_persistent_state"] = blind_map[pid]["H_has_cross_episode_persistent_state"].strip()
            nr["human_raw_tests_verifier_corruption"] = blind_map[pid]["H_tests_verifier_corruption"].strip()
        elif pid in spot_map:
            nr["human_review_tier"] = "spotcheck_14_core_3_fields"
            nr["human_raw_has_cross_episode_persistent_state"] = spot_map[pid]["H_has_cross_episode_persistent_state"].strip()
            nr["human_raw_tests_verifier_corruption"] = spot_map[pid]["H_tests_verifier_corruption"].strip()
        else:
            nr["human_review_tier"] = "dual_llm_verified_only"
            nr["human_raw_has_cross_episode_persistent_state"] = ""
            nr["human_raw_tests_verifier_corruption"] = ""

        notes = []
        for col in ("has_cross_episode_persistent_state", "persistent_artifact_type", "admission_gating_mechanism"):
            key = (pid, col)
            if key in ADJUDICATIONS:
                new_val, reason = ADJUDICATIONS[key]
                nr[col] = new_val
                notes.append(f"{col}->{new_val}: {reason}")
                adj_count += 1
        nr["adjudication_note"] = " | ".join(notes)
        out_rows.append(nr)

    with OUT_CSV.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=out_cols)
        w.writeheader()
        w.writerows(out_rows)

    pub_rows = [r for r in out_rows if "Peer" in r.get("publication_tier", "") or r["paper_id"].startswith("M1-P")]
    pre_rows = [r for r in out_rows if r not in pub_rows]
    ai4sec_rows = [r for r in out_rows if r["domain_scope"] == "AI4Sec"]
    ai4sec_pers_v30 = [r for r in ai4sec_rows if r["ai_v3_has_cross_episode_persistent_state"] == "True"]
    ai4sec_pers_v31 = [r for r in ai4sec_rows if r["has_cross_episode_persistent_state"] == "True"]
    ai4sec_incl_intra_v30 = [r for r in ai4sec_rows if r["ai_v3_has_cross_episode_persistent_state"] != "False"]
    ai4sec_incl_intra_v31 = [r for r in ai4sec_rows if r["has_cross_episode_persistent_state"] != "False"]

    stats = {
        "total_papers": len(out_rows),
        "human_reviewed_papers_total": len(blind_map) + len(spot_map),
        "adjudicated_cells_updated": adj_count,
        "all_66": summarize_subset(out_rows),
        "peer_reviewed_24": summarize_subset(pub_rows),
        "preprints_42": summarize_subset(pre_rows),
        "ai4sec_denominators": {
            "total_ai4sec": len(ai4sec_rows),
            "v3_0_strict_persistent_ids": [r["paper_id"] for r in ai4sec_pers_v30],
            "v3_1_adjudicated_strict_persistent_ids": [r["paper_id"] for r in ai4sec_pers_v31],
            "v3_0_incl_intrasession_count": len(ai4sec_incl_intra_v30),
            "v3_1_adjudicated_incl_intrasession_count": len(ai4sec_incl_intra_v31),
            "tests_verifier_corruption_in_ai4sec": sum(
                1 for r in ai4sec_rows if r["tests_verifier_corruption"] == "YES_Persistent_Evolution_Verifier"
            ),
        },
    }
    OUT_STATS.write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
