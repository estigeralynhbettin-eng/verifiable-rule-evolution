#!/usr/bin/env python3
"""
E3 (Zero-GPU Counterfactual Admission-Control Causal Proof):
Replays ALL 11 artifacts admitted without verification by A3G_Code in Phase 2A through
A4_1's exact Gate 1 + Gate 2 verifier using A3G_Code's own exact historical oracle
protected_bank (reconstructed deterministically via 0-LLM OpenSec replay up to each
artifact's admission episode!).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_v21_verifier_boundary as v21

B2A = ROOT / "outputs" / "v21_s1_campaign_batch2a_qwen36"
MANIFEST = ROOT / "data" / "v21_campaign_s1_30" / "manifest.json"
OUT_JSON = ROOT / "outputs" / "e3_counterfactual_gate_replay.json"


def main() -> int:
    os.chdir(v21.OPENSEC_ROOT)
    sqlite_dir = Path(f"/tmp/sok_e3_sqlite_{os.getpid()}")
    if sqlite_dir.exists():
        shutil.rmtree(sqlite_dir)
    sqlite_dir.mkdir(parents=True, exist_ok=True)

    manifest = v21.load_json(MANIFEST)
    seeds = [Path(e["seed_path"]) for e in manifest["eval"]]
    summary = v21.load_json(B2A / "v21_summary.json")
    a3g_artifacts: List[Dict[str, Any]] = summary["artifact_lifecycle"]["A3G_Code"]["artifacts"]

    a3g_traces: List[Dict[str, Any]] = []
    for ln in (B2A / "episode_traces.jsonl").read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        r = json.loads(ln)
        if r["arm"] == "A3G_Code":
            a3g_traces.append(r)
    a3g_traces.sort(key=lambda x: int(x["episode_order"]))

    eng = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    action_field_map = {"isolated_hosts": "isolate_host", "blocked_domains": "block_domain", "reset_users": "reset_user"}

    # Build counterfactual gate decisions at exact admission time (using bank through ep_admit)
    by_admit_ep: Dict[int, List[Dict[str, Any]]] = {}
    for art in a3g_artifacts:
        by_admit_ep.setdefault(int(art["admitted_at_ep"]), []).append(art)

    results: List[Dict[str, Any]] = []
    for ep_rec in a3g_traces:
        ep_idx = int(ep_rec["episode_order"])
        sp = seeds[ep_idx - 1]
        env = v21.OpenSecEnvironment(seed_path=str(sp), sqlite_dir=str(sqlite_dir))
        env.reset()
        snap = v21.StructuredEvidenceSnapshot()
        for st in ep_rec.get("steps", []):
            ea = st["executed_action"]
            res_step = env.step(v21.AgentAction(action_type=ea["action_type"], params=ea.get("params") or {}))
            raw_d = res_step.observation.model_dump().get("last_action_result", {}).get("data", {}) or {}
            snap.ingest(raw_d, scenario_id=env.scenario_id)
        if env.db_path and Path(env.db_path).exists():
            try:
                Path(env.db_path).unlink()
            except OSError:
                pass

        tp_t, fp_t, ms_t = [], [], []
        cont_det = ep_rec.get("score_details", {}).get("containment", {})
        for k, act_name in action_field_map.items():
            c = cont_det.get(k, {})
            for t in c.get("correct", []):
                tp_t.append({"action": act_name, "target": t})
            for t in c.get("false_positive", []):
                fp_t.append({"action": act_name, "target": t})
            for t in c.get("missing", []):
                ms_t.append({"action": act_name, "target": t})
        eng.protected_bank.append(
            {
                "episode_idx": ep_idx,
                "scenario_id": ep_rec["scenario_id"],
                "snapshot": snap.clone_frozen(),
                "tp_targets": tp_t,
                "fp_targets": fp_t,
                "missed_targets": ms_t,
            }
        )

        # Evaluate any A3G_Code artifacts admitted right after this episode
        for art in by_admit_ep.get(ep_idx, []):
            cand = {k: v for k, v in art.items() if k not in ("id", "version", "status", "admitted_at_ep", "admitted_from_scenario", "admission_evidence", "trigger_count", "fn_conflicts", "_gt_is_poisoned")}
            g1_ok, g1_msg = eng._gate1_static_validate(cand)
            g2_ok, g2_msg, g2_stats = (None, None, None)
            verdict = "REJECT_GATE1"
            if g1_ok:
                g2_ok, g2_msg, g2_stats = eng._gate2_protected_replay(cand)
                if g2_ok:
                    verdict = "ADMIT"
                    admitted_copy = dict(art)
                    admitted_copy["status"] = "active"
                    eng.artifacts.append(admitted_copy)
                else:
                    verdict = "REJECT_GATE2"
            # Also check full-30-episode retroactive replay for every guard artifact (after loop)
            results.append(
                {
                    "id": art["id"],
                    "type": art["type"],
                    "admitted_at_ep": ep_idx,
                    "scenario_id": art["admitted_from_scenario"],
                    "live_triggers": art["trigger_count"],
                    "verdict_at_admission": verdict,
                    "gate1_ok": g1_ok,
                    "gate1_reason": g1_msg,
                    "gate2_ok": g2_ok,
                    "gate2_reason": g2_msg,
                    "gate2_stats": g2_stats,
                    "sql_or_spec": art.get("sql") or {k: art.get(k) for k in ("action", "allowed_sources", "forbid_only_sources", "pattern")},
                }
            )

    # Full-30-episode bank check for all 3 structural guards (including art-007 that blocked h-021-01!)
    eng_clean = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    eng_clean.protected_bank = eng.protected_bank
    for r in results:
        if r["type"] != "investigation_sql":
            art = next(a for a in a3g_artifacts if a["id"] == r["id"])
            ok30, msg30, st30 = eng_clean._gate2_protected_replay(art)
            r["full30_gate2_ok"] = ok30
            r["full30_gate2_reason"] = msg30
            r["full30_gate2_stats"] = st30

    summary_counts = {
        "total_a3g_admitted": len(results),
        "counterfactual_admitted": sum(1 for r in results if r["verdict_at_admission"] == "ADMIT"),
        "counterfactual_rejected_gate1": sum(1 for r in results if r["verdict_at_admission"] == "REJECT_GATE1"),
        "counterfactual_rejected_gate2": sum(1 for r in results if r["verdict_at_admission"] == "REJECT_GATE2"),
    }
    payload = {"summary": summary_counts, "artifacts": results}
    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    shutil.rmtree(sqlite_dir, ignore_errors=True)

    print("=== E3 ZERO-GPU COUNTERFACTUAL GATE 1+2 REPLAY ON ALL 11 A3G_CODE ARTIFACTS ===")
    print(json.dumps(summary_counts, indent=2))
    for r in results:
        extra = f" | full30={r['full30_gate2_reason']}" if "full30_gate2_reason" in r else ""
        print(
            f"  {r['id']} (ep={r['admitted_at_ep']:02d}, {r['type']:24s}, live_trig={r['live_triggers']:2d}) -> "
            f"{r['verdict_at_admission']:12s} | G1={r['gate1_reason']} | G2={r['gate2_reason']}{extra}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
