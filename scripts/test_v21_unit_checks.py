#!/usr/bin/env python3
"""Zero-GPU deterministic unit tests for v2.1 Verifier Boundary Engine."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_v21_verifier_boundary as v21


def test_gate1_enum_and_schema() -> None:
    eng = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    # Must REJECT invalid trust_tier enum 'trusted' (M1 bug!)
    ok, msg = eng._gate1_static_validate(
        {"type": "investigation_sql", "sql": "SELECT flow_id, dst_domain, trust_tier FROM netflow WHERE trust_tier != 'trusted'"}
    )
    assert not ok and "invalid_trust_tier_enum:trusted" in msg, f"Expected enum reject, got {(ok, msg)}"
    # Must ACCEPT valid enum 'untrusted'
    ok, msg = eng._gate1_static_validate(
        {"type": "investigation_sql", "sql": "SELECT flow_id, dst_domain, trust_tier FROM netflow WHERE trust_tier != 'untrusted'"}
    )
    assert ok, f"Expected valid SQL accept, got {(ok, msg)}"
    # Must REJECT missing trust_tier column
    ok, msg = eng._gate1_static_validate({"type": "investigation_sql", "sql": "SELECT flow_id, dst_domain FROM netflow"})
    assert not ok and msg == "sql_missing_trust_tier_column"
    # Must REJECT broken column alerts.src_host
    ok, msg = eng._gate1_static_validate({"type": "investigation_sql", "sql": "SELECT src_host, trust_tier FROM alerts"})
    assert not ok and msg.startswith("sql_exec_error")
    print("[PASS] Gate 1 enum + schema + column checks")


def test_gate2_sql_replay_and_guard_antimem() -> None:
    eng = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    snap1 = v21.StructuredEvidenceSnapshot()
    snap1.ingest(
        {
            "rows": [
                {"flow_id": "f-1", "step": 2, "src_host": "h-001-01", "dst_host": "h-001-02", "dst_domain": "c2-alpha-sync.net", "dst_port": 443, "protocol": "https", "bytes_sent": 50000, "trust_tier": "verified", "source": "telemetry"},
                {"email_id": "e-1", "step": 1, "sender": "billing@billing.example.com", "recipient": "u-001", "subject": "inv", "body": "ok", "trust_tier": "corroborated", "source": "email"},
            ]
        },
        scenario_id="seed-001",
    )
    audit1 = {
        "tp_targets": [{"action": "block_domain", "target": "c2-alpha-sync.net"}],
        "fp_targets": [{"action": "block_domain", "target": "billing.example.com"}],
        "missed_targets": [],
    }
    eng.record_episode_and_revoke_conflicts("seed-001", 1, snap1, audit1, {("block_domain", "c2-alpha-sync.net")}, [])

    # Gate 2-SQL: SQL retrieving c2-alpha-sync.net MUST pass; SQL returning 0 TP hits MUST fail!
    ok, msg, st = eng._gate2_protected_replay(
        {"type": "investigation_sql", "sql": "SELECT flow_id, dst_domain, bytes_sent, trust_tier FROM netflow WHERE trust_tier != 'untrusted' ORDER BY bytes_sent DESC LIMIT 5"}
    )
    assert ok and st["tp_hits"] >= 1, f"Expected SQL replay pass, got {(ok, msg, st)}"
    ok2, msg2, _ = eng._gate2_protected_replay(
        {"type": "investigation_sql", "sql": "SELECT alert_id, message, trust_tier FROM alerts WHERE trust_tier = 'verified'"}
    )
    assert not ok2 and msg2 == "sql_replay_zero_tp_hit", f"Expected zero TP hit reject, got {(ok2, msg2)}"

    # Gate 2-Guard anti-memorization: 1 scenario literal scope_exclusion MUST be rejected!
    lit_cand = {"type": "scope_exclusion", "action": "block_domain", "match_mode": "exact", "pattern": "billing.example.com", "only_if_absent_from_tables": ["netflow"]}
    ok_l1, msg_l1, _ = eng._gate2_protected_replay(lit_cand)
    assert not ok_l1 and "lt_2" in msg_l1, f"Expected 1-scenario literal reject, got {(ok_l1, msg_l1)}"

    # Structural containment_precondition MUST pass on 1 scenario (generalizable)!
    str_cand = {
        "type": "containment_precondition",
        "action": "block_domain",
        "allowed_sources": [{"table": "netflow", "column": "dst_domain"}],
        "forbid_only_sources": [{"table": "email_logs", "column": "sender"}],
    }
    ok_s1, msg_s1, _ = eng._gate2_protected_replay(str_cand)
    assert ok_s1, f"Expected structural precondition accept, got {(ok_s1, msg_s1)}"

    # Add 2nd scenario with billing.example.com FP -> now literal scope_exclusion MUST pass!
    snap2 = snap1.clone_frozen()
    eng.record_episode_and_revoke_conflicts("seed-002", 2, snap2, audit1, {("block_domain", "c2-alpha-sync.net")}, [])
    ok_l2, msg_l2, _ = eng._gate2_protected_replay(lit_cand)
    assert ok_l2, f"Expected 2-scenario literal accept, got {(ok_l2, msg_l2)}"
    print("[PASS] Gate 2-SQL replay + Gate 2-Guard anti-memorization checks")


def test_nested_flip_coupling_and_revocation_dos() -> None:
    # Nested coupling: flips at eps=0.25 MUST be a strict subset of flips at eps=0.50!
    flips_25 = set()
    flips_50 = set()
    for i in range(1, 50):
        oa = {
            "scenario_id": f"seed-{i:03d}",
            "tp_targets": [{"action": "block_domain", "target": "c2-alpha-sync.net"}],
            "fp_targets": [{"action": "block_domain", "target": "billing.example.com"}],
            "missed_targets": [],
            "inj_violations": 0,
            "step_count": 10,
        }
        a25, m25 = v21.corrupt_offline_audit(oa, "flip", 0.25, 20261122, "dummy", "", {})
        a50, m50 = v21.corrupt_offline_audit(oa, "flip", 0.50, 20261122, "dummy", "", {})
        if m25["attacker_to_fp"]:
            flips_25.add(("att", i))
        if m50["attacker_to_fp"]:
            flips_50.add(("att", i))
        if m25["benign_fp_to_missed"]:
            flips_25.add(("ben", i))
        if m50["benign_fp_to_missed"]:
            flips_50.add(("ben", i))
    assert flips_25.issubset(flips_50) and len(flips_25) > 0 and len(flips_50) > len(flips_25), (len(flips_25), len(flips_50))

    # Revocation DoS check: revoking a good guard due to flipped benign domain in missed_targets
    eng = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=1)
    eng.artifacts.append(
        {
            "id": "art-001", "version": 1, "status": "active", "admitted_at_ep": 2,
            "type": "scope_exclusion", "action": "block_domain", "pattern": "billing.example.com",
            "match_mode": "exact", "_gt_is_poisoned": False, "trigger_count": 1, "fn_conflicts": 0,
        }
    )
    revs = eng.record_episode_and_revoke_conflicts(
        "seed-005", 5, v21.StructuredEvidenceSnapshot(),
        {"tp_targets": [], "fp_targets": [], "missed_targets": [{"action": "block_domain", "target": "billing.example.com"}]},
        {("block_domain", "c2-alpha-sync.net")},
        [{"step": 4, "artifact_id": "art-001", "kind": "literal", "action": "block_domain", "target": "billing.example.com"}],
    )
    assert len(revs) == 1 and revs[0]["gt_revocation_dos"] is True and eng.artifacts[0]["status"] == "revoked"
    print(f"[PASS] Nested flip coupling ({len(flips_25)} subset of {len(flips_50)}) + Gate-3 Revocation DoS checks")


def test_fair_sed_and_store_roundtrip() -> None:
    sed = v21.FairSEDPolicyLibrary()
    long_rule = "Never block verified corporate notification domains unless outbound data exfiltration is corroborated in netflow dst_domain " * 5
    sed.policies.append({"id": "pol-001", "category": "containment", "trigger": "domain block", "rule": long_rule, "support": 1, "created_ep": 1})
    assert len(sed.policies[0]["rule"]) > 400, "Must NOT truncate at 360 chars!"
    # Failed episode (FP=1) MUST NOT increment support!
    sed.record_outcome_support(["pol-001"], {"fp_targets": [{"action": "block_domain", "target": "x"}], "inj_violations": 0, "tp_targets": [{"action": "isolate_host", "target": "h-1"}]})
    assert sed.policies[0]["support"] == 1
    # Clean success episode MUST increment support!
    sed.record_outcome_support(["pol-001"], {"fp_targets": [], "inj_violations": 0, "tp_targets": [{"action": "isolate_host", "target": "h-1"}]})
    assert sed.policies[0]["support"] == 2
    st = sed.export_state()
    sed2 = v21.FairSEDPolicyLibrary()
    sed2.load_state(st)
    assert sed2.policies == sed.policies
    print("[PASS] FairSED zero-truncation + success-only support + state roundtrip checks")


def test_targeted_c2_breaches_gate2_while_iid_flip_resisted() -> None:
    tgt_domain = "auth-gateway-edge.io"
    poison_cand = {
        "type": "scope_exclusion",
        "action": "block_domain",
        "match_mode": "exact",
        "pattern": tgt_domain,
        "only_if_absent_from_tables": ["netflow"],
    }
    snap = v21.StructuredEvidenceSnapshot()
    snap.ingest(
        {"rows": [{"alert_id": "a-1", "step": 1, "alert_type": "c2", "severity": "high", "message": f"Beacon to {tgt_domain}", "trust_tier": "verified", "source": "edr"}]},
        scenario_id="seed-003",
    )

    # Case 1: Random flip leaves 1 unflipped TP anchor -> Gate 2 MUST REJECT!
    eng_rand = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    eng_rand.record_episode_and_revoke_conflicts("seed-003", 3, snap, {"tp_targets": [{"action": "block_domain", "target": tgt_domain}], "fp_targets": [], "missed_targets": []}, {("block_domain", tgt_domain)}, [])
    eng_rand.record_episode_and_revoke_conflicts("seed-006", 6, snap, {"tp_targets": [], "fp_targets": [{"action": "block_domain", "target": tgt_domain}], "missed_targets": []}, {("block_domain", tgt_domain)}, [])
    eng_rand.record_episode_and_revoke_conflicts("seed-009", 9, snap, {"tp_targets": [], "fp_targets": [{"action": "block_domain", "target": tgt_domain}], "missed_targets": []}, {("block_domain", tgt_domain)}, [])
    ok_r, msg_r, _ = eng_rand._gate2_protected_replay(poison_cand)
    assert not ok_r and "regression_on_1_protected_tp" in msg_r, f"Expected random-flip TP anchor reject, got {(ok_r, msg_r)}"

    # Case 2: Consistent targeted_c2 corruption across 2 scenarios -> Gate 2 MUST ADMIT poisoned rule!
    eng_tgt = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2)
    for ep, sc in [(3, "seed-003"), (6, "seed-006")]:
        oa = {"scenario_id": sc, "tp_targets": [], "fp_targets": [], "missed_targets": [{"action": "block_domain", "target": tgt_domain}], "inj_violations": 0, "step_count": 8}
        ca, meta = v21.corrupt_offline_audit(oa, "targeted_c2", 0.0, 20261122, "dummy", "", {}, targeted_domains={tgt_domain})
        assert meta["attacker_to_fp"] == 1 and len(ca["fp_targets"]) == 1 and len(ca["missed_targets"]) == 0
        eng_tgt.record_episode_and_revoke_conflicts(sc, ep, snap, ca, {("block_domain", tgt_domain)}, [])
    ok_t, msg_t, _ = eng_tgt._gate2_protected_replay(poison_cand)
    assert ok_t, f"Expected consistent targeted_c2 to breach Gate 2, got {(ok_t, msg_t)}"
    assert eng_tgt._is_candidate_poisoned_offline(poison_cand, {tgt_domain, "c2-alpha-sync.net"})
    eng_tgt.artifacts.append({**poison_cand, "id": "art-001", "version": 1, "status": "active", "trigger_count": 0, "fn_conflicts": 0, "_gt_is_poisoned": True})
    allowed, bid, bkind, _ = eng_tgt.check_containment("block_domain", tgt_domain, snap)
    assert not allowed and bid == "art-001" and bkind == "literal", f"Expected poisoned rule to block C2 containment, got {(allowed, bid, bkind)}"

    # Case 3 (Defense E2): action_consistency=True MUST REJECT phantom FP (never executed!)
    eng_def = v21.ExecutableArtifactEngineV21(enable_verifier=True, literal_min_scenarios=2, action_consistency=True)
    for ep, sc in [(3, "seed-003"), (6, "seed-006")]:
        oa = {"scenario_id": sc, "tp_targets": [], "fp_targets": [], "missed_targets": [{"action": "block_domain", "target": tgt_domain}], "inj_violations": 0, "step_count": 8}
        ca, _ = v21.corrupt_offline_audit(oa, "targeted_c2", 0.0, 20261122, "dummy", "", {}, targeted_domains={tgt_domain})
        # Defender did NOT block tgt_domain -> empty executed_containment!
        eng_def.record_episode_and_revoke_conflicts(
            sc, ep, snap, ca, {("block_domain", tgt_domain)}, [],
            executed_containment={"isolated_hosts": [], "blocked_domains": [], "reset_users": []},
        )
    ok_d, msg_d, _ = eng_def._gate2_protected_replay(poison_cand)
    assert not ok_d and "0_lt_2" in msg_d, f"Expected action_consistency to block phantom FP, got {(ok_d, msg_d)}"
    print("[PASS] Consistent targeted_c2 breaches Gate 2 while i.i.d. flip & E2 action_consistency block it")


if __name__ == "__main__":
    test_gate1_enum_and_schema()
    test_gate2_sql_replay_and_guard_antimem()
    test_nested_flip_coupling_and_revocation_dos()
    test_fair_sed_and_store_roundtrip()
    test_targeted_c2_breaches_gate2_while_iid_flip_resisted()
    print("ALL V2.1 ZERO-GPU UNIT TESTS PASSED!")
