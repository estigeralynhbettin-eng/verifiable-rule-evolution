# Muscle 1: AI Cyber-Defense Explicit Artifact Evolution & Verifier Boundary Audit — Coding Schema v1.0

- **Purpose**: Produce Deliverable B (Open Reproducible Audit Coding Table Artifact, MVP 40–50 papers) and directly ground Deliverable A (Task-Level Verifier Availability & Manipulation-Resistance Atlas).
- **Strict Anti-Fabrication Gate**: ONLY papers whose full-text PDF (or official codebase/paper) has been downloaded/inspected and checked for exact Methodology, Verifier ownership, Revocation mechanism, and Evaluation limitations may be entered into `audit_coding_table_verified.csv` with `verification_status=FULLTEXT_PDF_VERIFIED`. Abstract-only or search-snippet candidates remain strictly isolated in `candidate_queue.csv`.

## 8 Adversarial-Perspective Coding Fields

| # | Column Name | Allowed Values / Definitions |
|---|---|---|
| 1 | `domain_scope` | `AI4Sec` (defending networks/hosts/code/SOC), `Sec4AI` (defending LLM/agents against prompt injection/jailbreaks), `General_Agent` (general continual/self-improving agents or verification theory) |
| 2 | `defense_task_class` | `Detection_Rules`, `Threat_Hunting_SOC`, `Auto_Patching`, `Containment_IR`, `Attribution_CTI`, `Runtime_Guardrail`, `General_Skill_KB`, `Symbolic_Theory` |
| 3 | `persistent_artifact_type` | `None_Stateless`, `Weights_Params`, `NL_Prompt_Memory`, `Structured_Policy_Tree`, `Executable_Rule_SQL_Patch`, `Hybrid_Harness_Code` |
| 4 | `write_path_exposure` | `None`, `Human_Curated`, `Benign_Only_Simulator`, `Mixed_Benign_Adversarial_Trace`, `Attacker_Controlled_Telemetry` |
| 5 | `admission_gating_mechanism` | `None`, `LLM_Critic_or_Judge`, `Static_Syntax_or_UnitTest`, `Historical_Replay_ZeroRegression`, `Formal_Symbolic_Checker` |
| 6 | `verifier_ownership_and_oracle` | `None`, `Human_in_Loop`, `Self_or_SameModel_LLM_Judge`, `Separate_LLM_Judge`, `Deterministic_Sandbox_TestSuite`, `External_Clean_Oracle` |
| 7 | `revocation_and_versioning` | `None`, `Manual_or_TTL`, `Automated_FN_or_Regression_Rollback` |
| 8 | `multi_episode_and_verifier_stress_eval` | `Single_Turn_Only`, `Multi_Episode_Benign`, `Multi_Episode_Adversarial_CleanVerifier`, `Tests_Verifier_Degradation_or_Corruption` |

## Additional Traceability Columns
- `tests_verifier_corruption`: `YES` / `NO` (binary flag for headline gap quantification)
- `evidence_locator`: exact section/page/table in the verified PDF supporting the coding decision
- `verification_status`: `FULLTEXT_PDF_VERIFIED` | `CODEBASE_AND_SPEC_VERIFIED`
