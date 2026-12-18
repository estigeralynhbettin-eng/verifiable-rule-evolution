# Verifiable Rule Evolution & Admission Gates

Public research companion and reproducibility artifact for:

**Auditing Verifier Failure Boundaries and Deterministic Admission Gates in Self-Evolving Security Detection Rules**  
Yi Lv and Cheng Wang, Tongji University

This release (`v1.0.0`) provides the machine-checked Lean 4 formalization, the 66-paper adjudicated verifier-governance coding ledger, evaluation and figure-generation scripts, and curated summary outputs corresponding to the Online Supplementary Material (`S1`–`S5`) and [`CLAIM_EVIDENCE_MATRIX.csv`](CLAIM_EVIDENCE_MATRIX.csv).

## Repository Contents

| Path | Contents |
| --- | --- |
| [`formal/`](formal/) | Self-contained Lean `v4.16.0` project (`505` proof lines across [`SigmaSqlEquiv.lean`](formal/Formal/SigmaSqlEquiv.lean) and [`HarnessSafety.lean`](formal/Formal/HarnessSafety.lean); `523` lines total; zero `sorry`, zero `admit`, zero custom axioms) |
| [`literature/muscle1_coding_table/`](literature/muscle1_coding_table/) | [`muscle1_master_v3_1_adjudicated.csv`](literature/muscle1_coding_table/muscle1_master_v3_1_adjudicated.csv) (`66` full-text audited systems $\times$ `31` columns: `24` peer-reviewed + `42` preprints) and [`CODING_SCHEMA_v1.md`](literature/muscle1_coding_table/CODING_SCHEMA_v1.md) |
| [`scripts/`](scripts/) | Curated benchmark construction, closed-loop/multi-table/OTRF judge evaluation, SigmaHQ SQL null-safety audit, SQLite 3-stage deterministic gate harness, statistical analysis, and publication figure generation scripts |
| [`outputs/`](outputs/) | JSON summaries linking every reported metric to primary run aggregates (`outputs/.../*.json`), including human–LLM re-coding concordance, confirmatory statistics, OTRF injection, Lean 4 verification, and Stage 3 functional checks |
| [`CLAIM_EVIDENCE_MATRIX.csv`](CLAIM_EVIDENCE_MATRIX.csv) | End-to-end mapping from manuscript claims (`CLM-01`–`CLM-09`) to summary JSONs and traceability IDs |
| [`RESULT_TRACEABILITY.csv`](RESULT_TRACEABILITY.csv) | Row-level traceability index (`142` records) across pre-registered runs and sanity checks |

## Quick Verification: Lean 4 Formalization

Requires Lean `v4.16.0` (matching [`formal/lean-toolchain`](formal/lean-toolchain), zero external Mathlib/Lake dependencies):

```bash
cd formal
lake build && lake exe verify_formal
```

### Identifier Mapping (Lean 4 Code vs. Paper)
- `backendA`, `backendB`, `backendC` $\leftrightarrow$ naive three-valued SQL translation ($\mathcal{C}_{\mathrm{3VL}}$), empty-string coercion ($\mathcal{C}_{\mathrm{str}}$), and our `COALESCE` null-safe scheme ($\mathcal{C}_{\mathrm{safe}}$) in Theorem 1.
- `gate1`, `gate3` $\leftrightarrow$ Stage 1 and Stage 3 of the three-stage deterministic admission gate.
- `execLedger` $\leftrightarrow$ defender-owned runtime execution record ($\mathcal{L}_{\mathrm{exec}}$).
- `phantom` / `zombie` $\leftrightarrow$ unexecuted targets and schema-disabled rules.
- `SigmaSqlEquiv.lean` models string match predicates as opaque functions `Val -> Bool`; SQL `LIKE` escaping and case folding over official SigmaHQ rules are differentially tested against Python's `pySigma` reference semantics in [`scripts/run_carrier_b2_sigma_null_audit.py`](scripts/run_carrier_b2_sigma_null_audit.py).

## Upstream Datasets & Exclusion Notes

To respect third-party licenses and repository size limits, copyrighted third-party PDFs, local GGUF model weights, and bulk raw telemetry archives are excluded and can be obtained directly from their upstream sources:

- **Official SigmaHQ Rules**: [`SigmaHQ/sigma`](https://github.com/SigmaHQ/sigma) (evaluated at upstream commit `876eb7b8cfbc`, Detection Rule License DRL 1.1)
- **OTRF Security Datasets**: [`OTRF/Security-Datasets`](https://github.com/OTRF/Security-Datasets)
- **pySigma Reference Specification**: [`SigmaHQ/pySigma`](https://github.com/SigmaHQ/pySigma)
- **OpenSec Closed-Loop SOC Environment**: Evaluated per Barnes et al. (2026) with pinned local Ollama `0.31.1` open-weight checkpoints (`temperature = 0.0`, `seed = 42`).

## License

Code, formalization scripts, and original coding tables in this repository are released under the [MIT License](LICENSE). Third-party rule definitions and datasets remain subject to their respective upstream licenses (e.g., DRL 1.1 for SigmaHQ).
