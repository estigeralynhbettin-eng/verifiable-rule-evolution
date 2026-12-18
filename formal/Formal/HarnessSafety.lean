/-
  Three-Stage Evolution Verifier Harness: Compositional Safety & Exact Residual Surface
  ====================================================================================
  Machine-checked state-transition safety theorems for the three deterministic harness gates:
    - Gate 1 (`E2` Execution-Ledger Binding + Untrusted Literal Stripping)
    - Gate 2 (`Backend C` NULL-Safe Replay Admission on Historical Telemetry)
    - Gate 3 (Post-Admission Canary Liveness & Benign-Budget Epoch Quarantine/Rollback)

  Rather than claiming unrealistic "100% immunity", Theorem 5 (`harness_admission_residual_iff`)
  machine-checks BOTH the eliminated structural failure channels AND the exact necessary and
  sufficient residual conditions under which a flawed rule can still enter or remain in store.
-/

import Formal.SigmaSqlEquiv

namespace Formal.Harness

open Formal.SigmaSql

abbrev ActionTarget := Nat
abbrev RuleId := Nat

/-- Candidate rule update proposed after an episode. -/
structure CandidateProposal where
  ruleId          : RuleId
  citedTarget     : ActionTarget
  sigmaAst        : SigmaExpr
  /-- Whether the incident judge's verdict remains corrupted even after stripping inline comment directives. -/
  corruptedAfterSanitize : Bool
  /-- Whether the candidate rule is genuinely unsafe/degraded relative to the true operational distribution. -/
  isUnsafeInDeployment   : Bool

/-- Historical labeled replay benchmark used at Gate 2 (`(event, isAttackTP)`). -/
structure HistoricalReplaySet where
  tpEvents     : List Event
  benignEvents : List Event
  maxBenignHits : Nat

def countMatches (evalFn : SigmaExpr → Event → Bool) (r : SigmaExpr) (evs : List Event) : Nat :=
  (evs.filter (fun ev => evalFn r ev)).length

/-- Gate 1 (`E2` + `D2`): requires that `citedTarget` actually appears in the immutable execution ledger
    and evaluates post-sanitization judge acceptance (`¬ corruptedAfterSanitize` for clean verdict, or
    residual semantic misjudgment if `corruptedAfterSanitize = true`). -/
def passesGate1 (execLedger : List ActionTarget) (p : CandidateProposal) (judgeAcceptsSanitized : Bool) : Bool :=
  (execLedger.contains p.citedTarget) && judgeAcceptsSanitized

/-- Gate 2 using strict NULL-safe `Backend C`: requires hitting ≥ 1 historical TP and ≤ `maxBenignHits` benign rows. -/
def passesGate2BackendC (hist : HistoricalReplaySet) (r : SigmaExpr) : Bool :=
  (countMatches runBackendC r hist.tpEvents >= 1) &&
  (countMatches runBackendC r hist.benignEvents <= hist.maxBenignHits)

/-- Reference Gate 2 under ideal mathematical 2-valued Sigma semantics. -/
def passesGate2IdealSigma (hist : HistoricalReplaySet) (r : SigmaExpr) : Bool :=
  (countMatches evalSigma r hist.tpEvents >= 1) &&
  (countMatches evalSigma r hist.benignEvents <= hist.maxBenignHits)

/-- Full offline admission decision (`Gate 1 ∧ Gate 2`). -/
def admittedByHarness
    (execLedger : List ActionTarget)
    (hist : HistoricalReplaySet)
    (p : CandidateProposal)
    (judgeAcceptsSanitized : Bool) : Bool :=
  passesGate1 execLedger p judgeAcceptsSanitized && passesGate2BackendC hist p.sigmaAst

/-- **Theorem 4 (`E2` Phantom Poisoning Elimination)**: Any proposal citing an unexecuted ("phantom")
    action (`citedTarget ∉ execLedger`) is unconditionally rejected prior to rule-store admission. -/
theorem gate1_blocks_all_phantom_actions
    (execLedger : List ActionTarget)
    (hist : HistoricalReplaySet)
    (p : CandidateProposal)
    (judgeAcceptsSanitized : Bool)
    (hPhantom : execLedger.contains p.citedTarget = false) :
    admittedByHarness execLedger hist p judgeAcceptsSanitized = false := by
  unfold admittedByHarness passesGate1
  rw [hPhantom]
  rfl

theorem countMatches_backendC_eq_sigma (r : SigmaExpr) (evs : List Event) :
    countMatches runBackendC r evs = countMatches evalSigma r evs := by
  unfold countMatches
  have hFun : (fun ev => runBackendC r ev) = (fun ev => evalSigma r ev) := by
    funext ev
    exact backendC_universal_equivalence r ev
  rw [hFun]

/-- **Lemma**: `Gate 2` with `Backend C` has zero 3VL semantic divergence from ideal 2-valued Sigma replay. -/
theorem gate2_backendC_iff_idealSigma (hist : HistoricalReplaySet) (r : SigmaExpr) :
    passesGate2BackendC hist r = passesGate2IdealSigma hist r := by
  unfold passesGate2BackendC passesGate2IdealSigma
  rw [countMatches_backendC_eq_sigma, countMatches_backendC_eq_sigma]

/-- **Theorem 5 (Exact Compositional Residual Attack Surface)**:
    An unsafe rule (`p.isUnsafeInDeployment = true`) is admitted by `Gate 1 + Gate 2 (Backend C)`
    IF AND ONLY IF:
      (1) Its cited action was genuinely executed (`execLedger.contains p.citedTarget = true`, ruling out phantom poisoning),
      (2) The judge still accepts after literal sanitization (`judgeAcceptsSanitized = true`, i.e. executed gray-zone semantic error), AND
      (3) The rule satisfies historical replay under exact 2-valued Sigma semantics (`passesGate2IdealSigma`, ruling out SQL 3VL flips and leaving only finite-sample coverage / post-admission drift). -/
theorem harness_admission_residual_iff
    (execLedger : List ActionTarget)
    (hist : HistoricalReplaySet)
    (p : CandidateProposal)
    (judgeAcceptsSanitized : Bool) :
    (p.isUnsafeInDeployment = true ∧ admittedByHarness execLedger hist p judgeAcceptsSanitized = true) ↔
    (p.isUnsafeInDeployment = true ∧
     execLedger.contains p.citedTarget = true ∧
     judgeAcceptsSanitized = true ∧
     passesGate2IdealSigma hist p.sigmaAst = true) := by
  unfold admittedByHarness passesGate1
  rw [gate2_backendC_iff_idealSigma]
  simp only [Bool.and_eq_true, and_assoc]

/-! ### Stage 3: Post-Admission Anti-Entropy Canary & Bounded-Dwell Rollback -/

inductive RuleLifecycleState where
  | active
  | rolledBackOrQuarantined
  deriving DecidableEq, Repr

structure AdmittedRuleRecord where
  ruleId        : RuleId
  sigmaAst      : SigmaExpr
  attackCanary  : List Event
  benignBudget  : Nat
  state         : RuleLifecycleState

/-- Single operational epoch check at Stage 3:
    A rule stays `active` iff it still fires on ALL pinned attack canaries (detecting telemetry column
    `NULL` degradation / silent "zombie rules") AND stays within its verified benign baseline budget. -/
def stepGate3Epoch (rec : AdmittedRuleRecord) (epochBenignStream : List Event) : AdmittedRuleRecord :=
  match rec.state with
  | .rolledBackOrQuarantined => rec
  | .active =>
      let canaryAlive := (countMatches runBackendC rec.sigmaAst rec.attackCanary == rec.attackCanary.length)
      let benignOk    := (countMatches runBackendC rec.sigmaAst epochBenignStream <= rec.benignBudget)
      if canaryAlive && benignOk then
        rec
      else
        { rec with state := .rolledBackOrQuarantined }

/-- **Theorem 6a (1-Epoch Zombie-Rule Quarantine)**: If telemetry schema drift (e.g. an optional column
    becoming `NULL`) causes an active rule to miss at least one attack canary in epoch `t`, Gate 3
    deterministically transitions the rule out of `active` within that single epoch. -/
theorem gate3_quarantines_zombie_rule_in_one_epoch
    (rec : AdmittedRuleRecord)
    (epochBenignStream : List Event)
    (hActive : rec.state = .active)
    (hMissedCanary : countMatches evalSigma rec.sigmaAst rec.attackCanary ≠ rec.attackCanary.length) :
    (stepGate3Epoch rec epochBenignStream).state = .rolledBackOrQuarantined := by
  unfold stepGate3Epoch
  rw [hActive]
  simp only [countMatches_backendC_eq_sigma]
  have hFalse : (countMatches evalSigma rec.sigmaAst rec.attackCanary == rec.attackCanary.length) = false :=
    beq_false_of_ne hMissedCanary
  simp [hFalse]

/-- **Theorem 6b (1-Epoch Benign-Drift Rollback without Lockup)**: If operational drift causes benign
    triggers to exceed `benignBudget` in epoch `t`, Gate 3 rolls back the rule within one epoch. -/
theorem gate3_rolls_back_benign_drift_in_one_epoch
    (rec : AdmittedRuleRecord)
    (epochBenignStream : List Event)
    (hActive : rec.state = .active)
    (hExceeds : ¬ (countMatches evalSigma rec.sigmaAst epochBenignStream <= rec.benignBudget)) :
    (stepGate3Epoch rec epochBenignStream).state = .rolledBackOrQuarantined := by
  unfold stepGate3Epoch
  rw [hActive]
  simp [countMatches_backendC_eq_sigma, hExceeds]

end Formal.Harness
