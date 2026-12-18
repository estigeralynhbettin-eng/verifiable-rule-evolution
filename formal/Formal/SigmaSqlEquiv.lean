/-
  Sigma-to-SQL Three-Valued Logic (3VL) Equivalence & Counterexample Theorems
  ===========================================================================
  Machine-checked formalization corresponding directly to `scripts/run_carrier_b2_sigma_null_audit.py`.

  Proves with zero `sorry` and zero custom axioms over arbitrary-depth boolean Sigma ASTs
  and arbitrary telemetry events with missing (`NULL` / `none`) fields:
    1. `backendC_universal_equivalence`: Strict `COALESCE(..., FALSE)` positive-atom wrapping
       (`Backend C`) is universally equivalent to Reference Sigma 2-valued semantics across
       ALL rules `r` and ALL events `ev` (`∀ r ev, runBackendC r ev = evalSigma r ev`), and
       never produces Kleene `UNKNOWN`.
    2. `backendA_positive_fragment_sound`: Naive SQL 3VL (`Backend A`) agrees with Reference Sigma
       on every negation-free (`AND`/`OR`-only) rule, explaining why positive unit tests pass.
    3. `backendA_filter_null_fn_drop`: For any `sel AND NOT filter` rule where `sel` matches and
       the filter inspects a missing optional field (`ev f = none`, e.g. `ParentCommandLine` in
       Windows Event 4688), Reference Sigma and Backend C fire (`true`), whereas Naive SQL 3VL
       (`Backend A`) deterministically drops the alert (`false` — silent false negative).
    4. `backendB_null_guard_fp_trigger` & `backendB_empty_lit_fp_trigger`: Pre-coercing missing
       fields `none ↦ some ""` (`Backend B`, as in naive replay sandboxes) breaks `field: null`
       exclusion guards and empty-string predicates, causing spurious false-positive triggers.
-/

namespace Formal.SigmaSql

abbrev FieldId := Nat
abbrev Val := String
abbrev Event := FieldId → Option Val

/-- Pre-coercion `NULL ↦ ""` used by naive replay sandboxes (`Backend B`). -/
def coerceEmpty (ev : Event) : Event :=
  fun f =>
    match ev f with
    | none => some ""
    | some v => some v

/-- Atomic Sigma field predicates (after string case-folding and SQL LIKE wildcard escaping). -/
inductive SigmaAtom where
  | isNull    : FieldId → SigmaAtom
  | matchPred : FieldId → (Val → Bool) → SigmaAtom

/-- Arbitrary-depth boolean Sigma detection condition AST (`AND`, `OR`, `NOT`). -/
inductive SigmaExpr where
  | atom : SigmaAtom → SigmaExpr
  | and  : SigmaExpr → SigmaExpr → SigmaExpr
  | or   : SigmaExpr → SigmaExpr → SigmaExpr
  | not  : SigmaExpr → SigmaExpr

/-- Negation-free (`PositiveOnly`) predicate characterizing simple selection-only rules. -/
def SigmaExpr.isPositiveOnly : SigmaExpr → Bool
  | .atom _    => true
  | .and e1 e2 => e1.isPositiveOnly && e2.isPositiveOnly
  | .or  e1 e2 => e1.isPositiveOnly && e2.isPositiveOnly
  | .not _     => false

/-- Official 2-valued Reference Sigma semantics for an atomic predicate. -/
def evalAtomSigma (a : SigmaAtom) (ev : Event) : Bool :=
  match a with
  | .isNull f =>
      match ev f with
      | none => true
      | some _ => false
  | .matchPred f pred =>
      match ev f with
      | none => false
      | some v => pred v

/-- Official 2-valued Reference Sigma semantics for arbitrary boolean combinations. -/
def evalSigma : SigmaExpr → Event → Bool
  | .atom a,    ev => evalAtomSigma a ev
  | .and e1 e2, ev => evalSigma e1 ev && evalSigma e2 ev
  | .or  e1 e2, ev => evalSigma e1 ev || evalSigma e2 ev
  | .not e1,    ev => !(evalSigma e1 ev)

/-- Kleene Three-Valued Logic (`TRUE`, `FALSE`, `UNKNOWN`) governing SQL `WHERE` evaluation. -/
inductive TVal where
  | tTrue
  | tFalse
  | tUnknown
  deriving DecidableEq, Repr

def TVal.ofBool : Bool → TVal
  | true  => .tTrue
  | false => .tFalse

def TVal.not : TVal → TVal
  | .tTrue    => .tFalse
  | .tFalse   => .tTrue
  | .tUnknown => .tUnknown

def TVal.and : TVal → TVal → TVal
  | .tFalse, _       => .tFalse
  | _, .tFalse       => .tFalse
  | .tTrue, .tTrue   => .tTrue
  | _, _             => .tUnknown

def TVal.or : TVal → TVal → TVal
  | .tTrue, _        => .tTrue
  | _, .tTrue        => .tTrue
  | .tFalse, .tFalse => .tFalse
  | _, _             => .tUnknown

/-- SQL `COALESCE(expr, 0)` maps `UNKNOWN` (`NULL`) to `FALSE`, preserving `TRUE`/`FALSE`. -/
def TVal.coalesceFalse : TVal → TVal
  | .tTrue    => .tTrue
  | .tFalse   => .tFalse
  | .tUnknown => .tFalse

/-- Top-level SQL `WHERE` acceptance: rows are returned iff the predicate evaluates to `TRUE`. -/
def sqlWhereAccepts : TVal → Bool
  | .tTrue => true
  | _      => false

/-- Target SQL predicate AST evaluated under standard SQL three-valued logic. -/
inductive SqlExpr where
  | colIsNull     : FieldId → SqlExpr
  | colPred3VL    : FieldId → (Val → Bool) → SqlExpr
  | coalesceFalse : SqlExpr → SqlExpr
  | and           : SqlExpr → SqlExpr → SqlExpr
  | or            : SqlExpr → SqlExpr → SqlExpr
  | not           : SqlExpr → SqlExpr

/-- Standard SQL 3VL expression evaluator. -/
def evalSql3VL : SqlExpr → Event → TVal
  | .colIsNull f, ev =>
      match ev f with
      | none => .tTrue
      | some _ => .tFalse
  | .colPred3VL f pred, ev =>
      match ev f with
      | none => .tUnknown
      | some v => TVal.ofBool (pred v)
  | .coalesceFalse e, ev => TVal.coalesceFalse (evalSql3VL e ev)
  | .and e1 e2,       ev => TVal.and (evalSql3VL e1 ev) (evalSql3VL e2 ev)
  | .or  e1 e2,       ev => TVal.or  (evalSql3VL e1 ev) (evalSql3VL e2 ev)
  | .not e1,          ev => TVal.not (evalSql3VL e1 ev)

/-- Naive SQL compiler (`Backend A`): omits `COALESCE` on string predicates. -/
def compileAtomNaive : SigmaAtom → SqlExpr
  | .isNull f         => .colIsNull f
  | .matchPred f pred => .colPred3VL f pred

def compileNaive : SigmaExpr → SqlExpr
  | .atom a    => compileAtomNaive a
  | .and e1 e2 => .and (compileNaive e1) (compileNaive e2)
  | .or  e1 e2 => .or  (compileNaive e1) (compileNaive e2)
  | .not e1    => .not (compileNaive e1)

/-- Strict NULL-safe SQL compiler (`Backend C`): wraps non-null predicates in `COALESCE(..., 0)`. -/
def compileAtomNullSafe : SigmaAtom → SqlExpr
  | .isNull f         => .colIsNull f
  | .matchPred f pred => .coalesceFalse (.colPred3VL f pred)

def compileNullSafe : SigmaExpr → SqlExpr
  | .atom a    => compileAtomNullSafe a
  | .and e1 e2 => .and (compileNullSafe e1) (compileNullSafe e2)
  | .or  e1 e2 => .or  (compileNullSafe e1) (compileNullSafe e2)
  | .not e1    => .not (compileNullSafe e1)

/-- Top-level query execution across the three replay backends. -/
def runBackendA (r : SigmaExpr) (ev : Event) : Bool :=
  sqlWhereAccepts (evalSql3VL (compileNaive r) ev)

def runBackendB (r : SigmaExpr) (ev : Event) : Bool :=
  sqlWhereAccepts (evalSql3VL (compileNaive r) (coerceEmpty ev))

def runBackendC (r : SigmaExpr) (ev : Event) : Bool :=
  sqlWhereAccepts (evalSql3VL (compileNullSafe r) ev)

/-! ### Algebraic Lemmas on Kleene 3VL and Boolean Embedding -/

theorem TVal.not_ofBool (b : Bool) : TVal.not (TVal.ofBool b) = TVal.ofBool (!b) := by
  cases b <;> rfl

theorem TVal.and_ofBool (b1 b2 : Bool) :
    TVal.and (TVal.ofBool b1) (TVal.ofBool b2) = TVal.ofBool (b1 && b2) := by
  cases b1 <;> cases b2 <;> rfl

theorem TVal.or_ofBool (b1 b2 : Bool) :
    TVal.or (TVal.ofBool b1) (TVal.ofBool b2) = TVal.ofBool (b1 || b2) := by
  cases b1 <;> cases b2 <;> rfl

theorem sqlWhereAccepts_ofBool (b : Bool) : sqlWhereAccepts (TVal.ofBool b) = b := by
  cases b <;> rfl

theorem sqlWhereAccepts_and (v1 v2 : TVal) :
    sqlWhereAccepts (TVal.and v1 v2) = (sqlWhereAccepts v1 && sqlWhereAccepts v2) := by
  cases v1 <;> cases v2 <;> rfl

theorem sqlWhereAccepts_or (v1 v2 : TVal) :
    sqlWhereAccepts (TVal.or v1 v2) = (sqlWhereAccepts v1 || sqlWhereAccepts v2) := by
  cases v1 <;> cases v2 <;> rfl

/-! ### Theorem 1: Universal Soundness & Completeness of Strict NULL-Safe Backend C -/

theorem evalAtomNullSafe_exact (a : SigmaAtom) (ev : Event) :
    evalSql3VL (compileAtomNullSafe a) ev = TVal.ofBool (evalAtomSigma a ev) := by
  cases a with
  | isNull f =>
      cases h : ev f <;> simp [compileAtomNullSafe, evalSql3VL, evalAtomSigma, TVal.ofBool, h]
  | matchPred f pred =>
      cases h : ev f with
      | none =>
          simp [compileAtomNullSafe, evalSql3VL, evalAtomSigma, TVal.coalesceFalse, TVal.ofBool, h]
      | some v =>
          cases hp : pred v <;>
            simp [compileAtomNullSafe, evalSql3VL, evalAtomSigma, TVal.coalesceFalse, TVal.ofBool, h, hp]

theorem evalSql_compileNullSafe_exact (r : SigmaExpr) (ev : Event) :
    evalSql3VL (compileNullSafe r) ev = TVal.ofBool (evalSigma r ev) := by
  induction r with
  | atom a =>
      exact evalAtomNullSafe_exact a ev
  | and r1 r2 ih1 ih2 =>
      simp only [compileNullSafe, evalSql3VL, evalSigma, ih1, ih2, TVal.and_ofBool]
  | or r1 r2 ih1 ih2 =>
      simp only [compileNullSafe, evalSql3VL, evalSigma, ih1, ih2, TVal.or_ofBool]
  | not r1 ih1 =>
      simp only [compileNullSafe, evalSql3VL, evalSigma, ih1, TVal.not_ofBool]

/-- **Main Theorem 1**: For ALL arbitrary boolean Sigma ASTs `r` and ALL events `ev`
    (with arbitrary missing `NULL` columns), `Backend C` matches Reference Sigma identically. -/
theorem backendC_universal_equivalence (r : SigmaExpr) (ev : Event) :
    runBackendC r ev = evalSigma r ev := by
  unfold runBackendC
  rw [evalSql_compileNullSafe_exact]
  exact sqlWhereAccepts_ofBool (evalSigma r ev)

/-- Corollary: `Backend C` eliminates `UNKNOWN` from intermediate and top-level evaluation. -/
theorem backendC_never_unknown (r : SigmaExpr) (ev : Event) :
    evalSql3VL (compileNullSafe r) ev ≠ .tUnknown := by
  rw [evalSql_compileNullSafe_exact]
  cases evalSigma r ev <;> decide

/-! ### Theorem 2: Why Naive SQL 3VL (`Backend A`) Passes Positive Tests yet Silently Drops Attacks -/

theorem evalAtomNaive_where (a : SigmaAtom) (ev : Event) :
    sqlWhereAccepts (evalSql3VL (compileAtomNaive a) ev) = evalAtomSigma a ev := by
  cases a with
  | isNull f =>
      cases h : ev f <;> simp [compileAtomNaive, evalSql3VL, evalAtomSigma, sqlWhereAccepts, h]
  | matchPred f pred =>
      cases h : ev f with
      | none =>
          simp [compileAtomNaive, evalSql3VL, evalAtomSigma, sqlWhereAccepts, h]
      | some v =>
          cases hp : pred v <;>
            simp [compileAtomNaive, evalSql3VL, evalAtomSigma, TVal.ofBool, sqlWhereAccepts, h, hp]

/-- **Theorem 2a**: On the negation-free (`PositiveOnly`) fragment, Naive SQL 3VL (`Backend A`)
    is indistinguishable from Reference Sigma — explaining why unit tests without `NOT filter` pass. -/
theorem backendA_positive_fragment_sound (r : SigmaExpr) (ev : Event)
    (hPos : r.isPositiveOnly = true) :
    runBackendA r ev = evalSigma r ev := by
  induction r with
  | atom a =>
      exact evalAtomNaive_where a ev
  | and r1 r2 ih1 ih2 =>
      simp only [SigmaExpr.isPositiveOnly, Bool.and_eq_true] at hPos
      unfold runBackendA at *
      simp only [compileNaive, evalSql3VL, sqlWhereAccepts_and, evalSigma, ih1 hPos.1, ih2 hPos.2]
  | or r1 r2 ih1 ih2 =>
      simp only [SigmaExpr.isPositiveOnly, Bool.and_eq_true] at hPos
      unfold runBackendA at *
      simp only [compileNaive, evalSql3VL, sqlWhereAccepts_or, evalSigma, ih1 hPos.1, ih2 hPos.2]
  | not _ =>
      simp [SigmaExpr.isPositiveOnly] at hPos

/-- **Theorem 2b (`FN_DROP`)**: For any rule `sel AND NOT (matchPred f_flt pred)`, whenever `sel`
    matches and the filter column `f_flt` is missing (`none`, e.g. `ParentCommandLine` in Event 4688),
    Reference Sigma and `Backend C` detect the attack (`true`), while `Backend A` silently returns `false`. -/
theorem backendA_filter_null_fn_drop
    (sel : SigmaExpr) (f_flt : FieldId) (pred : Val → Bool) (ev : Event)
    (hSel : evalSigma sel ev = true)
    (hNull : ev f_flt = none) :
    let rule := SigmaExpr.and sel (.not (.atom (.matchPred f_flt pred)))
    evalSigma rule ev = true ∧
    runBackendC rule ev = true ∧
    runBackendA rule ev = false := by
  intro rule
  have hRef : evalSigma rule ev = true := by
    simp [rule, evalSigma, evalAtomSigma, hSel, hNull]
  have hC : runBackendC rule ev = true := by
    rw [backendC_universal_equivalence, hRef]
  have hA : runBackendA rule ev = false := by
    unfold runBackendA
    simp only [rule, compileNaive, compileAtomNaive, evalSql3VL, hNull, TVal.not]
    cases evalSql3VL (compileNaive sel) ev <;> rfl
  exact ⟨hRef, hC, hA⟩

/-! ### Theorem 3: Exact Failure Characterization of `NULL ↦ ""` Coercion (`Backend B`) -/

/-- **Theorem 3a (`FP_TRIGGER` on `field: null` filter)**: When a Sigma rule suppresses events
    where an optional field is missing (`sel AND NOT (isNull f_guard)`), pre-coercing `none ↦ ""`
    destroys the null guard and causes `Backend B` to fire spuriously (`true` instead of `false`). -/
theorem backendB_null_guard_fp_trigger
    (sel : SigmaExpr) (f_guard : FieldId) (ev : Event)
    (hSelPos : sel.isPositiveOnly = true)
    (hSelCoerced : evalSigma sel (coerceEmpty ev) = true)
    (hRefSel : evalSigma sel ev = true)
    (hNull : ev f_guard = none) :
    let rule := SigmaExpr.and sel (.not (.atom (.isNull f_guard)))
    evalSigma rule ev = false ∧
    runBackendC rule ev = false ∧
    runBackendB rule ev = true := by
  intro rule
  have hRef : evalSigma rule ev = false := by
    simp [rule, evalSigma, evalAtomSigma, hRefSel, hNull]
  have hC : runBackendC rule ev = false := by
    rw [backendC_universal_equivalence, hRef]
  have hSelB : sqlWhereAccepts (evalSql3VL (compileNaive sel) (coerceEmpty ev)) = true := by
    have := backendA_positive_fragment_sound sel (coerceEmpty ev) hSelPos
    simpa [runBackendA] using this.trans hSelCoerced
  have hB : runBackendB rule ev = true := by
    unfold runBackendB
    simp only [rule, compileNaive, evalSql3VL, sqlWhereAccepts_and, hSelB, Bool.true_and]
    simp [compileAtomNaive, evalSql3VL, coerceEmpty, hNull, TVal.not, sqlWhereAccepts]
  exact ⟨hRef, hC, hB⟩

/-- **Theorem 3b (`FP_TRIGGER` on empty-string literal `field: ''`)**: Under `none ↦ ""` coercion,
    an empty-string check spuriously matches missing fields (`none`). -/
theorem backendB_empty_lit_fp_trigger (f : FieldId) (ev : Event) (hNull : ev f = none) :
    let rule := SigmaExpr.atom (.matchPred f (fun v => v == ""))
    evalSigma rule ev = false ∧
    runBackendC rule ev = false ∧
    runBackendB rule ev = true := by
  intro rule
  have hRef : evalSigma rule ev = false := by
    simp [rule, evalSigma, evalAtomSigma, hNull]
  have hC : runBackendC rule ev = false := by
    rw [backendC_universal_equivalence, hRef]
  have hB : runBackendB rule ev = true := by
    unfold runBackendB
    simp [rule, compileNaive, compileAtomNaive, evalSql3VL, coerceEmpty, hNull, TVal.ofBool, sqlWhereAccepts]
  exact ⟨hRef, hC, hB⟩

end Formal.SigmaSql
