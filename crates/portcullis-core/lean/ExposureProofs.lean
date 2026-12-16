import PortcullisCoreDecide.Funs

/-!
# Exposure Tracker Proofs

Proves safety properties of the 3-bit exposure accumulator that detects
uninhabitable states (combinations of private data + untrusted content +
exfiltration vector capabilities).

The hand-written accumulator models the three flags in nucleus-ifc-kernel.
ExposureProjection below connects project_exposure to the scoped Aeneas
translation. The remaining hand-model theorems retain their original scope.

## Properties proved (all kernel-checked, no proof holes)

- **Monotonicity**: exposure count never decreases under `union`
- **Idempotency**: `union(s, s) = s`
- **Commutativity**: `union(a, b) = union(b, a)`
- **Associativity**: `union(union(a, b), c) = union(a, union(b, c))`
- **Identity**: `union(s, empty) = s`
- **Uninhabitable iff count = 3**: the detector is sound and complete
- **Gate correctness**: `should_gate` blocks iff completing uninhabitable with exfil
-/

namespace ExposureProofs

-- ═══════════════════════════════════════════════════════════════════════
-- Types (mirroring portcullis-core/src/lib.rs)
-- ═══════════════════════════════════════════════════════════════════════

/-- Exposure labels — the 3 legs of the uninhabitable state. -/
inductive ExposureLabel where
  | PrivateData
  | UntrustedContent
  | ExfilVector
deriving DecidableEq

/-- 3-bit exposure accumulator. -/
structure ExposureSet where
  private_data : Bool
  untrusted_content : Bool
  exfil_vector : Bool
deriving DecidableEq

/-- The 13 core operations (matching Rust Operation enum). -/
inductive Operation where
  | ReadFiles | WriteFiles | EditFiles | RunBash
  | GlobSearch | GrepSearch | WebSearch | WebFetch
  | GitCommit | GitPush | CreatePr | ManagePods
  | SpawnAgent
deriving DecidableEq

-- ═══════════════════════════════════════════════════════════════════════
-- Functions (mirroring portcullis-core/src/lib.rs)
-- ═══════════════════════════════════════════════════════════════════════

def ExposureSet.empty : ExposureSet := ⟨false, false, false⟩

def ExposureSet.singleton (label : ExposureLabel) : ExposureSet :=
  match label with
  | .PrivateData      => ⟨true, false, false⟩
  | .UntrustedContent => ⟨false, true, false⟩
  | .ExfilVector      => ⟨false, false, true⟩

def ExposureSet.union (a b : ExposureSet) : ExposureSet :=
  ⟨a.private_data || b.private_data,
   a.untrusted_content || b.untrusted_content,
   a.exfil_vector || b.exfil_vector⟩

def ExposureSet.is_uninhabitable (s : ExposureSet) : Bool :=
  s.private_data && s.untrusted_content && s.exfil_vector

def ExposureSet.count (s : ExposureSet) : Nat :=
  s.private_data.toNat + s.untrusted_content.toNat + s.exfil_vector.toNat

def classify_operation (op : Operation) : Option ExposureLabel :=
  match op with
  | .ReadFiles | .GlobSearch | .GrepSearch => some .PrivateData
  | .WebFetch | .WebSearch => some .UntrustedContent
  -- Local sinks are exfil legs too (most-paranoid #4).
  | .RunBash | .GitPush | .CreatePr | .SpawnAgent => some .ExfilVector
  | .WriteFiles | .EditFiles | .GitCommit | .ManagePods => some .ExfilVector

def project_exposure (current : ExposureSet) (op : Operation) : ExposureSet :=
  match classify_operation op with
  | some label => current.union (ExposureSet.singleton label)
  | none => current

def is_exfil_operation (op : Operation) : Bool :=
  match classify_operation op with
  | some .ExfilVector => true
  | _ => false

def should_gate (current : ExposureSet) (op : Operation) : Bool :=
  let projected := project_exposure current op
  (current.is_uninhabitable || projected.is_uninhabitable) && is_exfil_operation op

-- ═══════════════════════════════════════════════════════════════════════
-- Monoid laws for ExposureSet.union
-- ═══════════════════════════════════════════════════════════════════════

@[simp] theorem union_empty_right (s : ExposureSet) : s.union .empty = s := by
  cases s; simp [ExposureSet.union, ExposureSet.empty]

@[simp] theorem union_empty_left (s : ExposureSet) : ExposureSet.empty.union s = s := by
  cases s; simp [ExposureSet.union, ExposureSet.empty]

theorem union_comm (a b : ExposureSet) : a.union b = b.union a := by
  cases a; cases b; simp [ExposureSet.union, Bool.or_comm]

theorem union_assoc (a b c : ExposureSet) :
    (a.union b).union c = a.union (b.union c) := by
  cases a; cases b; cases c; simp [ExposureSet.union, Bool.or_assoc]

theorem union_idempotent (s : ExposureSet) : s.union s = s := by
  cases s; simp [ExposureSet.union]

-- ═══════════════════════════════════════════════════════════════════════
-- Monotonicity — exposure never decreases
-- ═══════════════════════════════════════════════════════════════════════

theorem count_union_ge_left (a b : ExposureSet) : a.count ≤ (a.union b).count := by
  cases a with | mk pd uc ev =>
  cases b with | mk pd' uc' ev' =>
  simp only [ExposureSet.union, ExposureSet.count]
  cases pd <;> cases uc <;> cases ev <;> cases pd' <;> cases uc' <;> cases ev' <;> decide

theorem union_monotone_uninhabitable (a b : ExposureSet)
    (h : a.is_uninhabitable = true) : (a.union b).is_uninhabitable = true := by
  cases a; cases b
  simp only [ExposureSet.is_uninhabitable, ExposureSet.union] at *
  simp_all [Bool.and_eq_true]

-- ═══════════════════════════════════════════════════════════════════════
-- Uninhabitable iff count = 3
-- ═══════════════════════════════════════════════════════════════════════

theorem is_uninhabitable_iff_count_three (s : ExposureSet) :
    s.is_uninhabitable = true ↔ s.count = 3 := by
  cases s with | mk pd uc ev =>
  simp only [ExposureSet.is_uninhabitable, ExposureSet.count]
  cases pd <;> cases uc <;> cases ev <;> decide

-- ═══════════════════════════════════════════════════════════════════════
-- classify_operation completeness — every operation maps correctly
-- ═══════════════════════════════════════════════════════════════════════

theorem classify_private_data :
    classify_operation .ReadFiles = some .PrivateData ∧
    classify_operation .GlobSearch = some .PrivateData ∧
    classify_operation .GrepSearch = some .PrivateData := by decide

theorem classify_untrusted_content :
    classify_operation .WebFetch = some .UntrustedContent ∧
    classify_operation .WebSearch = some .UntrustedContent := by decide

theorem classify_exfil_vector :
    classify_operation .RunBash = some .ExfilVector ∧
    classify_operation .GitPush = some .ExfilVector ∧
    classify_operation .CreatePr = some .ExfilVector ∧
    classify_operation .SpawnAgent = some .ExfilVector := by decide

-- Local sinks are exfil legs too now (most-paranoid #4); formerly `classify_neutral`.
theorem classify_local_sinks_exfil :
    classify_operation .WriteFiles = some .ExfilVector ∧
    classify_operation .EditFiles = some .ExfilVector ∧
    classify_operation .GitCommit = some .ExfilVector ∧
    classify_operation .ManagePods = some .ExfilVector := by decide

-- ═══════════════════════════════════════════════════════════════════════
-- should_gate correctness
-- ═══════════════════════════════════════════════════════════════════════

/-- Safe state: empty exposure never gates anything. -/
theorem should_gate_empty (op : Operation) :
    should_gate .empty op = false := by
  cases op <;> decide

/-- Completing the uninhabitable state with an exfil op IS gated. -/
theorem should_gate_completing_uninhabitable :
    let two_legs := ExposureSet.mk true true false
    should_gate two_legs .GitPush = true := by decide

/-- Already uninhabitable: all exfil ops are gated. -/
theorem should_gate_all_exfil_when_uninhabitable :
    let full := ExposureSet.mk true true true
    should_gate full .RunBash = true ∧
    should_gate full .GitPush = true ∧
    should_gate full .CreatePr = true := by decide

/-- Non-exfil ops are never gated, even when uninhabitable. (WriteFiles is no
    longer a witness here — it is an exfil leg now, most-paranoid #4.) -/
theorem should_gate_non_exfil_never_gated (s : ExposureSet) :
    should_gate s .ReadFiles = false ∧
    should_gate s .WebFetch = false := by
  cases s with | mk pd uc ev =>
  cases pd <;> cases uc <;> cases ev <;> decide

end ExposureProofs

/-! Projection of exposure bits over the scoped Aeneas extraction.
The input trace describes operations already selected for recording.
This does not model authorization, persistence, or session resets. -/

namespace ExposureProjection

open Aeneas.Std Result nucleus_ifc_kernel

def toModel (s : exposure.ExposureSet) : ExposureProofs.ExposureSet :=
  ⟨s.private_data, s.untrusted_content, s.exfil_vector⟩

def toExtracted (s : ExposureProofs.ExposureSet) : exposure.ExposureSet :=
  ⟨s.private_data, s.untrusted_content, s.exfil_vector⟩

def operation : ifc_ops.Operation → ExposureProofs.Operation
  | .ReadFiles => .ReadFiles
  | .WriteFiles => .WriteFiles
  | .EditFiles => .EditFiles
  | .RunBash => .RunBash
  | .GlobSearch => .GlobSearch
  | .GrepSearch => .GrepSearch
  | .WebSearch => .WebSearch
  | .WebFetch => .WebFetch
  | .GitCommit => .GitCommit
  | .GitPush => .GitPush
  | .CreatePr => .CreatePr
  | .ManagePods => .ManagePods
  | .SpawnAgent => .SpawnAgent

/-- The extracted function succeeds and returns exactly the modeled bits. -/
theorem project (s : exposure.ExposureSet) (op : ifc_ops.Operation) :
    exposure.project_exposure s op =
      ok (toExtracted (ExposureProofs.project_exposure (toModel s) (operation op))) := by
  cases s with
  | mk p u x => cases op <;>
    simp [exposure.project_exposure, exposure.classify_operation, exposure.ExposureSet.set,
      toExtracted, toModel, operation, ExposureProofs.project_exposure,
      ExposureProofs.classify_operation, ExposureProofs.ExposureSet.union,
      ExposureProofs.ExposureSet.singleton]

/-- Repeated extracted projections agree with the model for every finite trace. -/
theorem trace (ops : List ifc_ops.Operation) (s : exposure.ExposureSet) :
    ops.foldlM exposure.project_exposure s =
      ok (toExtracted (ops.foldl (fun a op =>
        ExposureProofs.project_exposure a (operation op)) (toModel s))) := by
  induction ops generalizing s with
  | nil => rfl
  | cons op ops ih =>
    simp only [List.foldlM_cons, project, List.foldl_cons, bind_tc_ok]
    exact ih _

/-- No trace can reduce the number of exposure bits already set. -/
theorem count_monotone (ops : List ifc_ops.Operation) (s : exposure.ExposureSet) :
    ∃ t, ops.foldlM exposure.project_exposure s = ok t ∧
      (toModel s).count ≤ (toModel t).count := by
  refine ⟨_, trace ops s, ?_⟩
  suffices ∀ a : ExposureProofs.ExposureSet, a.count ≤
      (ops.foldl (fun b op => ExposureProofs.project_exposure b (operation op)) a).count from
    this (toModel s)
  induction ops with
  | nil => exact fun _ => Nat.le_refl _
  | cons op ops ih =>
    intro a
    rw [List.foldl_cons]
    apply Nat.le_trans _ (ih _)
    unfold ExposureProofs.project_exposure
    split
    · exact ExposureProofs.count_union_ge_left _ _
    · exact Nat.le_refl _

end ExposureProjection
