/-!
# S0012: exercised authority is at most delegated authority, on the capability axis

Guarantee `authority.exercised-le-delegated` (README: "Exercised authority ≼
delegated authority"). This row states its first piece, the capability axis:
the kernel narrows its effective capabilities by meet with each ceiling it is
given (`Kernel::attenuate`: `effective' = effective ∧ ceiling`,
`crates/portcullis/src/kernel.rs`), and its capability check refuses an
operation whose effective level is `Never` (`Kernel::decide_held`, step 3).
The claim: when the capability check passes for an operation, that
operation's effective level is at most its level in every layer it was
delegated through, and no layer had it at `Never`.

What the rest of the guarantee is, and why it is not this row: the other gates
of `decide_held` (isolation, time, budget, egress, admissibility, approval,
the flow gate) only ever deny, so they cannot raise exercised authority above
this axis; the other dimensions of `PermissionLattice` (paths, budget, time,
obligations) each need their own row, and a proof that `Kernel::decide`'s
Allow implies every gate passed needs a model of `decide_held` as a whole.
S0009 is this row's instance for the `untrusted-model` profile.

## A hand model, not an extraction

Over a hand model of `crates/portcullis/src/capability.rs`
(`CapabilityLevel`, `CapabilityLattice::{meet, level_for}`), not an
extraction: a proof proves the model. The kernel's lattice is its own type in
`portcullis`; the Aeneas-extracted `nucleus_ifc_kernel.CapabilityLattice` in
`generated/` is a separate copy in `portcullis-core`, so a statement over that
extraction would not speak about the type the kernel uses. The lattice's
`extensions` map (non-core tool names) is not modelled.

## Why it holds

Each field of a meet is the minimum of the layers' fields, so the effective
level is at most every layer's level; a level that is not `Never` is above
the bottom, so every layer's level is above it too.

`claim` is a `def … : Prop`, not a theorem, so nothing depends on it and the
axiom audit is unaffected. It is row `S0012` of `open-statements.toml` at the
repository root; see `Statements/README.md`. Once the row is `posted`, nothing
in this module or in the claim's closure may change.
-/

namespace Statements.S0012

/-- `CapabilityLevel`, in its derived order. -/
inductive Level where
  | never
  | lowRisk
  | always
  deriving DecidableEq

/-- The derived `Ord`'s discriminant. -/
def Level.rank : Level → Nat
  | .never => 0
  | .lowRisk => 1
  | .always => 2

/-- `CapabilityLevel::meet`: `std::cmp::min`. -/
def Level.meet (a b : Level) : Level := if a.rank ≤ b.rank then a else b

/-- `Operation`, the thirteen core operations. -/
inductive Op where
  | readFiles
  | writeFiles
  | editFiles
  | runBash
  | globSearch
  | grepSearch
  | webSearch
  | webFetch
  | gitCommit
  | gitPush
  | createPr
  | managePods
  | spawnAgent
  deriving DecidableEq

/-- `CapabilityLattice`, its core fields. -/
structure Caps where
  readFiles : Level
  writeFiles : Level
  editFiles : Level
  runBash : Level
  globSearch : Level
  grepSearch : Level
  webSearch : Level
  webFetch : Level
  gitCommit : Level
  gitPush : Level
  createPr : Level
  managePods : Level
  spawnAgent : Level

/-- `CapabilityLattice::level_for`. -/
def Caps.levelFor (c : Caps) : Op → Level
  | .readFiles => c.readFiles
  | .writeFiles => c.writeFiles
  | .editFiles => c.editFiles
  | .runBash => c.runBash
  | .globSearch => c.globSearch
  | .grepSearch => c.grepSearch
  | .webSearch => c.webSearch
  | .webFetch => c.webFetch
  | .gitCommit => c.gitCommit
  | .gitPush => c.gitPush
  | .createPr => c.createPr
  | .managePods => c.managePods
  | .spawnAgent => c.spawnAgent

/-- `CapabilityLattice::meet`, field by field. -/
def Caps.meet (a b : Caps) : Caps where
  readFiles := a.readFiles.meet b.readFiles
  writeFiles := a.writeFiles.meet b.writeFiles
  editFiles := a.editFiles.meet b.editFiles
  runBash := a.runBash.meet b.runBash
  globSearch := a.globSearch.meet b.globSearch
  grepSearch := a.grepSearch.meet b.grepSearch
  webSearch := a.webSearch.meet b.webSearch
  webFetch := a.webFetch.meet b.webFetch
  gitCommit := a.gitCommit.meet b.gitCommit
  gitPush := a.gitPush.meet b.gitPush
  createPr := a.createPr.meet b.createPr
  managePods := a.managePods.meet b.managePods
  spawnAgent := a.spawnAgent.meet b.spawnAgent

/-- The effective capabilities after `Kernel::attenuate` with each ceiling in
turn, starting from the initial lattice. -/
def effective (initial : Caps) (ceilings : List Caps) : Caps :=
  ceilings.foldl Caps.meet initial

/-- `Kernel::decide_held` step 3: the capability check passes unless the level
is `Never`. -/
def capabilityCheckPasses (c : Caps) (op : Op) : Bool := c.levelFor op != .never

/-- When the capability check passes, the operation's effective level is at
most its level in every delegated layer, and no layer had it at `Never`. -/
def claim : Prop :=
  ∀ (initial : Caps) (ceilings : List Caps) (op : Op),
    capabilityCheckPasses (effective initial ceilings) op = true →
      ∀ layer ∈ initial :: ceilings,
        ((effective initial ceilings).levelFor op).rank ≤ (layer.levelFor op).rank ∧
          layer.levelFor op ≠ .never

/-! ## The claim is not vacuous

Closed instances, checked by `decide` on every build. They add no
declaration, so the statement's export is unchanged by them. -/

private def uniform (l : Level) : Caps := ⟨l, l, l, l, l, l, l, l, l, l, l, l, l⟩

/-- An `always` parent narrowed by a `lowRisk` ceiling exercises `lowRisk`, and
the check passes. -/
example :
    (effective (uniform .always) [uniform .lowRisk]).levelFor .gitPush = .lowRisk ∧
      capabilityCheckPasses (effective (uniform .always) [uniform .lowRisk]) .gitPush = true := by
  decide

/-- One `never` layer anywhere in the chain fails the check. -/
example :
    capabilityCheckPasses
      (effective (uniform .always) [uniform .lowRisk, uniform .never, uniform .always]) .runBash
      = false := by
  decide

end Statements.S0012
