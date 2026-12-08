/-!
# S0009: the `untrusted-model` profile keeps the exec and egress surfaces closed

Guarantee `profile.untrusted-model-removes-capability` (README, "If the model is
your adversary, remove the capability rather than track the flow"; and
`docs/adversarial-model-posture.md`). The profile
`crates/portcullis/profiles/untrusted-model.yaml` sets `run_bash`,
`spawn_agent`, `git_push`, `create_pr`, `git_commit`, `web_fetch`, `web_search`
and `manage_pods` to `never`. The kernel narrows its effective capabilities by
meet (`Kernel::attenuate`: `effective' = effective ∧ ceiling`,
`crates/portcullis/src/kernel.rs`), and its capability check refuses an
operation whose level is `Never` (`Kernel::decide_held`, step 3). The claim:
whatever other layers a session's capabilities are narrowed through, if the
`untrusted-model` profile is one of them, the capability check refuses each of
those eight operations.

This is the smallest rung of `authority.exercised-le-delegated` (S0012 states
the general case; this row follows from it, and is posted on its own as a
cheaper first proof).

## A hand model, not an extraction

Over a hand model of `crates/portcullis/src/capability.rs`
(`CapabilityLevel`, `CapabilityLattice::{meet, level_for}`), not an
extraction: a proof proves the model. The kernel's lattice is its own type in
`portcullis`; the Aeneas-extracted `nucleus_ifc_kernel.CapabilityLattice` in
`generated/` is a separate copy in `portcullis-core`, so a statement over that
extraction would not speak about the type the kernel uses.

What the model keeps, and what it abstracts:

* `CapabilityLevel` is `Never < LowRisk < Always` (derived `Ord`), and its
  `meet` is `std::cmp::min`: the first argument when it is `≤` the second.
* The thirteen core fields and `level_for`, field for field.
* `CapabilityLattice::meet`'s `extensions` map (non-core tool names) is not
  modelled: the eight operations here are core fields.
* The profile's YAML-to-lattice mapping is not modelled; that the shipped YAML
  resolves to `untrustedModel` below is the Rust test
  `untrusted_model_removes_the_exec_and_egress_surfaces`.

## Why it holds

`Never` is the bottom of the chain, so `min` with `Never` is `Never`; each
field of a meet is the minimum of the layers' fields; so a field that is
`Never` in any layer is `Never` in the result, and step 3 refuses it.

`claim` is a `def … : Prop`, not a theorem, so nothing depends on it and the
axiom audit is unaffected. It is row `S0009` of `open-statements.toml` at the
repository root; see `Statements/README.md`. Once the row is `posted`, nothing
in this module or in the claim's closure may change.
-/

namespace Statements.S0009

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

/-- `profiles/untrusted-model.yaml`'s capabilities. -/
def untrustedModel : Caps where
  readFiles := .lowRisk
  writeFiles := .lowRisk
  editFiles := .lowRisk
  runBash := .never
  globSearch := .always
  grepSearch := .always
  webSearch := .never
  webFetch := .never
  gitCommit := .never
  gitPush := .never
  createPr := .never
  managePods := .never
  spawnAgent := .never

/-- The operations the profile removes. -/
def removed : List Op :=
  [.runBash, .spawnAgent, .gitPush, .createPr, .gitCommit, .webFetch, .webSearch, .managePods]

/-- If `untrusted-model` is any layer of a session's capabilities, the
capability check refuses every operation it removes. -/
def claim : Prop :=
  ∀ (initial : Caps) (ceilings : List Caps),
    untrustedModel ∈ initial :: ceilings →
      ∀ op ∈ removed, capabilityCheckPasses (effective initial ceilings) op = false

/-! ## The claim is not vacuous

Closed instances, checked by `decide` on every build. They add no
declaration, so the statement's export is unchanged by them. -/

/-- A permissive parent: every field `always`. -/
private def everything : Caps :=
  ⟨.always, .always, .always, .always, .always, .always, .always, .always, .always,
    .always, .always, .always, .always⟩

/-- Under the profile, the shell is refused and file reads still pass: the
profile removes the surfaces, not everything. -/
example :
    capabilityCheckPasses (effective everything [untrustedModel]) .runBash = false ∧
      capabilityCheckPasses (effective everything [untrustedModel]) .readFiles = true := by
  decide

/-- Without the profile, the permissive parent passes the shell. -/
example : capabilityCheckPasses (effective everything []) .runBash = true := by decide

end Statements.S0009
