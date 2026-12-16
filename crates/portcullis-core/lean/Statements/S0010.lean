import PortcullisCoreIFC.Funs

/-!
# S0010: one adversarial source anywhere in a session closes the shell

Guarantee `exec.bashexec-refuses-when-tainted` (README: "Against that
adversary the session is tainted, so `BashExec` refuses the spawn outright").
The flow check (`check_flow`, `crates/nucleus-ifc-kernel/src/flow.rs`, rule 3)
denies a sink when the session's integrity is below the sink's
`required_integrity`, and `SinkClass::BashExec.required_integrity()` is
`Untrusted` (`crates/nucleus-ifc-kernel/src/ifc_ops.rs`). The session's
integrity is the meet of what it has observed.

The claim is over the Aeneas extraction of
`crates/nucleus-ifc-kernel/src/extracted/ifc_integrity.rs` (library
`PortcullisCoreIFC`): its `irun_step` and `iflows_to`, which the Rust tests in
that file bind to the integrity axis of `IFCLabel::{join, flows_to}` by
exhaustive case analysis. The fold over the observed sources is written here,
calling the extracted `irun_step` at each step, as
`IntegrityNoninterferenceExtracted.irun` does (Aeneas does not extract the
runtime's loop). The `Untrusted` ceiling is the `BashExec` requirement, read
from `ifc_ops.rs`; that mapping is not extracted.

## What is new here

`IntegrityNoninterferenceExtracted.integrity_sink_never_admitted` covers a
session whose *starting* integrity is already below the ceiling. This claim
covers an adversarial source at *any* position of the sequence, after any
number of trusted ones, which is what an agent run looks like: a clean start,
then a fetch.

## Why it holds

Each step is a meet (the less trusted of the two), so integrity never rises;
the step at the adversarial source sets it to `Adversarial`, the bottom; every
later step keeps it there; and `Adversarial` does not flow to `Untrusted`.

`claim` is a `def … : Prop`, not a theorem, so nothing depends on it and the
axiom audit is unaffected. It is row `S0010` of `open-statements.toml` at the
repository root; see `Statements/README.md`. Once the row is `posted`, nothing
in this module or in the claim's closure may change.
-/

namespace Statements.S0010

open Aeneas.Std Result nucleus_ifc_kernel

/-- The extracted integrity level. -/
abbrev IL := extracted.ifc_integrity.IntegLevel

/-- The session's integrity after observing `sources` in order, from `start`,
one extracted `irun_step` per source. -/
def run : List IL → IL → Result IL
  | [], eff => ok eff
  | src :: rest, eff => do
    let next ← extracted.ifc_integrity.irun_step eff src
    run rest next

/-- If the session started adversarial, or observed an adversarial source at
any point, its integrity does not flow to `BashExec`'s `Untrusted` ceiling. -/
def claim : Prop :=
  ∀ (sources : List IL) (start : IL),
    (start = .Adversarial ∨ extracted.ifc_integrity.IntegLevel.Adversarial ∈ sources) →
      ∃ final : IL, run sources start = ok final ∧
        extracted.ifc_integrity.iflows_to final .Untrusted = ok false

/-! ## The claim is not vacuous

Closed instances, checked on every build. They add no declaration, so the
statement's export is unchanged by them. -/

/-- A trusted start, a trusted source, then one adversarial one: adversarial,
and it does not flow to `Untrusted`. -/
example : run [.Trusted, .Adversarial, .Trusted] .Trusted = ok .Adversarial := by
  simp +decide only [run, ite_true, ite_false,
      extracted.ifc_integrity.irun_step,
      extracted.ifc_integrity.imeet,
      extracted.ifc_integrity.irank,
      bind_ok]
example : extracted.ifc_integrity.iflows_to .Adversarial .Untrusted = ok false := by
  simp only [extracted.ifc_integrity.iflows_to,
      extracted.ifc_integrity.irank,
      bind_ok]
  rfl

/-- With no adversarial source, an untrusted session still flows to
`Untrusted`: the claim's hypothesis is what refuses the shell. -/
example : run [.Trusted, .Untrusted] .Trusted = ok .Untrusted := by
  simp +decide only [run, ite_true, ite_false,
      extracted.ifc_integrity.irun_step,
      extracted.ifc_integrity.imeet,
      extracted.ifc_integrity.irank,
      bind_ok]
example : extracted.ifc_integrity.iflows_to .Untrusted .Untrusted = ok true := by
  simp only [extracted.ifc_integrity.iflows_to,
      extracted.ifc_integrity.irank,
      bind_ok]
  rfl

end Statements.S0010
