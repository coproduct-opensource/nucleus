/-!
# S0011: output of a command that could reach the network taints the session

Guarantee `ifc.network-capable-run-taints` (README: bytes an agent obtains by
running a command "are observed when the command could reach the network …
fail-closed on input it cannot parse"). The decision is `CommandIngest`
(`crates/nucleus-tool-proxy/src/ingest.rs`): `classify` returns `Paranoid`
when `NUCLEUS_PARANOID_TOOL_IO=1`, and otherwise `of` maps the egress
classifier's verdict and the node's word about the workload's network to
`Local`, `External` or `NetworkUnreachable`; `labels_adversarial` is true for
`Paranoid` and `External`, and `observe_command_output` observes the output as
adversarial exactly then. The session's integrity is the meet of what it has
observed, starting `Trusted` (the operator's own prompt).

The claim: after a sequence of `run` results, the session is adversarial if and
only if one of them was observed — paranoid mode, or a command the classifier
flagged in a workload the node did not confirm as network-isolated.

## A hand model, not an extraction

Over a hand model of `CommandIngest::{classify, of, labels_adversarial}` and of
the integrity meet, not an extraction: a proof proves the model. What the model
abstracts:

* The classifier `portcullis::egress::analyze_egress` is a heuristic over
  command text and is not modelled: its verdict is an input (`Risk`). Its
  fail-closed handling of unparseable input lives in the classifier, so this
  row proves the rule applied to its verdict, not the heuristic.
* Only `run` results are modelled. Other ingest channels (`web_fetch`, file
  reads, memory recalls) taint the session too and are outside this row.
* The node-confirmed-isolated case (`NetworkUnreachable`) is modelled: such
  output is not labelled adversarial. The README sentence does not mention it;
  the code and its comment (#3493) do.

## Why it holds

Each observed output meets the session with `Adversarial`, the bottom; nothing
raises integrity; so the session is adversarial iff some output was observed.

`claim` is a `def … : Prop`, not a theorem, so nothing depends on it and the
axiom audit is unaffected. It is row `S0011` of `open-statements.toml` at the
repository root; see `Statements/README.md`. Once the row is `posted`, nothing
in this module or in the claim's closure may change.
-/

namespace Statements.S0011

/-- `portcullis::egress::EgressRisk`, without its payloads. -/
inductive Risk where
  | none
  | directEgress
  | scriptingEgress
  deriving DecidableEq

/-- `WorkloadNetwork`. -/
inductive Network where
  | nodeConfirmedIsolated
  | unconfirmed
  deriving DecidableEq

/-- `CommandIngest`, without its payloads. -/
inductive Ingest where
  | local
  | paranoid
  | external
  | networkUnreachable
  deriving DecidableEq

/-- `CommandIngest::classify`, with the environment variable as an input. -/
def classify (paranoidToolIo : Bool) (risk : Risk) (network : Network) : Ingest :=
  if paranoidToolIo then .paranoid
  else
    match risk, network with
    | .none, _ => .local
    | _, .unconfirmed => .external
    | _, .nodeConfirmedIsolated => .networkUnreachable

/-- `CommandIngest::labels_adversarial`. -/
def labelsAdversarial : Ingest → Bool
  | .paranoid => true
  | .external => true
  | _ => false

/-- One `run` result, as the ingest decision sees it. -/
structure RunResult where
  paranoidToolIo : Bool
  risk : Risk
  network : Network

/-- Whether `observe_command_output` observes this result as adversarial. -/
def observed (r : RunResult) : Bool := labelsAdversarial (classify r.paranoidToolIo r.risk r.network)

/-- `IntegLevel`, and the integrity meet (the less trusted wins). -/
inductive Integ where
  | adversarial
  | untrusted
  | trusted
  deriving DecidableEq

def Integ.rank : Integ → Nat
  | .adversarial => 0
  | .untrusted => 1
  | .trusted => 2

def Integ.meet (a b : Integ) : Integ := if a.rank ≤ b.rank then a else b

/-- The session's integrity after the `run` results, from the trusted prompt. -/
def session (runs : List RunResult) : Integ :=
  runs.foldl (fun acc r => if observed r then acc.meet .adversarial else acc) .trusted

/-- The session is adversarial exactly when some `run` result was observed:
paranoid mode, or a command the classifier flagged in a workload the node did
not confirm as network-isolated. -/
def claim : Prop :=
  ∀ runs : List RunResult,
    session runs = .adversarial ↔
      ∃ r ∈ runs, r.paranoidToolIo = true ∨ (r.risk ≠ .none ∧ r.network = .unconfirmed)

/-! ## The claim is not vacuous

Closed instances, checked by `decide` on every build. They add no
declaration, so the statement's export is unchanged by them. -/

/-- `cargo test`, then `curl` in an unconfirmed workload: adversarial. -/
example :
    session [⟨false, .none, .unconfirmed⟩, ⟨false, .directEgress, .unconfirmed⟩] = .adversarial := by
  decide

/-- `curl` in a VM the node confirmed has no network: not adversarial. -/
example : session [⟨false, .directEgress, .nodeConfirmedIsolated⟩] = .trusted := by decide

/-- Paranoid mode taints even a local command. -/
example : session [⟨true, .none, .nodeConfirmedIsolated⟩] = .adversarial := by decide

end Statements.S0011
