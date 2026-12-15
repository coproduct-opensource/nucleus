# From a label to a decision

Suppose an agent combines a public issue from an adversarial source with a
trusted repository secret. Can it publish the result? The answer depends on
five different questions. Each has its own representation and limits.

## IFC semilattice — what flows into the result?

The combined value is secret **and** adversarial. In the information-flow
order, raising confidentiality and lowering integrity both move toward a
more restrictive label. Joining the two inputs takes the maximum
confidentiality and minimum integrity.

[IFCSemilatticeProofs.lean](https://github.com/coproduct-opensource/nucleus/blob/main/crates/portcullis-core/lean/IFCSemilatticeProofs.lean)
models this pair as `IFCLabel2`. The theorems `ifc_join_comm`,
`ifc_join_assoc` and `ifc_join_idempotent` explain why reordering, regrouping
or duplicating these inputs leaves the pair unchanged.

The [Rust join](https://github.com/coproduct-opensource/nucleus/blob/main/crates/nucleus-ifc-kernel/src/ifc_lattice.rs)
also unions provenance, takes the lesser authority and calls the join
operations for freshness and derivation. The three theorems above cover
only the confidentiality and integrity projection. A proof about the
entire runtime label would also have to account for those four components
and connect the model to the implementation.

## Labeled types — which callers type-check?

A function accepting `Labeled<String, Trusted, C>` with
`C: ConfAtMost<Public>` rejects the combined value on both grounds.
[The compile-fail examples](https://github.com/coproduct-opensource/nucleus/blob/main/crates/portcullis-core/src/labeled.rs)
isolate the integrity floor and confidentiality ceiling. Mapping a
function over the payload preserves the tags.

The caller still has to assign the right tags. The public constructor
accepts a value and `into_inner` returns the payload. Check the runtime
label where data enters the typed interface and follow any path that
unwraps it before a sink.

## Heyting algebra — how much capability can a policy permit?

On the chain `Never < LowRisk < Always`, let `a` be an existing restriction
and `b` the desired ceiling. The largest additional allowance `c` satisfying
`min(c, a) ≤ b` is the implication `a → b`.

| Existing restriction | Ceiling | Largest allowance |
|---|---|---|
| Always | LowRisk | LowRisk |
| LowRisk | LowRisk | Always |
| LowRisk | Never | Never |

In the second row the existing restriction already enforces the ceiling.
The effective permission stays at `LowRisk`. The implication alone grants
no permission to publish a secret.

The [IFC kernel](https://github.com/coproduct-opensource/nucleus/blob/main/crates/nucleus-ifc-kernel/src/capability_lattice.rs)
computes implication on 13 fixed fields including `spawn_agent`.
[Portcullis](https://github.com/coproduct-opensource/nucleus/blob/main/crates/portcullis/src/heyting.rs)
also handles extension keys. Its `test_heyting_adjunction_extensions_exhaustive`
checks the adjunction on a finite test domain.

## Belnap bilattice — do the checks agree?

Say one check returns `Allow` and another returns `Deny`.
[Verdict](https://github.com/coproduct-opensource/nucleus/blob/main/crates/portcullis-core/src/bilattice.rs)
offers two useful ways to combine them.

| Operation | Result | Question |
|---|---|---|
| `truth_meet` | `Deny` | Do both checks permit the action? |
| `info_join` | `Conflict` | What evidence did we collect? |

With no evidence, the information order starts at `Unknown`. Distinguishing
that case from `Conflict` tells a reviewer whether to seek a missing result
or investigate disagreement. Neither verdict is `Allow`.

## Discharge witnesses — what did preflight check?

[The discharge module](https://github.com/coproduct-opensource/nucleus/blob/main/crates/nucleus-ifc-kernel/src/discharge.rs)
controls construction of `Discharged<O>` through a private seal and a
private `mint` function. A consumer can require a witness for the specific
obligation `O`. A witness for one obligation cannot satisfy a different
type just because both checks returned `Allow`.

The ownership discipline is **affine**. Moving the witness by value
prevents reuse of that instance, but the caller may drop it. The zero-sized
witness alone carries no payload digest or action identifier. To establish
that the checked action is the one executed, inspect the binding at the
effect boundary. See also [Repair Algebra](repair-algebra.md) for how
a rejected action can be revised and checked again.
