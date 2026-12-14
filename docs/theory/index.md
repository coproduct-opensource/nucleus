# Theoretical Foundations

Formal structures underlying the nucleus security kernel. Each document
describes the mathematical framework, its implementation in Rust, and
its verification status (Lean proofs, Kani BMC, or unit tests).

## Documents

- [Algebraic Structures](algebraic-structures.md) — Unified `Lattice` trait
  hierarchy: 20 types, `ProductLattice`, `MonotoneMap`, generic verification
  harnesses, and the relationship between Rust traits and formal proofs.

- [Repair Algebra](repair-algebra.md) — Policy denial as program rewriting:
  retraction, Galois connection, and free-forgetful adjunction between raw
  and checked ActionTerms.

- [GKAT's fixed point](gkat-fixed-point.md) — Why the guarded fragment, what
  the `while` axiom costs (unique fixed point + guardedness, completeness open),
  and the bridge to the least-fixed-point exposure ratchet
  (`GkatGuardedLoopBridge.lean`). Every `Gkat*.lean` file is in the proven
  tier — on the `lake build` list of
  `.github/workflows/portcullis-core-proven-lean.yml`, on no research-tier
  allowlist, and so under the `sorry` ban.

- [GKAT inexpressibility](gkat-inexpressibility-plan.md) — Research plan for the
  first machine-checked "no GKAT expression denotes `L`" result, via the nesting
  coequation `W`. Milestone 1 landed; 2–5 open. Sections are appended in
  discovery order, so the later ones supersede the earlier "honest assessment".

- [From a label to a decision](labels-and-decisions.md) — Follow mixed-trust
  inputs through the IFC join, labeled types, Heyting implication, Belnap
  verdicts and affine discharge witnesses.

## Implemented (not yet documented)

- **Galois Connections** — `TrustDomainBridge` in `galois.rs`. Principled
  trust domain translation with adjunction verification.
