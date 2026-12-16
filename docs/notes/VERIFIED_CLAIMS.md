# Nucleus Verified Claims Matrix

This document tracks the formal verification status of Nucleus's core safety claims.
Each claim progresses through a verification ladder, from unverified design intent
through machine-checked proof.

## Status Definitions

| Status | Meaning |
|--------|---------|
| **Unverified** | Claim is stated as a design goal but has no formal backing yet. |
| **Specified** | An executable spec (TLA+, Python model, or equivalent) captures the claim. |
| **Model-checked** | The spec has been model-checked (e.g., TLC, Alloy) against the claim. |
| **Machine-proved** | A machine-checked proof (Lean, Coq, Kani, or Verus) establishes the claim. |

## Claims Matrix

| Claim ID | Claim Description | Status | Proof Artifact | Code Path | Last Verified Commit |
|----------|-------------------|--------|----------------|-----------|----------------------|
| VC-001 | **Monotonicity** — authority can only tighten during execution. Once a session starts, no operation can widen the set of granted capabilities. | Machine-proved | `crates/portcullis/src/kani.rs` — `proof_normalize_monotone`, `proof_normalize_deflationary`; `crates/portcullis-core/lean/PortcullisCoreBridge.lean` — `lattice_meet_deflationary_left` (Lean 4 HeytingAlgebra on Aeneas-generated types) | `crates/portcullis/src/lattice.rs`, `crates/portcullis/src/capability.rs` | CI-verified |
| VC-001a | **Lattice distributivity** — capability meet distributes over join. | Machine-proved | `crates/portcullis/src/kani.rs` — `proof_capability_distributive` | `crates/portcullis/src/capability.rs` | CI-verified |
| VC-001b | **Normalization idempotence** — normalizing a permission twice yields the same result as once. | Machine-proved | `crates/portcullis/src/kani.rs` — `proof_normalize_idempotent` | `crates/portcullis/src/lattice.rs` | CI-verified |
| VC-002 | **Complete mediation** — no side effect bypasses the kernel. The kernel must intercept and evaluate every I/O operation, including filesystem access, networking and process spawning, before execution. | Unverified | [Token checks and remaining obligations](#vc-002-evidence) | Kernel, effect consumers and agent entry points | No system-wide proof |
| VC-003 | **Sink safety** — exposed data cannot reach a sink without approval. The exposure tracker detects uninhabitable states (private data + untrusted content + exfiltration vector) and gates exfil operations. | Machine-proved | `crates/portcullis-core/lean/ExposureProofs.lean` — `is_uninhabitable_iff_count_three` (sound + complete), `should_gate_*` (correctness); Kani BMC as bounded backup | `crates/portcullis-core/src/lib.rs`, `crates/portcullis/src/exposure_core.rs` | CI-verified |
| VC-003a | **Exposure monotonicity** — exposure never decreases under union. | Machine-proved | `ExposureProofs.lean` — `count_union_ge_left`, `union_monotone_uninhabitable` (Lean 4, unbounded); `crates/portcullis/src/kani.rs` — `proof_exposureset_union_monotone` (Kani BMC, bounded) | `crates/portcullis-core/src/lib.rs` | CI-verified |
| VC-003b | **Exposure monoid laws** — ExposureSet union is associative, commutative, and idempotent with empty as identity. | Machine-proved | `ExposureProofs.lean` — `union_assoc`, `union_comm`, `union_idempotent`, `union_empty_{left,right}` (Lean 4, unbounded); Kani BMC as bounded backup | `crates/portcullis-core/src/lib.rs` | CI-verified |
| VC-003c | **Operation exposure completeness** — all 12 operations map to the correct exposure labels. | Machine-proved | `ExposureProofs.lean` — `classify_{private_data,untrusted_content,exfil_vector,neutral}` (Lean 4); `crates/portcullis/src/kani.rs` — `proof_operation_exposure_completeness` (Kani BMC) | `crates/portcullis-core/src/lib.rs` | CI-verified |
| VC-004 | **No ambient authority** — agent process has no direct capabilities. The agent process runs with zero ambient I/O permissions; all authority is granted via typed handles from the kernel. | Unverified | — | `crates/nucleus/src/sandbox.rs`, `crates/nucleus/src/pod.rs` | — |
| VC-005 | **Trace completeness** — all mediated actions produce audit records. Every decision made by the kernel (allow, deny, attenuate) is recorded in a tamper-evident trace log. | Specified | `crates/portcullis/src/kernel.rs` — `record_with_exposure` appends to append-only trace; `crates/portcullis/tests/kernel_executable_spec.rs` — verifies trace growth and content | `crates/portcullis/src/kernel.rs`, `crates/portcullis/src/audit.rs` | — |

## VC-002 evidence

The [Kani harnesses](../../crates/portcullis/src/kani.rs) check properties
of calls made to the [kernel](../../crates/portcullis/src/kernel.rs).

- E1–E3 check when `decide` returns a token and how its operation and
  sequence match the decision under the policies in those harnesses.
- E4 checks the operation, trace growth and nondecreasing exposure count
  for `issue_approved_token`. E5 checks trace growth for an override of a
  denied `RunBash` operation. The caller supplies the external approval.

These checks start inside the kernel. They cannot establish that every
caller reaches it, supplies a valid approval or spends the resulting
authority on the intended effect. The [route inventory](../runtime-reference.md#reading-the-badges)
measures a different property by inspecting handler source. Closing VC-002
requires covering all effect paths, including paths outside that inventory,
and showing that each effect requires the corresponding authorization.
See the [production checklist](../production-delta.md) for the remaining work.

## How to update this matrix

1. **Adding a claim:** append a new row with a unique `VC-XXX` identifier and set status to `Unverified`.
2. **Advancing status:** update the status column and fill in the proof artifact path, code path, and commit hash. Link the proof artifact in the repository so reviewers can inspect it.
3. **CI integration:** once a claim reaches `Model-checked` or `Machine-proved`, add a CI gate that re-verifies the claim on every commit touching the relevant code path.

## Relationship to the North Star

These claims operationalize the **Flagship Safety Claim** from [`NORTH_STAR.md`](../NORTH_STAR.md):

> No external side effect occurs unless it is mediated by Nucleus and authorized by a policy that can only stay the same or tighten during execution.

The claims cover different parts of that goal. Their evidence varies.

- **VC-001** (Monotonicity) ensures authority cannot escalate.
- **VC-002** (Complete mediation) remains open across the system.
- **VC-003** (Sink safety) ensures exposed data is gated.
- **VC-004** (No ambient authority) ensures the agent starts with nothing.
- **VC-005** (Trace completeness) ensures auditability of every decision.
