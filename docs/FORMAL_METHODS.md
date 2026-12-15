# Formal Methods Assurance — Honest Assessment

This document is a self-audit of Nucleus's formal verification claims.
It tries to be more critical of our work than any external reviewer would be.
If you find a gap this document doesn't disclose, please file an issue.

## What We Verify

### 1. Permission Lattice Algebra (Lean 4 — unbounded, kernel-checked)

**What's proved:**
- `CapabilityLevel` (3-element total order) is a `HeytingAlgebra` — full Mathlib instance
- `CapabilityLattice` (13-dimensional product) is a `HeytingAlgebra` — 23 theorems
- Function correspondence: the Aeneas-generated `meet`/`join`/`implies` compute the
  same result as the Mathlib lattice operators — closing the loop between Rust and Lean
- Monotonicity: `(a ⊓ b) ≤ a` — permissions can only tighten (VC-001)
- Idempotency: `a ⊓ a = a` — applying the same policy twice is a no-op

**What's NOT proved:**
- The `PermissionLattice` (which wraps `CapabilityLattice` + path rules + budget + time)
  is not in Lean. Only the capability dimensions are verified algebraically.
- The algebraic theorems cover selected capability functions. Whole-crate
  translation and agreement with every Rust function remain open.

The curated Lean definitions include all 13 capability fields, including
`spawn_agent`. The [whole-crate workflow](../.github/workflows/aeneas.yml)
can report drift as a warning. Check the scoped extraction and the specific
theorem before treating a Rust function as covered.

### 2. Exposure tracker (Lean 4)

[ExposureProjection](../crates/portcullis-core/lean/ExposureProofs.lean)
relates the [extracted transition](../crates/portcullis-core/lean/generated-decide/PortcullisCoreDecide/Funs.lean)
to the three-bit model. For every initial state and each of the 13 operations,
`project` proves the extracted call succeeds with exactly the modeled bits.
`trace` lifts that equality to any finite sequence. `count_monotone` proves
the final state retains at least the original number of set bits.

**Additional properties of the hand-written model**
- Monoid laws: `union` is associative, commutative, idempotent with `empty` as identity
- Monotonicity: exposure count never decreases under `union`
- Once uninhabitable, always uninhabitable (under `union`)
- Uninhabitable ↔ count = 3 (sound and complete)
- `classify_operation` maps all 13 operations to the correct labels
- `should_gate` blocks exfil when completing/maintaining uninhabitable state
- `should_gate` never blocks non-exfil operations
- `should_gate` never blocks anything from empty state

**What's NOT proved:**
- The projection proof assumes the sequence of operations to record. It
  leaves runtime recording and reset behavior open. Equivalence of the
  extracted gate verdict with the separate decision model is still an
  [open statement](../crates/portcullis-core/lean/Statements/S0001.lean).

### 3. IFC Label Lattice & Flow Kernel (Lean 4 — unbounded)

**What's proved (20 theorems in FlowProofs.lean):**
- Authority confinement: adversarial data cannot steer privileged actions
- Integrity taint propagation: join of labels preserves integrity ordering
- Invariant exploit theorem: WebContent → OutboundAction is blocked
- Label monotonicity: propagation only widens labels (never narrows)
- Freshness expiry detection

**What's proved (15 theorems in FlowGraphProofs.lean):**
- Semilattice properties of the causal DAG
- Label propagation through parent chains

**What's proved (11 theorems in DeclassifyProofs.lean):**
- Declassification rule safety properties

**What's proved (11 theorems in DecidePureProofs.lean):**
- `decide_pure()` correctness properties, over a **hand-written Lean model** of
  the function — not over Aeneas-extracted Rust. An extraction exists
  (`crates/portcullis-core/lean/generated-decide/`) but no proof imports it.
- **Scope limit:** these theorems describe the model, not shipping behaviour.
  No production code calls `decide_pure` (only tests do). The shipping kernel
  (`Kernel::decide`) holds a `LowRisk` operation only when the policy's
  obligations name it; a `LowRisk` operation with no obligation is allowed. So
  `lowrisk_always_requires_approval` is true of the model and **false of the
  shipping kernel** for unobligated operations. Making consent an explicit
  input, moving the proofs onto the extraction, and having the kernel call the
  proved function are planned work.

### 4. DecisionToken Linearity (Kani BMC — bounded)

**What's proved (5 harnesses, E1-E5):**
- E1: `decide()` produces a token iff verdict is `Allow` (symbolic over all 13 ops)
- E2: Denied operations never produce tokens
- E3: Token operation and sequence match the decision
- E4: `issue_approved_token()` produces audited tokens with exposure tracking
- E5: `issue_approved_token()` bypass under deny policy is still audited

### 5. FlowGraph DAG Invariants (Kani BMC — bounded)

**What's proved (G1-G8):**
- G1: Sentinel parent (ID 0) always rejected
- G2-G6: Various DAG structural invariants
- G7: Denied nodes cannot become parents (causal isolation)
- G8: Denied set persists across subsequent operations

**The DAG authority rule (#3459).** On the DAG path (`FlowGraph::insert_action`,
`Kernel::decide_with_parents`) a caller names each parent's role in
`ActionParents { control, data }`. An action's **authority comes from its control
chain** — the meet of what its control parents confer: a `UserPrompt` its label's
authority, a `ModelPlan` rooted in a prompt chain what it was rooted with, anything
else `NoAuthority`, and no control parent at all is `NoAuthority`. **Every other
dimension comes from all ancestry**: confidentiality, integrity, provenance,
freshness and derivation are judged on the full join over control and data, and
the stored node label is that join. Data cannot raise authority; `Informational` or
`Suggestive` data (a file read, a tool response) does not lower it, while
`NoAuthority` or `Adversarial` data still caps it exactly as before. The
`FlowGraphProofs` theorems concern the stored label, which is unchanged; the
authority substitution in the verdict is tested
(`crates/portcullis/src/flow_graph_authority_tests.rs`), not proved. This is not the
live tool-proxy path, which does not compare authority at all (#3459).

### 6. Certificate & Delegation (Kani BMC — bounded)

**What's proved (C1-C3):**
- C1: `meet(parent, child) ≤ parent` — delegation is deflationary
- C2: SHA-256 is deterministic for symbolic inputs
- C3: Chain depth exceeding max is rejected

### 7. I/O Confinement (Kani BMC — bounded)

**What's proved (IO-1, IO-2):**
- IO-1: `Never` capability always produces `Deny` — kernel cannot escalate beyond policy
- IO-2: `meet(parent, child)` never exceeds parent for any dimension — delegation
  cannot widen the I/O surface

### 8. Adversarial Rejection Scenarios (integration tests)

**What's covered (12/12 scenarios from §12):**
- Scenarios 1-4: Covered by existing exposure/lattice tests
- Scenario 5: Classifier tampering rejected (deterministic mapping)
- Scenario 8: Replay attack detected by receipt chain hash links
- Scenario 9: Lineage tampering detected by HWM file
- Scenario 10: Sandbox relaxation blocked by compartment `meet()`
- Scenario 11: Exposure tracks regardless of file arguments
- Scenario 12: Policy/code mismatch detected by compiler hash

### 9. CI Pipeline & Merge Queue (Lean 4 — unbounded, hand-written model; Rust mirror; trace-validated)

The CI pipeline and the merge queue are held to the same standard as the runtime
(ADR 0002, `docs/assurance/ci-assurance.md` — the machine-checked ledger of this section).

**What's proved (`ci/lean`, Mathlib-free, 0 sorry, axioms propext / Quot.sound):**
- `twin_covers` (T2): a path-filtered required workflow and its `-noop` twin, with
  `paths-ignore == paths`, never leave a non-empty change with NEITHER report; the
  straddling case (both fire) is stated as the residual (`twin_both_iff`).
- `T1_required_verdicts_exist`: under the I3 decision (every required context has a
  real, `merge_group`-triggered, unskippable producer), every required context carries a
  verdict on the queue branch — GitHub's "skipped counts as passed" cannot pass it by
  silence (`vacuous_merge_without_I3` is the bite).
- `consistent_run` / `T4_merge_order` / `T5_cancel_safe` / `T6_push_dequeues`: the queue
  state machine's accounting, merge order, cancel-safety for dequeued PRs, and push-dequeues,
  for every reachable state.
- `T7_no_timeout_ejection`: Graham's list-scheduling bound in `Nat` — with build
  concurrency 1 and no competing runs, a group with `Σ ds + q·L ≤ (q+1)·T` finishes by `T`.
  The bites (`CiSpecBite.lean`, by `decide`) reproduce the 2026-09-05 defects: the
  drifted twin that fired both, the detector-skippable `Tests`, the head cancel that
  ejects, and the 60-minute budget that did not fit the group's work.

**What's decided on every PR (`crates/ci-spec`, the theorems' hypotheses):** twin
completeness, producer injectivity, reported-and-unskippable under `merge_group`,
concurrency safety, scope parity, gate integrity (proofcard GI001–GI005 plus GI006, the
numeric-operand rule the Proof Count Ratchet's bug earned), timeouts within the queue
budget, wired-and-inventoried gates, non-vacuity of the model itself.

**What's NOT proved:**
- The Lean model is hand-written; the CI configuration is not extracted into it. The
  Rust mirror (`crates/ci-spec/src/queue.rs`) is bound to the Lean by golden vectors
  rendered into `Golden.lean` and checked by `decide` and by proptest — probabilistic and
  finite; a bounded Kani harness over the mirror is NOT-YET (CBMC did not finish).
- The concrete first-least-loaded scheduler is not proved to be an instance of the
  schedules T7 covers; `needs:` chains and speculative groups are not modelled.
- The strict-rebase livelock (T8) is stated, not proved.
- `ci-spec` reads YAML and does not run gates; cross-step dataflow is allowlisted with
  its reason; gate detection is the `exit 1` / `::error::` heuristic.

**Correspondence to the live path:** `cargo xtask ci-spec live-parity` holds
`ci/required-checks.txt` and `ci/merge-queue.toml` in lockstep with branch protection and
the ruleset on a schedule; `cargo xtask ci-spec trace-check` replays the merge queue's real
timeline events through the mirror nightly, and a rejected transition is a red.

## What We DON'T Verify

These are important security properties that have NO formal verification:

1. **Sandbox isolation** — Firecracker VM boundary, seccomp BPF filters, filesystem
   sandboxing. Tested but not formally verified.

2. **Cryptographic operations** — Ed25519 signing in receipts uses the `ring` library.
   We trust the library, not our own proof.

3. **Network policy enforcement** — `iptables` rules for agent network isolation.

4. **Time and budget checks** — Runtime checks with no formal model.

5. **Path and command restrictions** — String-based matching, no formal filesystem model.

6. **Concurrency** — The hook is single-threaded. No formal concurrency model.

7. **Compartment transitions** — The flow graph reset on compartment transition is tested
   but not formally verified. The monotonicity of compartment ceilings is verified by Kani
   (IO-2: meet never exceeds parent) and, over the lattice, in Lean
   (`crates/portcullis-core/lean/CompartmentProofs.lean`: `draft_le_execute`,
   `meet_research_le`, `meet_draft_le`, `meet_execute_le`, …), built by the proven-tier job.
   (Until 2026-11-29 this item said "but not by Lean".)

8. **Receipt chain integrity** — Hash chaining and Ed25519 signing are tested but the
   append-only property is not formally proved in Lean (issue #427).

9. **Hook I/O boundary** — The `nucleus-claude-hook` binary's stdin/stdout JSON parsing
   is not verified. The `hook_adapter` module extracts pure decision logic for future
   verification, but the I/O wrapper remains unverified.

## Verification Stack Summary

"Every PR" in the CI column says the check runs; whether a red one blocks the merge is
`ci/required-checks.txt`. As of 2026-11-29 the Lean rows are built by
`lake build + sorry-ban (proven tier)`, which is required from that date (until then it ran on
every PR and blocked nothing). The Aeneas whole-crate extraction drift check behind the
"Bridge/correspondence" and "Lattice algebra + correspondence" rows (`Aeneas (Rust → Lean 4)`,
aeneas.yml) still runs on matching PRs only and is not required: it has no merge-queue trigger.

| Layer | Tool | Scope | Bound | Artifacts | CI |
|-------|------|-------|-------|-----------|-----|
| Lattice algebra + correspondence | Lean 4 + Mathlib + Aeneas | `CapabilityLevel`, `CapabilityLattice` HeytingAlgebra | Unbounded | 23 theorems | Every PR |
| Exposure tracker | Lean 4 | `ExposureSet`, `classify_operation`, `should_gate` | Unbounded | 14 theorems | Every PR |
| IFC labels + flow kernel | Lean 4 | Authority, integrity, Invariant exploit | Unbounded | 39 theorems | Every PR |
| Flow graph DAG | Lean 4 | Semilattice, label propagation | Unbounded | 15 theorems (†) | Every PR |
| Declassification rules | Lean 4 | Rule safety properties | Unbounded | 19 theorems | Every PR |
| Decision logic | Lean 4 | `decide_pure()` correctness — hand-written model, not extracted; not the shipping kernel's decider | Unbounded | 11 theorems | Every PR |
| Bridge/correspondence | Lean 4 | Aeneas fn = lattice op | Unbounded | 24 theorems (overlap) | Every PR |
| DecisionToken | Kani BMC | Token issuance, audit, exposure | Bounded | 5 harnesses | Every PR |
| FlowGraph DAG | Kani BMC | Denied-parent, structural invariants | Bounded | 8 harnesses | Every PR |
| Certificate delegation | Kani BMC | Monotonicity, depth, hash | Bounded | 3 harnesses | Every PR |
| Budget conservation | Kani BMC | `Σ child allocations + consumed ≤ max` over the shipped `LedgerCore` (E1/E2) | Bounded | 2 harnesses | Every PR |
| I/O confinement | Kani BMC | Never→Deny, delegation narrowing | Bounded | 2 harnesses | Every PR |
| Permission algebra | Kani BMC | Distributivity, monotonicity, monoid | Bounded | ~45 harnesses | PR (fast) + nightly |

**Total: 121 Kani BMC harnesses repo-wide** (portcullis 71, portcullis-core 26,
ck-kernel 17, nucleus-ifc-kernel 6, nucleus-econ-kernels 1; recount with
`scripts/formal-numbers.sh --print` — a bare `grep -rc` says 126 because it also
counts a doc comment in ck-kernel and the string inside nucleus-audit's own
counter; CI runs the script and fails on drift) **+ ~277 kernel-checked
Lean 4 theorems** in the security core. The Lean *security* core is `sorry`-free;
the exploratory alignment-tax / cohomology / braid formalizations are
research-tier and **not discharged** (22 open `sorry` proof holes across 9
files — see `crates/portcullis-core/lean/CONJECTURES.md`). The
`portcullis-core-proven-lean.yml` CI gate `lake build`s the proven tier and
fails if any proof hole appears outside that manifest. Because that manifest is
by file, the same job also runs `cargo xtask lean-axiom-audit`: it derives the
proven build's first-party import closure from the workflow and the lakefile and
fails if any declaration in it depends on `sorryAx`, or on an axiom outside
`propext` / `Classical.choice` / `Quot.sound` that the exceptions file does not
name, naming each built library whose closure reaches one (#3302).

(†) `FlowGraphProofs.lean` now uses kernel-checked `decide` for its three
finite examples. Remaining native-evaluation exceptions are named per theorem
in `crates/portcullis-core/lean/.axiom-audit-exceptions`; the generated axiom
audit rejects native evaluation outside that list. Before auditing a project,
CI also rejects `implemented_by`, `extern`, and `csimp` attributes in its owned
Lean sources, including generated Aeneas code. Dependencies under `.lake` are
outside this source lint, so native evaluation still trusts their compiled code.

## Claude Code Hook — What's Verified vs Not

The `nucleus-claude-hook` binary is the user-facing product. Here's what's verified:

| Component | Verified? | How |
|-----------|-----------|-----|
| Tool → Operation mapping | **Tested** (unit + Kani classify) | `hook_adapter::classify_tool()` |
| Capability check | **Lean + Kani** | `CapabilityLattice::meet/leq` |
| Exposure accumulation | **Lean** | `ExposureSet` monoid + gating |
| Flow taint propagation | **Lean** | IFC label lattice + FlowGraph |
| Denied-parent isolation | **Kani** | G7, G8 harnesses |
| I/O confinement | **Kani** | IO-1, IO-2 harnesses |
| DecisionToken linearity | **Kani** | E1-E5 harnesses |
| Compartment ceiling | **Kani** (via IO-2) | `meet` never exceeds parent |
| Receipt chain hashing | **Tested** | Hash chain + tamper detection |
| Receipt Ed25519 signing | **Tested** | sign/verify roundtrip |
| DAG leaf tracking | **Tested** | LeafTracker unit tests |
| Session tamper detection | **Tested** | HWM file survives state deletion |
| JSON protocol parsing | **Not verified** | Trusted boundary |
| Session state persistence | **Not verified** | File I/O |
| Side-channel compartment file | **Not verified** | File I/O |

## Known Limitations & Honest Caveats

1. **Kani is bounded, not complete.** For the lattice properties (3-element type,
   13-dimensional product), the bound covers the entire state space. For kernel
   decision logic with strings and paths, the bound is a practical limit.

2. **Lean verifies selected models and extracted functions.** The trust
   boundary includes the extraction toolchain and the mapping to Rust.

3. **Exposure tracking.** Section 2 connects the extracted projection to
   its model. Correct recording by the runtime still requires evidence.

4. **No proof of the full `decide()` function.** The kernel calls verified lattice
   and exposure logic, but also checks time, budget, paths, commands (not verified).

5. **Extraction coverage.** Scoped extraction covers individual functions.
   The exposure projection proof does not establish equivalence of all IFC
   labels, gate verdicts or the entire crate.
   The certificate chain is now on the extracted side of that line (#2451):
   `portcullis_core::certchain::chain_attenuates` — the monotone-attenuation walk of
   `verify_certificate`, restated over an abstract lattice — is Charon/Aeneas-extracted
   fresh by `aeneas-certchain.yml` and proven in `CertChainMonotoneExtracted.lean` to
   admit no escalating hop for chains of ANY length (induction, vs Kani DEL1–DEL3's
   bounded checks). Its bond to the real walk is a parity test over signed
   certificates, including a hand-built hop that is validly signed but wider than its
   parent; the loop SHAPE is hand-written Lean over the extracted per-hop step, the
   same disclosed gap as `AttenuationChainExtracted.lean` (`Iter::fold` is external).

6. **The flow graph in the hook is a DAG, not the full causal graph.** The
   `LeafTracker` assigns parents by source category (trusted vs adversarial).
   This is conservative but not precise — we don't know the true causal
   dependencies between tool calls because Claude Code doesn't provide them.

## How to Reproduce

```bash
# Lean 4 proofs (requires elan + Mathlib cache)
cd crates/portcullis-core/lean
lake exe cache get                       # prebuilt Mathlib oleans (~5 min)
lake build PortcullisCoreBridge FlowProofs ExposureProofs DeclassifyProofs \
           DecidePureProofs CompartmentProofs DelegationProofs DerivationProofs \
           FlowGraphProofs IFCSemilatticeProofs IntegrityNoninterferenceExtracted \
           SemanticIFC ConstructiveSecurity WasiWorldFunctor WasiIfcBoundary \
           CertChainMonotoneExtracted \
           BelnapDecisionProofs                # ... the proven tier (CONJECTURES.md, Tier 1)
# Proven tier is not the same as "over extracted Rust": DecidePureProofs, for
# one, proves a hand-written model of decide_pure (see "What's proved" above).
# A bare `lake build` of the WHOLE tree also compiles the research libs, but it
# exits 0 even with open holes, because `sorry` is a WARNING, not an error. Do
# NOT use a bare whole-tree build as a regression gate — use the proof-hole scan.

# Kani BMC (requires kani toolchain)
cargo kani -p portcullis --solver cadical

# Aeneas pipeline (requires Nix or manual Charon/Aeneas install)
./scripts/aeneas-translate.sh

# Verify no NEW proof hole escaped the research quarantine (what CI actually does):
#   .github/workflows/portcullis-core-proven-lean.yml strips comments, counts
#   `sorry`/`admit` tokens per file, and fails if any file NOT listed in
#   crates/portcullis-core/lean/CONJECTURES.md (Tier 2) has a hole.
# A bare grep is NOT a hole check — it also matches "no sorry" doc comments:
grep -rn 'sorry' crates/portcullis-core/lean/ --include='*.lean' | wc -l
# ~100 raw occurrences; only 23 are actual proof terms, all in the 10 research
# files listed in CONJECTURES.md — `scripts/formal-numbers.sh --print` is the
# comment-aware count (the same awk the CI gate runs).

# Assurance report
cargo run -p nucleus-audit -- assurance --project-dir .
```

## Comparison to Other Projects

| Project | Scope | Proof depth | Our gap |
|---------|-------|-------------|---------|
| seL4 | Microkernel | Full functional correctness, binary verified | We verify algebra + decision logic, not the full kernel or binary |
| AWS Cedar | Authorization policy | Lean 4 policy evaluation | We verify capability accumulation + IFC, not policy evaluation |
| Microsoft Fides | Agent IFC | Confidentiality/integrity labels, deterministic enforcement | Similar approach; we have Lean proofs + runtime hook, they have a framework |
| OPA/Rego | Policy as code | No formal verification | We have Lean + Kani proofs |
| HACL* | Cryptography | F* + C extraction | We trust ring, don't verify crypto |
| CompCert | C compiler | Coq, binary-level | We use the standard "trusted compiler" assumption |

## Component Status

Full maturity table for every nucleus component. **Maturity key:** *Verified* = formal proofs + tests. *Tested* = compiles, has passing tests, never deployed. *Partial* = works for some cases, known gaps. *Implemented* = code exists, minimal testing.

| Component | Maturity | Evidence |
|-----------|----------|----------|
| **Permission lattice** (portcullis) | Verified | ~165K LOC, 66 Kani BMC proofs in the `portcullis` crate (121 repo-wide), Lean 4 lattice/IFC proofs, proptest conformance suite. (Verus removed — see note below.) |
| **Uninhabitable state detection** | Verified | Static scan + runtime guard, monotonicity proven (E1-E3, Kani B1-B9) |
| **Attenuation tokens** | Verified | Compact delegation credentials with Kani-proven invariants (D1-D7) |
| **Delegation chains** | Verified | Monotone attenuation with `meet_with_justification`, Lean proofs for delegation narrowing |
| **Deep packet inspection (DPI)** | Verified | `DerivationClass`, `EffectKind`, `StorageLane`, `FieldEnvelope`, `WitnessBundle`. 3 Kani proofs + 16 Lean theorems |
| **Constitutional kernel** | Tested | `ck-kernel` admission engine, `PolicyRuleSet`, 17 Kani harnesses — **5 verified, 12 have never completed** (`KANI-STATUS.md`) |
| **Unicode injection defense** | Tested | 8-category invisible character detection; warn/strip/deny policy |
| **Execution receipts** | Tested | Cryptographic pod execution proof with token usage and cost tracking |
| **Permission market** | Tested | Lagrangian pricing oracle for multi-dimensional capability constraints |
| **Web fetch security** | Tested | Unified MCP+HTTP path: MIME gating, DNS/URL allowlist, redirect verification |
| **Audit log verification** | Tested | Ed25519-signed records + SHA-256 chain; optional S3 append-only sink |
| **PodSpec scanner** | Tested | Uninhabitable state, credentials, network, isolation, timeout checks |
| **Claude Code scanner** | Tested | Uninhabitable state via allow/deny projection, Bash capability propagation |
| **MCP config scanner** | Tested | Well-known server classification (15 packages), `npx -y` supply chain detection |
| **Permission profiles** | Tested | 18 named profiles (10 canonical + 8 legacy) backed by lattice constructors |
| **Tool proxy** (MCP enforcement) | Tested | 154 tests; enforces agent sessions in GitHub Actions |
| **Firecracker isolation** | Tested | Real jailer invocation + iptables; Linux+KVM only |
| **Network enforcement** | Tested | Default-deny egress, DNS allowlisting, drift detection |
| **Causal ancestry** | Tested | Per-artifact `FlowGraph::causal_label()` queries; kernel refactored for artifact-granular decisions |
| **Governed memory** | Tested | `GovernedMemory` with rebuttal history and `MemoryAuthority` |
| **Egress policy** | Tested | Config-driven `EgressPolicy` with `HostPattern` matcher wired into `Kernel::decide()` |
| **Receipt chain** | Tested | Hash-chain integrity for linked execution receipts across sessions |
| **OWASP LLM Top 10 gauntlet** | Tested | 70 attack scenarios covering all 9 OWASP LLM vulnerability categories |
| **DPI flow red team** | Tested | 33 red team tests for causal flow graph attacks |
| **OTLP permission telemetry** | Tested | OTel spans with all 13 capability dimensions, exposure state, lockdown status |
| **Fleet lockdown** | Tested | `nucleus lockdown` drops agents to read-only via gRPC streaming (sub-second) |
| **Standard attestation export** | Tested | in-toto / SLSA / Sigstore DSSE exports bound to produced-artifact digests; verified with cosign (C2PA support removed 2026-10) |
| **AI confidence scoring** | Tested | `AiDerivedWitness` with input context hash, model ID, multi-generation agreement rate |
| **Budget tracking** | Partial | AtomicBudget exists; pre-exec reservation works, post-exec accounting incomplete |
| **SPIFFE identity** | Implemented | mTLS + cert management code exists; no SPIRE deployment |
| **Command exfiltration detection** | Partial | Program-name matching; `bash -c` bypasses documented |

## Verification Tools

| Tool | Type | Count | What It Proves |
|------|------|-------|----------------|
| **Lean 4 + Mathlib** | Unbounded, kernel-checked | ~277 theorems (security core; `sorry`-free, CI-gated) | HeytingAlgebra, IFC flow rules, compartment safety, delegation narrowing, DerivationClass lattice |
| **Kani** | Bounded model checking | 121 harnesses repo-wide (portcullis 71, portcullis-core 26, ck-kernel 17, nucleus-ifc-kernel 6, nucleus-econ-kernels 1) | DecisionToken linearity, lattice distributivity, exposure monoid, constitutional kernel invariants |
| **Proptest** | Property-based testing | ~47 suites incl. `verus_conformance.rs` | Full PermissionLattice composition (the surviving "Verus" artifact — property tests, not SMT) |
| **Red team** | Adversarial testing | 162 scenarios | OWASP LLM Top 10, DPI flow attacks, delegation chain attacks |

> **Verus has been removed** from the workspace. Earlier revisions of this doc
> cited "297 Verus VCs"; there is no `verus!` macro, no `crates/portcullis-verified`,
> and no `verus.yml` workflow. The lattice/Heyting/Galois guarantees it once
> carried are now proved in Lean 4 and cross-checked by the `verus_conformance.rs`
> proptest suite.

## Permission Lattice Algebra

| Structure | What It Gives You | Status |
|-----------|-------------------|--------|
| **Quotient Lattice** | Uninhabitable state detection as a structural nucleus operator | Verified (Lean) + conformance (proptest) |
| **Heyting Algebra** | Conditional permissions with formal semantics | Verified (Lean) |
| **Galois Connections** | Policy translation across trust domains | Verified (Lean) + conformance (proptest) |
| **Graded Monad** | Risk accumulation through computation chains | Conformance (proptest) |
| **Deep Packet Inspection** | DerivationClass, EffectKind, StorageLane, FieldEnvelope, WitnessBundle | Verified (Kani + Lean) |
| **Attenuation Tokens** | Compact delegation credentials for wire transport | Verified (Kani D1-D7) |
| **Exposure Invariants** | Exposure-set monotonicity, uninhabitable state iff count==3 | Verified (Kani B1-B9) |
| **Modal Operators** | Distinguish "guaranteed safe" from "might be safe" | Tested |
| **Delegation Chains** | Monotone attenuation with justification trails | Verified (Lean) |
