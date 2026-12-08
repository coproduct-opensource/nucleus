import Lake
open Lake DSL

package «portcullisCore» where
  -- Release mode compiles tactic C code with -O3 (vs default debug). Faster
  -- native-decide / algorithm-heavy proofs at the cost of slower initial build.
  buildType := .release
  leanOptions := #[
    ⟨`autoImplicit, false⟩,
    -- Raise default heartbeat budget so individual theorems needn't override.
    -- Individual declarations can still bump higher with `set_option`.
    ⟨`maxHeartbeats, (400000 : Nat)⟩
  ]

-- Aeneas standard library (provides Result monad, scalar types, etc.)
-- Pinned to the same commit used to generate PortcullisCore.lean
require aeneas from git
  "https://github.com/AeneasVerif/aeneas.git" @ "5138c03bd39e870abe1ad3a572865cf8c15f43d6" / "backends" / "lean"

-- Mathlib for HeytingAlgebra typeclass
-- Version must be compatible with Aeneas's Lean toolchain (v4.30.0)
require mathlib from git
  "https://github.com/leanprover-community/mathlib4.git" @ "v4.30.0"

-- Aeneas-generated types, curated function subset, and external implementations
-- Second-opinion axiom audit (#2567): `lake exe axiom-audit --root <Lib>` walks
-- every declaration under the root from the compiled oleans and fails on
-- sorryAx, native_decide's axiom or any home-rolled `axiom`. Dependency-free
-- (imports only `Lean`), so it builds under this toolchain. Driven by
-- scripts/lean-axiom-audit.sh, never called bare.
require «axiom-audit» from git
  "https://github.com/leanprover-community/axiom-audit" @ "v0.1.2"

lean_lib «PortcullisCore» where
  roots := #[`PortcullisCore.Types, `PortcullisCore.CoreFuns, `PortcullisCore.FunsExternal]
  srcDir := "generated"

-- Assurance coverage: the gate suite as a covering family. Vocabulary ported
-- from olog/claim-calculus (Lean 4.32 there, 4.30 here — see the file header for
-- why it is copied rather than required). Mathlib-free and dependency-free.
lean_lib «AssuranceCoverage» where
  roots := #[`AssuranceCoverage]

-- HeytingAlgebra bridge proof + function correspondence theorems
lean_lib «PortcullisCoreBridge» where
  roots := #[`PortcullisCoreBridge]

-- Aeneas-generated integrity-axis enforcement core (from real Rust:
-- crates/nucleus-ifc-kernel/src/extracted/ifc_integrity.rs — the IFC source
-- moved out of portcullis-core in MVK M3). The function bodies are UNMODIFIED
-- Aeneas output (only the inter-module import path in Funs.lean was retargeted
-- from NucleusIfcKernel.Types to PortcullisCoreIFC.Types so this lib does not
-- collide with the «PortcullisCore» lib).
lean_lib «PortcullisCoreIFC» where
  roots := #[`PortcullisCoreIFC.Types, `PortcullisCoreIFC.Funs]
  srcDir := "generated-ifc"

-- Noninterference theorem proven OVER the Aeneas-generated IFC core above.
lean_lib «IntegrityNoninterferenceExtracted» where
  roots := #[`IntegrityNoninterferenceExtracted]

-- Aeneas-generated capability residuated-quantale core (from real Rust:
-- crates/nucleus-ifc-kernel/src/extracted/capability_quantale.rs). UNMODIFIED
-- Aeneas output (only the inter-module import in Funs.lean was retargeted from
-- NucleusIfcKernel.Types to PortcullisCoreCapQuantale.Types so this lib does not
-- collide with the «PortcullisCore» / «PortcullisCoreIFC» libs).
lean_lib «PortcullisCoreCapQuantale» where
  roots := #[`PortcullisCoreCapQuantale.Types, `PortcullisCoreCapQuantale.Funs]
  srcDir := "generated-cap-quantale"

-- The residuation adjunction (a⊗b≤c ⟺ b≤a⊸c) proven OVER the Aeneas-generated
-- capability core above — the formal realization of the enriching value V.
lean_lib «CapabilityResiduatedQuantaleProofs» where
  roots := #[`CapabilityResiduatedQuantaleProofs]

-- Aeneas-generated scope-binding core (from real Rust:
-- crates/nucleus-ifc-kernel/src/extracted/mediation.rs). UNMODIFIED Aeneas
-- output (only the inter-module import in Funs.lean was retargeted from
-- NucleusIfcKernel.Types to PortcullisCoreMediation.Types so this lib does not
-- collide with the other generated libs).
lean_lib «PortcullisCoreMediation» where
  roots := #[`PortcullisCoreMediation.Types, `PortcullisCoreMediation.Funs]
  srcDir := "generated-mediation"

-- Scope binding proven OVER the Aeneas-generated core above: a discharge
-- authorizes the action it was earned for and nothing else (first half of
-- complete mediation).
lean_lib «MediationScopeExtracted» where
  roots := #[`MediationScopeExtracted]

-- Aeneas-generated declassification decision core (from real Rust:
-- crates/nucleus-ifc-kernel/src/extracted/declassify.rs). UNMODIFIED Aeneas
-- output (only the inter-module import in Funs.lean was retargeted from
-- NucleusIfcKernel.Types to PortcullisCoreDeclass.Types so this lib does not
-- collide with the other generated libs, which re-export opcode/cflows_to).
lean_lib «PortcullisCoreDeclass» where
  roots := #[`PortcullisCoreDeclass.Types, `PortcullisCoreDeclass.Funs]
  srcDir := "generated-declass"

-- Sink-scoped, one-shot declassification proven OVER the Aeneas-generated core
-- above: released data reaches a sink only through an operation the signed mask
-- admits (O4/O5), and a token authorizes at most one application (O3). Replaces
-- the hand model in DeclassifyProofs.lean.
lean_lib «DeclassifySinkScopeExtracted» where
  roots := #[`DeclassifySinkScopeExtracted]

lean_lib «PortcullisCoreEgress» where
  roots := #[`PortcullisCoreEgress.Types, `PortcullisCoreEgress.Funs]
  srcDir := "generated-egress"

-- Egress confinement proven OVER the Aeneas-generated matcher above: the
-- network policy is the real enforcement boundary for shell effects.
lean_lib «EgressConfinementExtracted» where
  roots := #[`EgressConfinementExtracted]

lean_lib «PortcullisCoreCredential» where
  roots := #[`PortcullisCoreCredential.Types, `PortcullisCoreCredential.Funs]
  srcDir := "generated-credential"

-- FM-1: a credential never reaches the guest, proven over the extracted
-- delivery relation as a corollary of the confidentiality axis.
lean_lib «CredentialNoninterferenceExtracted» where
  roots := #[`CredentialNoninterferenceExtracted]

lean_lib «PortcullisCoreIdentity» where
  roots := #[`PortcullisCoreIdentity.Types, `PortcullisCoreIdentity.Funs]
  srcDir := "generated-identity"

-- FM-5: identity material never reaches the agent workload, proven over the
-- extracted delivery relation at the intra-VM boundary (three principals).
lean_lib «IdentityMaterialNoninterferenceExtracted» where
  roots := #[`IdentityMaterialNoninterferenceExtracted]

lean_lib «PortcullisCoreChannel» where
  roots := #[`PortcullisCoreChannel.Types, `PortcullisCoreChannel.Funs]
  srcDir := "generated-channel"

-- FM-5 phase 2: no channel (env/argv/cwd/stdio/fd/uid) delivers identity
-- material to the workload — the channel enumeration proved total.
lean_lib «ChannelAdmissionExtracted» where
  roots := #[`ChannelAdmissionExtracted]

-- Binds the snapshot clone-safety per-pod keys to the extracted Cmdline
-- noninterference proof above: the keys with a Secret-labelled MaterialKind
-- inherit `the_cmdline_delivers_no_secret_to_the_workload`; the residue
-- (auth_secret=Internal, AWS creds=no material) is a checked boundary.
lean_lib «SnapshotChannelBindingProofs» where
  roots := #[`SnapshotChannelBindingProofs]

-- Confidentiality-axis noninterference over the extracted core (D1/C1; STAGED —
-- builds once aeneas-ifc-scoped extracts the ifc_confidentiality functions)
lean_lib «ConfidentialityNoninterferenceExtracted» where
  roots := #[`ConfidentialityNoninterferenceExtracted]

-- Authority-axis noninterference over the extracted core (twin of integrity;
-- builds once aeneas-ifc-scoped extracts the ifc_authority functions). Proves
-- the AUTHORITY half of the anti-prompt-injection guarantee: web content
-- (NoAuthority) can never direct a Directive-privileged action.
lean_lib «AuthorityNoninterferenceExtracted» where
  roots := #[`AuthorityNoninterferenceExtracted]

-- Derivation-axis noninterference over the extracted core (the determinism-
-- provenance lattice; builds once aeneas-ifc-scoped extracts the ifc_derivation
-- functions). Proves AI-derived / opaque data can never reach a sink that
-- requires Deterministic (reproducible) provenance.
lean_lib «DerivationNoninterferenceExtracted» where
  roots := #[`DerivationNoninterferenceExtracted]

-- Provenance-axis noninterference over the extracted core (the source-set
-- powerset lattice; builds once aeneas-ifc-scoped extracts the ifc_provenance
-- functions). The FIFTH and final flows_to conjunct: a datum carrying a source
-- the sink does not accept can never be admitted over any op sequence.
lean_lib «ProvenanceNoninterferenceExtracted» where
  roots := #[`ProvenanceNoninterferenceExtracted]

-- Exposure tracker proofs (uninhabitable state detector)
lean_lib «ExposureProofs» where
  roots := #[`ExposureProofs]

-- IFC label lattice proofs (Flow Kernel foundation)
lean_lib «FlowProofs» where
  roots := #[`FlowProofs]

-- Multi-hop non-interference unwinding theorem (D1/M1; Mathlib-free, zero axioms)
lean_lib «UnwindingNoninterference» where
  roots := #[`UnwindingNoninterference]

-- Reference pod-execution semantics — Phase 0 falsification spike: a coarse-grained
-- monitor LTS whose event trace makes two-run noninterference NON-vacuous, discharged
-- by the extracted identity delivery theorem. Plan: graceful-puzzling-beaver.md.
lean_lib «PodMachineSpike» where
  roots := #[`PodMachineSpike]

lean_lib «PodCrossView» where
  roots := #[`PodCrossView]

-- Zero static secrets: which boundaries accept a credential someone besides the claimant
-- can produce (docs/design/zero-static-secrets.md). Core Lean, decided instance.
lean_lib «StaticSecrets» where
  roots := #[`StaticSecrets]

-- C2: the identity surface (SVID served per pod) — local-respect over the
-- certificate cache and vm_registry. Imports PodCrossView.
lean_lib «PodCrossViewIdentity» where
  roots := #[`PodCrossViewIdentity]

-- VM-to-VM links (ADR 0017, proposed): the link table's meaning, before any
-- code. Mathlib-free. Not yet listed in the proven-tier workflow; that lands
-- with the implementation (a guardrail path).
lean_lib «LinkTable» where
  roots := #[`LinkTable]

-- ADR 0017 L3: the link predicates as Aeneas extracted them from
-- crates/nucleus-ifc-kernel/src/extracted/link.rs (same scoped run as
-- generated-egress; one disclosed hand-edit, the Funs.lean import retarget).
lean_lib «PortcullisCoreLink» where
  roots := #[`PortcullisCoreLink.Types, `PortcullisCoreLink.Funs]
  srcDir := "generated-link"

-- The extracted predicates are LinkTable.lean's decisions.
lean_lib «LinkTableExtracted» where
  roots := #[`LinkTableExtracted]

-- ADR 0015 E3: TLS termination's meaning (core Lean) and the extracted
-- verdict held to it (the tls slice lives in generated-link, same run).
lean_lib «TlsTermination» where
  roots := #[`TlsTermination]

lean_lib «TlsTerminationExtracted» where
  roots := #[`TlsTerminationExtracted]

-- The proxy–node decision channel: a late answer is dropped, never poisons
-- (ADR 0014 §7, ADR 0015 §2, found by the ADR 0017 rehearsal).
lean_lib «DecisionChannel» where
  roots := #[`DecisionChannel]

lean_lib «DecisionChannelExtracted» where
  roots := #[`DecisionChannelExtracted]

-- ADR 0017: the links gauntlet's verdicts, before the harness decides them
-- (found three times on x86: a "pass" that had not observed what it claims).
lean_lib «GauntletVerdict» where
  roots := #[`GauntletVerdict]

-- The extracted verdicts (`extracted::gauntlet`) are the model's.
lean_lib «GauntletVerdictExtracted» where
  roots := #[`GauntletVerdictExtracted]
-- Program B M1: context-indexed, versioned memory — restriction laws, version-stable
-- observation, assembly recovery, whole-candidate validity (the 6 + 6 > 10 budget
-- counterexample), current-epoch admission, and contextual noninterference by
-- unwinding over bind/propose/publish/revoke. Hand-written model of
-- crates/nucleus-memory-context; Mathlib-free, kernel `decide` only.
lean_lib «MemoryContext» where
  roots := #[`MemoryContext]

-- The identity oracle mirrored in plain Lean (no Aeneas/Mathlib), proved faithful
-- to the extracted `identity_reaches_workload` — the toolchain bridge that lets the
-- iris-lean pod machine branch on the shipped decision. Plan: graceful-puzzling-beaver.md.
lean_lib «IdentityOracleMirror» where
  roots := #[`IdentityOracleMirror]

-- The v2 half of the toolchain bridge: the confidentiality lattice, the material
-- label table, and the principal ceiling, mirrored in plain Lean and PROVED equal
-- to the shipped extraction. Machine v2's mirrors previously had no faithfulness
-- theorem at all.
lean_lib «ConfidentialityOracleMirror» where
  roots := #[`ConfidentialityOracleMirror]

-- The INTEGRITY axis — the second, orthogonal dimension of the reference machine
-- (Machine v3 gate 1). Integrity MEETS where confidentiality JOINS, and its
-- flows-to points the other way; those mirrors need their own anchor.
lean_lib «IntegrityOracleMirror» where
  roots := #[`IntegrityOracleMirror]

-- The CHANNEL dimension (Machine v3 gate 2): delivery becomes a three-argument
-- judgement over (channel, material, principal), and three of the seven channels
-- are material-closed by construction rather than by policy.
lean_lib «ChannelOracleMirror» where
  roots := #[`ChannelOracleMirror]

-- Unwinding theorem instantiated over the real IFCLabel2 lattice (D1/M1b; Mathlib)
lean_lib «UnwindingIFC» where
  roots := #[`UnwindingIFC]

-- Kernel decision logic proofs (decide_pure correctness)
lean_lib «DecidePureProofs» where
  roots := #[`DecidePureProofs]

-- Aeneas-generated pure decision core (from real Rust:
-- crates/nucleus-ifc-kernel/src/exposure.rs::decide_pure and its callees),
-- regenerated by .github/workflows/aeneas-decide-pure.yml. The function bodies
-- are UNMODIFIED Aeneas output; only the module name was retargeted from
-- NucleusIfcKernel to PortcullisCoreDecide so this lib does not collide with
-- the other generated libs. No theorem is proven over it yet
-- (DECIDE_PURE_EXTRACTION_PLAN.md); it is a lean_lib so that the extraction is
-- at least elaborated. Until it was, the committed Funs.lean did not compile
-- and nothing reported it.
lean_lib «PortcullisCoreDecide» where
  roots := #[`PortcullisCoreDecide.Types, `PortcullisCoreDecide.Funs]
  srcDir := "generated-decide"

-- Open statements: one module per row of the repository root's
-- open-statements.toml, `Statements/S<id>.lean`, each holding its claim as a
-- `def claim : Prop` (never a `theorem` with a proof hole). The root module
-- `Statements.lean` imports every row's module, so building this lib builds
-- them all. An explicit root, not `globs`: crates/xtask/src/lean_tier.rs
-- derives the audited tier from roots and refuses a lib declaring globs, so a
-- new row adds an import to Statements.lean rather than an edit here.
-- Convention: Statements/README.md.
lean_lib «Statements» where
  roots := #[`Statements]

-- Declassification rule safety proofs
lean_lib «DeclassifyProofs» where
  roots := #[`DeclassifyProofs]

lean_lib «SessionCeilingProofs» where
  roots := #[`SessionCeilingProofs]

-- Guest device surface (six classes, finite enum) and the `pci=off` floor of
-- nucleus-node's firecracker_config.rs over a tokenised cmdline (#2603).
-- Mathlib-free; parity with the shipped String function is a nucleus-node proptest.
lean_lib «GuestDeviceSurfaceProofs» where
  roots := #[`GuestDeviceSurfaceProofs]

-- GKAT syntax + equational axioms (POPL'20 Fig.1) and the single-state Salomaa
-- reduction (existence via W1/U5/S1/S4, uniqueness via W3) — the base case of the
-- completeness reduction, done syntactically. General-n existence is open.
lean_lib «GkatSyntaxProofs» where
  roots := #[`GkatSyntaxProofs]

lean_lib «GkatGuardedStringProofs» where
  roots := #[`GkatGuardedStringProofs]

lean_lib «GkatInexpressibleProofs» where
  roots := #[`GkatInexpressibleProofs]

lean_lib «GkatUniquenessFrontierProofs» where
  roots := #[`GkatUniquenessFrontierProofs]

lean_lib «GkatExistenceFrontierProofs» where
  roots := #[`GkatExistenceFrontierProofs]

-- UA₂ = UA₁ + a guard-pullback witness: the wp-definability decomposition of the
-- Uniqueness Axiom, and a new sufficient condition for GKAT-solvability.
lean_lib «GkatUAIndependenceProofs» where
  roots := #[`GkatUAIndependenceProofs]

-- Semantic observation layer: guard-definability ⟺ descent to the observation
-- quotient, with a certified non-definable (regime-3) crossing.
lean_lib «GkatObservationProofs» where
  roots := #[`GkatObservationProofs]

-- No guard-pullback witness exists for a genuine action (the model side of the
-- obstruction, via GkatGS.sound in the guarded-string model).
lean_lib «GkatPullbackWitnessProofs» where
  roots := #[`GkatPullbackWitnessProofs]

lean_lib «GkatDerivativeProofs» where
  roots := #[`GkatDerivativeProofs]

-- Where the pullback witnesses come from: well-nested systems are witness-free
-- (Track 1), and the regime-1 witness is sound under a test-invariance hypothesis
-- (Track 2, KA-with-hypotheses).
lean_lib «GkatWellNestedProofs» where
  roots := #[`GkatWellNestedProofs]

lean_lib «GkatBisimulationProofs» where
  roots := #[`GkatBisimulationProofs]

lean_lib «GkatCompletenessProofs» where
  roots := #[`GkatCompletenessProofs]

lean_lib «GkatDerivativeFiniteProofs» where
  roots := #[`GkatDerivativeFiniteProofs]

lean_lib «GkatDecisionProofs» where
  roots := #[`GkatDecisionProofs]

lean_lib «GkatBehaviorProofs» where
  roots := #[`GkatBehaviorProofs]

lean_lib «GkatInexpressibilityProofs» where
  roots := #[`GkatInexpressibilityProofs]

lean_lib «GkatCoequationProofs» where
  roots := #[`GkatCoequationProofs]

lean_lib «GkatFaithfulnessProofs» where
  roots := #[`GkatFaithfulnessProofs]

-- Kleene synthesis, Phase 1: the GKAT automaton carrier `GAut` (finite, BExp-guarded,
-- deterministic), the derivative automaton `derivAut e` (guarded transitions read off
-- `next`, `autLang = den`), well-formedness, and the automaton-level nesting coequation
-- `Nested` — proven for every `derivAut e` and shown to reject the Fig 3 witness. Toward
-- the completeness half `W ⊆ {⟦e⟧}` (rel UA).
lean_lib «GkatKleeneProofs» where
  roots := #[`GkatKleeneProofs]

-- The n-ary decomposition of the Uniqueness Axiom: chain-elimination reduces an
-- n-state guarded cycle to a single W3 loop given a pullback witness per crossing
-- (UAₙ = UA₁ + (n−1) witnesses).
lean_lib «GkatChainEliminationProofs» where
  roots := #[`GkatChainEliminationProofs]

-- Snapshot clone-safety: the cmdline key classification is disjoint, the
-- snapshot_safety guard is sound+complete, and unsafety is fail-closed (monotone).
-- Lifts the Rust test-gates #2300/#2301; bound to production by the snapshot.rs
-- parity test.
lean_lib «SnapshotCloneSafetyProofs» where
  roots := #[`SnapshotCloneSafetyProofs]

-- One-theorem admissibility for user-defined loops: a monotone endomap on the
-- exposure lattice inherits the ratchet at its least fixpoint (Knaster–Tarski by
-- strict rank ascent). Ties the shipped session-ceiling fold to that lfp.
lean_lib «ExposureLoopFixpointProofs» where
  roots := #[`ExposureLoopFixpointProofs]

-- GKAT guarded loop ↔ least fixed point: GKAT's unique guarded fixed point of a
-- monotone body coincides with the Knaster–Tarski lfp our ratchet computes, so a
-- guarded loop inherits the ratchet; the general-guard boundary is a falsification.
lean_lib «GkatGuardedLoopBridge» where
  roots := #[`GkatGuardedLoopBridge]

-- GKAT `while b do body` as a monotone cascade step: under a guardedness
-- condition on the test, the guarded loop is a monotone endomap that inherits the
-- ratchet — extends the cascade surface to if/while.
lean_lib «GkatWhileStep» where
  roots := #[`GkatWhileStep]

-- A minimal ordered (inequational) GKAT: the least-fixpoint / star-induction rule,
-- proven sound for guarded-string language inclusion. The Kozen/DDP-style order the
-- equational theory drops (using Salomaa/UA instead).
lean_lib «GkatOrderedProofs» where
  roots := #[`GkatOrderedProofs]

-- User-authored cascades over the REAL derivation diamond inherit the ratchet:
-- RankedLattice instance for the DerivationClass lattice + monotone step
-- vocabulary + the one-theorem cascade admissibility (loop_admissible fired at
-- the shipped lattice). Anchored to production by the Rust parity test (Brick B).
lean_lib «DerivationCascadeAdmissible» where
  roots := #[`DerivationCascadeAdmissible]

lean_lib «ReceiptChainProofs» where
  roots := #[`ReceiptChainProofs]

-- FlowGraph causal DAG proofs (label monotonicity, taint preservation)
lean_lib «FlowGraphProofs» where
  roots := #[`FlowGraphProofs]

-- Compartment ceiling proofs (research/draft/execute/breakglass ordering)
lean_lib «CompartmentProofs» where
  roots := #[`CompartmentProofs]

-- Delegation narrowing proofs (monotone attenuation, scope subset)
lean_lib «DelegationProofs» where
  roots := #[`DelegationProofs]

-- DerivationClass DPI invariant proofs (no silent cleansing, monotone join)
lean_lib «DerivationProofs» where
  roots := #[`DerivationProofs]

-- IFC semilattice typeclass instances: ConfLevel, IntegLevel, IFCLabel2 (#1123-#1127)
lean_lib «IFCSemilatticeProofs» where
  roots := #[`IFCSemilatticeProofs]

-- Register the remaining categorical-proof modules as build targets so the
-- olog catkb audit can resolve `#print axioms` and run the leanchecker
-- second-kernel re-check against their built oleans (DoD B4/B5). These hold
-- PROVEN theorems the KB cites (category / delegation-category / Galois).
lean_lib «CategoryProofs» where
  roots := #[`CategoryProofs]

lean_lib «DelegationCategoryProofs» where
  roots := #[`DelegationCategoryProofs]

lean_lib «GaloisConnectionProofs» where
  roots := #[`GaloisConnectionProofs]

-- Generic attenuation algebra: deflationary+monotone closure, meet-cap
-- collapse, chain order-independence (Lean side of src/attenuation.rs)
lean_lib «AttenuationProofs» where
  roots := #[`AttenuationProofs]

-- Aeneas-generated attenuation core (from real Rust: crates/portcullis-core/
-- src/attenuation.rs's `chain_effective_authority`, extracted directly — the
-- source crate for this extraction IS portcullis-core, so the ONE hand-edit is
-- retargeting Funs.lean's `import PortcullisCore.Types` to
-- `import PortcullisCoreAttenuation.Types`, matching the same
-- one-disclosed-hand-edit convention as every other generated-* lib here, so
-- this lib's inner `namespace portcullis_core` doesn't collide with the
-- whole-crate «PortcullisCore» lib's own Types.lean when both are on the
-- dependency graph (they remain mutually un-importable, same as the other
-- generated-* libs are with each other).
lean_lib «PortcullisCoreAttenuation» where
  roots := #[
    `PortcullisCoreAttenuation.Types,
    `PortcullisCoreAttenuation.FunsExternal,
    `PortcullisCoreAttenuation.Funs
  ]
  srcDir := "generated-attenuation"

-- Chain order-independence proven OVER the Aeneas-generated core above (not a
-- hand-written mirror): `chain_effective_authority`'s actual extracted `.fold`
-- body, for ANY lawful `category.Lattice` dictionary, folding a cap list in
-- either direction yields `leq`-equivalent results. Strictly stronger than
-- `AttenuationProofs.lean`'s hand-mirror of the same claim.
lean_lib «AttenuationChainExtracted» where
  roots := #[`AttenuationChainExtracted]

-- Semantic IFC: Galois connection on propositions, channel model, soundness
lean_lib «SemanticIFC» where
  roots := #[`SemanticIFC]

-- Decidable internal logic: Bool-valued mirrors of Proposition for finite Secret types
-- (Issue #1428, tracking #1427)
lean_lib «SemanticIFCDecidable» where
  roots := #[`SemanticIFCDecidable]

-- Čech cohomology scaffold for finite posets (Phase 8 Y6.0, issue #1493)
-- Load-bearing prerequisite for alignment_tax = H¹ theorem (#1479).
lean_lib «CechCohomology» where
  roots := #[`CechCohomology]

-- Comparison Theorem: Čech ≅ Topos for finite Alexandrov posets (#1493)
-- Proof skeleton replacing the comparison axiom.
lean_lib «ComparisonTheorem» where
  roots := #[`ComparisonTheorem]

-- GF(2) rank-nullity scaffold supporting Honest Fundamental Theorem.
lean_lib «RankNullity» where
  roots := #[`RankNullity]

-- Simplex acyclicity: cone construction for H¹ = 0 under uniform presheaf.
lean_lib «SimplexAcyclic» where
  roots := #[`SimplexAcyclic]

-- Alignment Tax bridge: operational declassification count = rank H¹.
lean_lib «AlignmentTaxBridge» where
  roots := #[`AlignmentTaxBridge]

-- Universal Detection Impossibility: abstract Rice-style theorem.
lean_lib «UniversalDetection» where
  roots := #[`UniversalDetection]

-- Mathlib bridge: gaussRankBool ↔ Matrix.rank for unconditional closure.
lean_lib «MatrixBridge» where
  roots := #[`MatrixBridge]

-- Multi-agent cohomology: lifting IFC sheaf to communication graphs.
lean_lib «MultiAgentCohomology» where
  roots := #[`MultiAgentCohomology]

-- Concrete alignment-tax non-vacuity: smoke tests on diamond / directInject.
lean_lib «AlignmentTaxConcrete» where
  roots := #[`AlignmentTaxConcrete]

-- Braid-group cohomology speculation: divisibility checks + research targets.
lean_lib «BraidCohomology» where
  roots := #[`BraidCohomology]

-- AugmentedBorromean: adds missing obs_ac, empirically tests S₃ symmetry.
lean_lib «AugmentedBorromean» where
  roots := #[`AugmentedBorromean]

-- AugmentedBorromeanActions: explicit S₃ permutation matrices on C¹, rank tests.
lean_lib «AugmentedBorromeanActions» where
  roots := #[`AugmentedBorromeanActions]

-- AugmentedBorromeanTheorems: formal theorems for the S₃ action values.
lean_lib «AugmentedBorromeanTheorems» where
  roots := #[`AugmentedBorromeanTheorems]

-- BraidObstruction: char-2 obstruction to braid-group lift via set-theoretic rack.
lean_lib «BraidObstruction» where
  roots := #[`BraidObstruction]

-- DiamondActions: Z/2 action test on diamondSite's H¹ = 2.
lean_lib «DiamondActions» where
  roots := #[`DiamondActions]

-- RealWorldActions: Z/2 action tests on BLP, Biba, PrivEsc, Indirect posets.
lean_lib «RealWorldActions» where
  roots := #[`RealWorldActions]

-- Braid empirical: S₃ symmetry + Brunnian drop tests via native_decide.
lean_lib «BraidEmpirical» where
  roots := #[`BraidEmpirical]

-- Braid analysis: structural explanation of BraidEmpirical's 36/44 asymmetry.
lean_lib «BraidAnalysis» where
  roots := #[`BraidAnalysis]

-- Alignment sample complexity: Fano-analog lower bound for fine-tuning.
lean_lib «AlignmentSampleComplexity» where
  roots := #[`AlignmentSampleComplexity]

-- Compositional alignment: Mayer-Vietoris-analog for spec composition.
lean_lib «CompositionalAlignment» where
  roots := #[`CompositionalAlignment]
-- PAC / VC-dimension bridge: classical learning-theory equivalence for rank H¹.
lean_lib «PACVCBridge» where
  roots := #[`PACVCBridge]

-- Universality theorem: rank H¹ is a complete invariant for alignment specs.
lean_lib «UniversalityTheorem» where
  roots := #[`UniversalityTheorem]

-- Higher obstruction theory: H² and Grothendieck spectral sequence analog.
lean_lib «HigherObstruction» where
  roots := #[`HigherObstruction]

-- Euler characteristic: single-invariant collapse + Möbius combinatorial bridge.
lean_lib «EulerCharacteristic» where
  roots := #[`EulerCharacteristic]
-- Entropic cocycle: Shannon-entropy-valued H¹ class (Baudot-Bennequin analog).
lean_lib «EntropicCocycle» where
  roots := #[`EntropicCocycle]
-- Quantum extension: von Neumann cocycle + Born-rule quadratic sample bound.
lean_lib «QuantumExtension» where
  roots := #[`QuantumExtension]
-- Persistent alignment: barcode-valued cost over training filtrations.
lean_lib «PersistentAlignment» where
  roots := #[`PersistentAlignment]

-- Lipschitz-equivariance: certified robustness radius from rank H¹.
lean_lib «LipschitzEquivariance» where
  roots := #[`LipschitzEquivariance]

-- Monoidal structure on permission composition (meet/join commutative monoids,
-- distributive lattice). Imported by ConstructiveSecurity as the capability-
-- lattice instance Φ. Mathlib-free; pure Lean core.
lean_lib «MonoidalPermissionProofs» where
  roots := #[`MonoidalPermissionProofs]

-- Constructive cryptography (Maurer TOSCA 2011): cryptographic algebra +
-- compatible pseudo-metric, the construction relation R --(π,ε)--> S, and the
-- composition theorem (serial/parallel/identity). Mathlib-free; pure Lean core.
-- Instantiates Φ with the permission lattice (imports MonoidalPermissionProofs).
lean_lib «ConstructiveSecurity» where
  roots := #[`ConstructiveSecurity]

-- WASI 0.3.0 world functor: capability lattice → component import world.
-- φ : CapabilityLevel → WasiGrant is a lattice homomorphism (meet/join/bounds
-- preserved), so "most-restrictive-wins compiles to import intersection".
-- Mirrors crates/portcullis-wasi/src/lib.rs. Mathlib-free; pure Lean core.
lean_lib «WasiWorldFunctor» where
  roots := #[`WasiWorldFunctor]

-- Soundness of the WASI IFC boundary monitor: the floating label admits a sink
-- iff every source read admits it (monitor_sound). The formal backing FIDES
-- lacks. Mirrors crates/portcullis-wasi/src/ifc.rs (+ host.rs enforcement).
lean_lib «WasiIfcBoundary» where
  roots := #[`WasiIfcBoundary]

-- Previously-orphaned PROVEN libs: sorry-free and kernel-checked but never
-- registered as build targets, so `lake build` / CI never compiled them even
-- though README cites the Belnap bilattice as "kernel-checked". Registering
-- them puts the cited claims under the proven-tier CI gate. Both verified to
-- compile clean against the pinned toolchain (2026-06-21).
lean_lib «BelnapDecisionProofs» where
  roots := #[`BelnapDecisionProofs]

lean_lib «RepairAlgebraProofs» where
  roots := #[`RepairAlgebraProofs]

-- NOTE: LabeledTypeProofs.lean and CategoryProofs.lean are NOT registered /
-- gated here because they do NOT currently compile against the pinned toolchain
-- (LabeledTypeProofs uses unbound auto-implicits under `autoImplicit := false`;
-- CategoryProofs is missing a `Min CapabilityLevel` instance after a Mathlib
-- order refactor). They were orphaned/ungated and silently rotted. Tracked as
-- Tier 3 (STALE) in CONJECTURES.md — do not cite them as proven until repaired.
-- CategoryProofs remains a lean_lib target above (pre-existing) but is excluded
-- from the proven-tier build list in portcullis-core-proven-lean.yml.

-- K4: governance-monotonicity completeness (mathlib-free model + crux proof).
-- Production's proof-of-record: nucleus-policy-kernel/tests/model_parity.rs pins
-- the shipped `decide`/`governance_monotone` to `governance_monotone_iff` here,
-- so it is BUILT and axiom-audited in the proven tier (#2565), not a spike.
lean_lib «GovernanceCompletenessSpike» where
  roots := #[`GovernanceCompletenessSpike]

-- Aeneas-generated certificate-chain walk (from real Rust: crates/portcullis-
-- core/src/certchain.rs's `chain_attenuates`, the monotone-attenuation step
-- of `portcullis::certificate::verify_certificate` restated over an abstract
-- lattice — #2451). Same one-disclosed-hand-edit convention as
-- generated-attenuation: Funs/FunsExternal import `PortcullisCoreCertChain.Types`
-- instead of the crate-wide `PortcullisCore.Types`.
lean_lib «PortcullisCoreCertChain» where
  roots := #[
    `PortcullisCoreCertChain.Types,
    `PortcullisCoreCertChain.FunsExternal,
    `PortcullisCoreCertChain.Funs
  ]
  srcDir := "generated-certchain"

-- Chain monotonicity proven OVER the generated core above: if the extracted
-- per-hop step folds to `true`, every block's effective permissions are `leq`
-- its parent's, for chains of any length (induction, not bounded model
-- checking — strictly stronger than the Kani DEL harnesses on this property).
lean_lib «CertChainMonotoneExtracted» where
  roots := #[`CertChainMonotoneExtracted]
