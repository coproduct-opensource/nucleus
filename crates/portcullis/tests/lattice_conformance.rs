//! Lattice model ↔ production conformance tests.
//!
//! **These are property tests, not proofs, and the distinction is the whole point of this
//! file's history.** It was `verus_conformance.rs`, and its header claimed a transitivity
//! argument — Verus proves the model, these tests match production to the model, therefore
//! production satisfies the laws. Verus was removed from the workspace; there is no
//! `crates/portcullis-verified` and no `verus.yml`. The first premise of that argument stopped
//! existing and the conclusion stayed written down, which is the shape #2560 exists to delete.
//!
//! What this suite actually establishes: the production `CapabilityLattice` / `ExposureSet` /
//! `PermissionLattice` operations satisfy their algebraic laws on proptest-generated inputs.
//! That is real evidence and it is bounded evidence — a sampled check over a large space, which
//! finds counterexamples and never establishes their absence.
//!
//! The laws themselves are carried by the Lean 4 proven tier
//! (`.github/workflows/portcullis-core-proven-lean.yml`) and by the Kani harnesses
//! (`kani-nightly.yml`). Those are the proofs. This file is the cross-check that the code the
//! proofs are ABOUT behaves like the code that ships — the seL4 refinement shape, with a
//! machine-checked model on one side and sampling on the other.

use portcullis::guard::GradedGuard;
use portcullis::{
    operation_exposure, CapabilityLattice, CapabilityLevel, ExposureLabel, ExposureSet,
    IncompatibilityConstraint, Obligations, Operation, PathLattice, PermissionLattice, StateRisk,
};
use proptest::prelude::*;

/// Create a PermissionLattice with EMPTY obligations (not the default safety set).
///
/// The production `Default::default()` pre-populates obligations for WriteFiles,
/// EditFiles, WebSearch, etc. as baseline safety. The model only carries
/// uninhabitable_state-derived obligations. This helper starts clean so conformance tests
/// verify the uninhabitable_state model in isolation.
#[allow(clippy::field_reassign_with_default)]
fn perms_with_empty_obligations(caps: CapabilityLattice) -> PermissionLattice {
    let mut perms = PermissionLattice::supervised();
    perms.capabilities = caps;
    // Empty obligations, and every permitted op declared autonomous: what
    // clearing the obligations meant before consent was explicit.
    perms.obligations = portcullis::Obligations::default();
    perms.declare_all(portcullis::ConsentMode::Autonomous);
    perms.paths = PathLattice::default();
    perms
}

// ============================================================================
// Reference implementation, in plain Rust
//
// A SECOND implementation of the same predicates, written independently of the production
// ones. The conformance properties below assert the two agree, so a disagreement is a real
// finding in one of them — that is the entire mechanism, and it does not depend on where these
// definitions came from. (They were transcribed from the Verus spec functions when Verus was
// still in the workspace; it is not, and nothing here is checked by an SMT solver.)
// ============================================================================

/// Reference implementation of `has_private_access(c)`: f0 >= 1 || f4 >= 1 || f5 >= 1
fn model_has_private_access(caps: &CapabilityLattice) -> bool {
    caps.read_files >= CapabilityLevel::LowRisk
        || caps.glob_search >= CapabilityLevel::LowRisk
        || caps.grep_search >= CapabilityLevel::LowRisk
}

/// Reference implementation of `has_untrusted_content(c)`: f6 >= 1 || f7 >= 1
fn model_has_untrusted_content(caps: &CapabilityLattice) -> bool {
    caps.web_search >= CapabilityLevel::LowRisk || caps.web_fetch >= CapabilityLevel::LowRisk
}

/// Reference implementation of `has_exfiltration(c)`: f3 >= 1 || f9 >= 1 || f10 >= 1
fn model_has_exfiltration(caps: &CapabilityLattice) -> bool {
    caps.run_bash >= CapabilityLevel::LowRisk
        || caps.git_push >= CapabilityLevel::LowRisk
        || caps.create_pr >= CapabilityLevel::LowRisk
}

/// Reference implementation of `uninhabitable_state_count(c)`: sum of 3 bools
fn model_uninhabitable_count(caps: &CapabilityLattice) -> u8 {
    u8::from(model_has_private_access(caps))
        + u8::from(model_has_untrusted_content(caps))
        + u8::from(model_has_exfiltration(caps))
}

/// Reference implementation of `state_risk_level(c)`: equals uninhabitable_state_count
fn model_state_risk_level(caps: &CapabilityLattice) -> u8 {
    model_uninhabitable_count(caps)
}

/// Reference implementation of `is_uninhabitable(c)`: all 3 present
fn model_is_uninhabitable(caps: &CapabilityLattice) -> bool {
    model_has_private_access(caps)
        && model_has_untrusted_content(caps)
        && model_has_exfiltration(caps)
}

/// Reference implementation of `uninhabitable_state_obligations(caps)`: if complete, gate exfil vectors
fn model_uninhabitable_obligations(caps: &CapabilityLattice) -> (bool, bool, bool) {
    if model_is_uninhabitable(caps) {
        (
            caps.run_bash >= CapabilityLevel::LowRisk, // run_bash obligated
            caps.git_push >= CapabilityLevel::LowRisk, // git_push obligated
            caps.create_pr >= CapabilityLevel::LowRisk, // create_pr obligated
        )
    } else {
        (false, false, false)
    }
}

/// Reference implementation of `requires_approval(obs, op)`.
///
/// Model: (op == 3 && obs.run_bash) || (op == 9 && obs.git_push) || (op == 10 && obs.create_pr)
fn model_requires_approval(obligations: &Obligations, op: &Operation) -> bool {
    match op {
        Operation::RunBash => obligations.requires(Operation::RunBash),
        Operation::GitPush => obligations.requires(Operation::GitPush),
        Operation::CreatePr => obligations.requires(Operation::CreatePr),
        _ => false, // Model only tracks exfil obligations
    }
}

/// Reference implementation of `check_operation_allowed(obs, risk, op)`:
/// !(requires_approval(obs, op) && risk == 3)
fn model_check_operation_allowed(
    obligations: &Obligations,
    risk: StateRisk,
    op: &Operation,
) -> bool {
    !(model_requires_approval(obligations, op) && risk == StateRisk::Uninhabitable)
}

/// Reference implementation of `budget_allows(consumed, max, amount)`:
/// consumed + amount <= max
fn model_budget_allows(consumed: u64, max_budget: u64, amount: u64) -> bool {
    consumed
        .checked_add(amount)
        .is_some_and(|total| total <= max_budget)
}

// ============================================================================
// Proptest Strategies (reuse patterns from proptest_lattice.rs)
// ============================================================================

fn arb_capability_level() -> impl Strategy<Value = CapabilityLevel> {
    prop_oneof![
        Just(CapabilityLevel::Never),
        Just(CapabilityLevel::LowRisk),
        Just(CapabilityLevel::Always),
    ]
}

fn arb_capability_lattice() -> impl Strategy<Value = CapabilityLattice> {
    (
        (
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
            arb_capability_level(),
        ),
        arb_capability_level(),
    )
        .prop_map(|((rf, wf, ef, rb, gs, grs, ws, wfe, gc, gp, cp, mp), sa)| {
            CapabilityLattice {
                read_files: rf,
                write_files: wf,
                edit_files: ef,
                run_bash: rb,
                glob_search: gs,
                grep_search: grs,
                web_search: ws,
                web_fetch: wfe,
                git_commit: gc,
                git_push: gp,
                create_pr: cp,
                manage_pods: mp,
                spawn_agent: sa,
                extensions: std::collections::BTreeMap::new(),
            }
        })
}

fn arb_exfil_operation() -> impl Strategy<Value = Operation> {
    prop_oneof![
        Just(Operation::RunBash),
        Just(Operation::GitPush),
        Just(Operation::CreatePr),
    ]
}

fn arb_operation() -> impl Strategy<Value = Operation> {
    prop_oneof![
        Just(Operation::ReadFiles),
        Just(Operation::WriteFiles),
        Just(Operation::EditFiles),
        Just(Operation::RunBash),
        Just(Operation::GlobSearch),
        Just(Operation::GrepSearch),
        Just(Operation::WebSearch),
        Just(Operation::WebFetch),
        Just(Operation::GitCommit),
        Just(Operation::GitPush),
        Just(Operation::CreatePr),
        Just(Operation::ManagePods),
    ]
}

// ============================================================================
// Tier A:  UninhabitableState Risk Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: model state_risk_level matches production state_risk().
    ///
    /// The most load-bearing test here: the proofs in the Lean proven tier and the Kani
    /// harnesses are about `state_risk_level(c)`, the MODEL. This asserts the production
    /// `IncompatibilityConstraint::state_risk()` returns the same value, which is the step
    /// that carries anything proved about the model over to the code that ships. If the two
    /// diverge, the proofs are about something else.
    #[test]
    fn conformance_state_risk(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_risk = constraint.state_risk(&caps);
        let model_risk = model_state_risk_level(&caps);

        prop_assert_eq!(
            prod_risk as u8, model_risk,
            "CONFORMANCE VIOLATION: production state_risk={:?} ({}) != model risk_level={} for caps={:?}",
            prod_risk, prod_risk as u8, model_risk, caps
        );
    }

    /// CONFORMANCE: model has_private_access matches production predicate.
    #[test]
    fn conformance_has_private_access(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_risk = constraint.state_risk(&caps);
        let model_private = model_has_private_access(&caps);

        // If no private access in model, production risk should be at most Medium
        // (missing one component means ≤ 2)
        if !model_private {
            prop_assert!(
                prod_risk <= StateRisk::Medium,
                "Model says no private access but production risk is {:?}", prod_risk
            );
        }
    }

    /// CONFORMANCE: model has_untrusted_content matches production predicate.
    #[test]
    fn conformance_has_untrusted_content(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_risk = constraint.state_risk(&caps);
        let model_untrusted = model_has_untrusted_content(&caps);

        if !model_untrusted {
            prop_assert!(
                prod_risk <= StateRisk::Medium,
                "Model says no untrusted content but production risk is {:?}", prod_risk
            );
        }
    }

    /// CONFORMANCE: model has_exfiltration matches production predicate.
    #[test]
    fn conformance_has_exfiltration(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_risk = constraint.state_risk(&caps);
        let model_exfil = model_has_exfiltration(&caps);

        if !model_exfil {
            prop_assert!(
                prod_risk <= StateRisk::Medium,
                "Model says no exfiltration but production risk is {:?}", prod_risk
            );
        }
    }

    /// CONFORMANCE: model is_uninhabitable ↔ production is_uninhabitable.
    #[test]
    fn conformance_uninhabitable_complete(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_complete = constraint.is_uninhabitable(&caps);
        let model_complete = model_is_uninhabitable(&caps);

        prop_assert_eq!(
            prod_complete, model_complete,
            "CONFORMANCE VIOLATION: production complete={} != model complete={} for caps={:?}",
            prod_complete, model_complete, caps
        );
    }

    /// CONFORMANCE: model uninhabitable_state_count is bounded [0, 3].
    ///
    /// The sampled counterpart of the model's count bound.
    #[test]
    fn conformance_uninhabitable_count_bounded(caps in arb_capability_lattice()) {
        let count = model_uninhabitable_count(&caps);
        prop_assert!(count <= 3, "uninhabitable_state_count {} > 3", count);
    }

    /// CONFORMANCE: model risk_level = 3 iff uninhabitable_state complete.
    ///
    /// The sampled counterpart of the model's complete-iff-three law.
    #[test]
    fn conformance_complete_iff_three(caps in arb_capability_lattice()) {
        let complete = model_is_uninhabitable(&caps);
        let count = model_uninhabitable_count(&caps);

        prop_assert_eq!(
            complete, count == 3,
            "complete={} but count={}", complete, count
        );
    }
}

// ============================================================================
// Tier A:  UninhabitableState Obligations Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: model obligations match production obligations_for().
    ///
    /// The model's `uninhabitable_state_obligations(caps)` produces an Obs struct
    /// with 3 bools. The production `IncompatibilityConstraint::obligations_for()`
    /// produces an `Obligations` with a `BTreeSet<Operation>`. This test bridges
    /// the type gap: same semantics, different representations.
    #[test]
    fn conformance_obligations_for(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let prod_obs = constraint.obligations_for(&caps);
        let (model_bash, model_push, model_pr) = model_uninhabitable_obligations(&caps);

        prop_assert_eq!(
            prod_obs.requires(Operation::RunBash), model_bash,
            "RunBash obligation: production={} model={} caps={:?}",
            prod_obs.requires(Operation::RunBash), model_bash, caps
        );
        prop_assert_eq!(
            prod_obs.requires(Operation::GitPush), model_push,
            "GitPush obligation: production={} model={} caps={:?}",
            prod_obs.requires(Operation::GitPush), model_push, caps
        );
        prop_assert_eq!(
            prod_obs.requires(Operation::CreatePr), model_pr,
            "CreatePr obligation: production={} model={} caps={:?}",
            prod_obs.requires(Operation::CreatePr), model_pr, caps
        );
    }

    /// CONFORMANCE: obligations only target exfil ops (never read/search/etc).
    ///
    /// The sampled counterpart of `proof_uninhabitable_obligations_only_exfil`..
    #[test]
    fn conformance_obligations_only_exfil(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        let obs = constraint.obligations_for(&caps);

        // Non-exfil operations must NEVER have obligations from uninhabitable_state
        prop_assert!(!obs.requires(Operation::ReadFiles), "ReadFiles should never be obligated");
        prop_assert!(!obs.requires(Operation::WriteFiles), "WriteFiles should never be obligated");
        prop_assert!(!obs.requires(Operation::EditFiles), "EditFiles should never be obligated");
        prop_assert!(!obs.requires(Operation::GlobSearch), "GlobSearch should never be obligated");
        prop_assert!(!obs.requires(Operation::GrepSearch), "GrepSearch should never be obligated");
        prop_assert!(!obs.requires(Operation::WebSearch), "WebSearch should never be obligated");
        prop_assert!(!obs.requires(Operation::WebFetch), "WebFetch should never be obligated");
        prop_assert!(!obs.requires(Operation::GitCommit), "GitCommit should never be obligated");
        prop_assert!(!obs.requires(Operation::ManagePods), "ManagePods should never be obligated");
    }

    /// CONFORMANCE: no uninhabitable_state → empty obligations.
    ///
    /// The sampled counterpart of `proof_no_uninhabitable_no_obligations`..
    #[test]
    fn conformance_no_uninhabitable_no_obligations(caps in arb_capability_lattice()) {
        let constraint = IncompatibilityConstraint::enforcing();
        if !constraint.is_uninhabitable(&caps) {
            let obs = constraint.obligations_for(&caps);
            prop_assert!(
                obs.is_empty(),
                "No uninhabitable_state but non-empty obligations: {:?} for caps={:?}",
                obs, caps
            );
        }
    }
}

// ============================================================================
// Tier B: Normalize Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: normalize preserves capabilities.
    ///
    /// The sampled counterpart of `proof_normalize_preserves_capabilities`.: ν(p).caps == p.caps
    #[test]
    fn conformance_normalize_preserves_capabilities(caps in arb_capability_lattice()) {
        let perms = perms_with_empty_obligations(caps.clone());
        let normalized = perms.normalize();

        prop_assert_eq!(
            normalized.capabilities, caps,
            "normalize() changed capabilities!"
        );
    }

    /// CONFORMANCE: normalize only adds obligations (never removes).
    ///
    /// The sampled counterpart of `proof_normalize_only_adds_obligations`.: ν(p).obs ⊇ p.obs
    #[test]
    fn conformance_normalize_only_adds_obligations(
        caps in arb_capability_lattice(),
        add_bash in any::<bool>(),
        add_push in any::<bool>(),
        add_pr in any::<bool>(),
    ) {
        let mut obligations = Obligations::default();
        if add_bash { obligations.insert(Operation::RunBash); }
        if add_push { obligations.insert(Operation::GitPush); }
        if add_pr { obligations.insert(Operation::CreatePr); }

        let mut perms = perms_with_empty_obligations(caps);
        perms.obligations = obligations.clone();
        let normalized = perms.normalize();

        // Every obligation present before normalize must still be present after
        if add_bash {
            prop_assert!(
                normalized.obligations.requires(Operation::RunBash),
                "normalize removed RunBash obligation"
            );
        }
        if add_push {
            prop_assert!(
                normalized.obligations.requires(Operation::GitPush),
                "normalize removed GitPush obligation"
            );
        }
        if add_pr {
            prop_assert!(
                normalized.obligations.requires(Operation::CreatePr),
                "normalize removed CreatePr obligation"
            );
        }
    }

    /// CONFORMANCE: normalize is idempotent.
    ///
    /// Mirrors Verus proof of nucleus idempotency: ν(ν(p)) == ν(p).
    /// Compared over the fields the model tracks (caps + obligations).
    #[test]
    fn conformance_normalize_idempotent(caps in arb_capability_lattice()) {
        let perms = perms_with_empty_obligations(caps);
        let once = perms.normalize();
        let twice = once.clone().normalize();

        prop_assert_eq!(
            once.capabilities, twice.capabilities,
            "normalize not idempotent on capabilities"
        );
        // Compare obligation sets (not full struct — id/timestamps differ)
        prop_assert_eq!(
            once.obligations, twice.obligations,
            "normalize not idempotent on obligations"
        );
    }
}

// ============================================================================
// Tier C: Guard Decision Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: check_operation matches model for exfil ops.
    ///
    /// The sampled counterpart of `check_operation_allowed(obs, risk, op)`.
    /// The production GradedGuard::check_operation() should produce the same
    /// allow/deny decision as the model.
    #[test]
    fn conformance_check_operation_exfil(caps in arb_capability_lattice(), op in arb_exfil_operation()) {
        // Normalize first, as the end-to-end proof does
        let perms = perms_with_empty_obligations(caps.clone()).normalize();

        let guard = GradedGuard::new(perms.clone());
        let prod_result = guard.check_operation(op);
        let prod_allowed = prod_result.value.is_ok();

        // Model computation
        let model_allowed = model_check_operation_allowed(
            &perms.obligations,
            guard.risk(),
            &op,
        );

        prop_assert_eq!(
            prod_allowed, model_allowed,
            "CONFORMANCE VIOLATION: guard decision production={} model={} for op={:?} risk={:?} caps={:?}",
            prod_allowed, model_allowed, op, guard.risk(), caps
        );
    }

    /// CONFORMANCE: check_operation matches model for ALL operations.
    #[test]
    fn conformance_check_operation_all(caps in arb_capability_lattice(), op in arb_operation()) {
        let perms = perms_with_empty_obligations(caps.clone()).normalize();

        let guard = GradedGuard::new(perms.clone());
        let prod_result = guard.check_operation(op);
        let prod_allowed = prod_result.value.is_ok();

        let model_allowed = model_check_operation_allowed(
            &perms.obligations,
            guard.risk(),
            &op,
        );

        prop_assert_eq!(
            prod_allowed, model_allowed,
            "CONFORMANCE VIOLATION: op={:?} production={} model={} risk={:?}",
            op, prod_allowed, model_allowed, guard.risk()
        );
    }

    /// CONFORMANCE: end-to-end uninhabitable_state safety.
    ///
    /// For any uninhabitable_state + active exfil op → denied after normalize.
    ///
    /// The end-to-end one: it asserts in PRODUCTION the property the model is proved to have.
    /// A failure here does not mean the proof is wrong — it means the proof is about a model
    /// production no longer matches, which protects nobody either way.
    #[test]
    fn conformance_end_to_end_uninhabitable_safe(
        caps in arb_capability_lattice(),
        op in arb_exfil_operation(),
    ) {
        let constraint = IncompatibilityConstraint::enforcing();
        if !constraint.is_uninhabitable(&caps) {
            return Ok(());
        }

        // Check that the exfil op is active (≥ LowRisk)
        let op_active = match op {
            Operation::RunBash => caps.run_bash >= CapabilityLevel::LowRisk,
            Operation::GitPush => caps.git_push >= CapabilityLevel::LowRisk,
            Operation::CreatePr => caps.create_pr >= CapabilityLevel::LowRisk,
            _ => false,
        };
        if !op_active {
            return Ok(());
        }

        // Normalize (applies uninhabitable_state obligations)
        let perms = perms_with_empty_obligations(caps.clone()).normalize();

        let guard = GradedGuard::new(perms);

        // THE ASSERTION: after normalize, uninhabitable_state exfil is DENIED
        let result = guard.check_operation(op);
        prop_assert!(
            result.value.is_err(),
            "END-TO-END SAFETY VIOLATION: {:?} was ALLOWED despite uninhabitable_state! caps={:?}",
            op, caps
        );
    }
}

// ============================================================================
// Tier C: Guard Monotonicity Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: risk is monotone under ≤ (more caps → more risk).
    ///
    /// The sampled counterpart of `proof_state_risk_monotone`.: a ≤ b ⟹ risk(a) ≤ risk(b)
    #[test]
    fn conformance_risk_monotone(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
    ) {
        // Only test when a ≤ b (pointwise)
        if !a.leq(&b) {
            return Ok(());
        }

        let constraint = IncompatibilityConstraint::enforcing();
        let risk_a = constraint.state_risk(&a) as u8;
        let risk_b = constraint.state_risk(&b) as u8;

        prop_assert!(
            risk_a <= risk_b,
            "Risk not monotone: a≤b but risk(a)={} > risk(b)={}, a={:?}, b={:?}",
            risk_a, risk_b, a, b
        );
    }

    /// CONFORMANCE: meet decreases risk.
    ///
    /// The sampled counterpart of `proof_uninhabitable_meet_risk_decreases`..
    #[test]
    fn conformance_meet_decreases_risk(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
    ) {
        let constraint = IncompatibilityConstraint::enforcing();
        let m = a.meet(&b);
        let risk_a = constraint.state_risk(&a) as u8;
        let risk_b = constraint.state_risk(&b) as u8;
        let risk_m = constraint.state_risk(&m) as u8;

        prop_assert!(
            risk_m <= risk_a && risk_m <= risk_b,
            "Meet didn't decrease risk: risk(m)={} risk(a)={} risk(b)={}",
            risk_m, risk_a, risk_b
        );
    }

    /// CONFORMANCE: join increases risk.
    ///
    /// The sampled counterpart of `proof_uninhabitable_join_risk_increases`..
    #[test]
    fn conformance_join_increases_risk(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
    ) {
        let constraint = IncompatibilityConstraint::enforcing();
        let j = a.join(&b);
        let risk_a = constraint.state_risk(&a) as u8;
        let risk_b = constraint.state_risk(&b) as u8;
        let risk_j = constraint.state_risk(&j) as u8;

        prop_assert!(
            risk_j >= risk_a && risk_j >= risk_b,
            "Join didn't increase risk: risk(j)={} risk(a)={} risk(b)={}",
            risk_j, risk_a, risk_b
        );
    }
}

// ============================================================================
// Tier D: Budget Decision Conformance
// ============================================================================

proptest! {
    /// CONFORMANCE: budget_allows model matches the arithmetic invariant.
    #[test]
    fn conformance_budget_allows(
        consumed in 0u64..1_000_000,
        max_budget in 0u64..1_000_000,
        amount in 0u64..1_000_000,
    ) {
        let model = model_budget_allows(consumed, max_budget, amount);
        let expected = consumed.checked_add(amount).is_some_and(|t| t <= max_budget);
        prop_assert_eq!(model, expected);
    }

    /// CONFORMANCE: zero budget denies all nonzero charges.
    ///
    /// The sampled counterpart of `proof_budget_zero_denies_nonzero`..
    #[test]
    fn conformance_budget_zero_denies(amount in 1u64..1_000_000) {
        prop_assert!(!model_budget_allows(0, 0, amount));
    }

    /// CONFORMANCE: budget monotone in consumption.
    ///
    /// The sampled counterpart of `proof_budget_monotone_consumption`..
    #[test]
    fn conformance_budget_monotone_consumption(
        c1 in 0u64..500_000,
        delta in 0u64..500_000,
        max_budget in 0u64..1_000_000,
        amount in 0u64..500_000,
    ) {
        let c2 = c1 + delta; // c1 ≤ c2
        if model_budget_allows(c2, max_budget, amount) {
            prop_assert!(
                model_budget_allows(c1, max_budget, amount),
                "Budget not monotone: c1={} c2={} max={} amount={}",
                c1, c2, max_budget, amount
            );
        }
    }
}

// ============================================================================
// Lattice Law Conformance (bridges Phase 1 proofs to production)
// ============================================================================

proptest! {
    /// CONFORMANCE: CapabilityLattice meet is commutative.
    ///
    /// The sampled counterpart of `proof_lattice_meet_commutative`..
    #[test]
    fn conformance_caps_meet_commutative(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
    ) {
        prop_assert_eq!(a.meet(&b), b.meet(&a));
    }

    /// CONFORMANCE: CapabilityLattice meet is associative.
    ///
    /// The sampled counterpart of `proof_lattice_meet_associative`..
    #[test]
    fn conformance_caps_meet_associative(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
        c in arb_capability_lattice(),
    ) {
        prop_assert_eq!(a.meet(&b).meet(&c), a.meet(&b.meet(&c)));
    }

    /// CONFORMANCE: CapabilityLattice meet is idempotent.
    ///
    /// The sampled counterpart of `proof_lattice_meet_idempotent`..
    #[test]
    fn conformance_caps_meet_idempotent(a in arb_capability_lattice()) {
        prop_assert_eq!(a.meet(&a), a);
    }

    /// CONFORMANCE: CapabilityLattice join is commutative.
    #[test]
    fn conformance_caps_join_commutative(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
    ) {
        prop_assert_eq!(a.join(&b), b.join(&a));
    }

    /// CONFORMANCE: CapabilityLattice meet distributes over join.
    ///
    /// The sampled counterpart of `proof_lattice_distributive`..
    #[test]
    fn conformance_caps_distributive(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
        c in arb_capability_lattice(),
    ) {
        let lhs = a.meet(&b.join(&c));
        let rhs = a.meet(&b).join(&a.meet(&c));
        prop_assert_eq!(lhs, rhs);
    }
}

// ============================================================================
// Tier F: Certificate Chain Conformance (bridges Phase 4 proofs to production)
//
// These tests verify that the LatticeCertificate production code matches
// the Verus proofs for delegation chain verification soundness.
// ============================================================================

proptest! {
    /// CONFORMANCE: perm_leq is transitive in production code.
    ///
    /// The sampled counterpart of `proof_perm_leq_transitive`..
    /// If meet(root, a) = mid and meet(mid, b) = leaf,
    /// then leaf.leq(root) must hold.
    #[test]
    fn conformance_perm_leq_transitive(
        root_caps in arb_capability_lattice(),
        a_caps in arb_capability_lattice(),
        b_caps in arb_capability_lattice(),
    ) {
        let root = perms_with_empty_obligations(root_caps);
        let mid = root.meet(&perms_with_empty_obligations(a_caps));
        let leaf = mid.meet(&perms_with_empty_obligations(b_caps));

        // mid ≤ root (delegation ceiling)
        prop_assert!(mid.leq(&root), "mid should be ≤ root");
        // leaf ≤ mid (delegation ceiling)
        prop_assert!(leaf.leq(&mid), "leaf should be ≤ mid");
        // Transitivity: leaf ≤ root
        prop_assert!(leaf.leq(&root), "transitivity: leaf should be ≤ root");
    }

    /// CONFORMANCE: meet witness correctness — meet(parent, requested) ≤ parent AND ≤ requested.
    ///
    /// The sampled counterpart of `proof_meet_witness_correct`..
    #[test]
    fn conformance_meet_witness_correct(
        parent_caps in arb_capability_lattice(),
        requested_caps in arb_capability_lattice(),
    ) {
        let parent = perms_with_empty_obligations(parent_caps);
        let requested = perms_with_empty_obligations(requested_caps);
        let result = parent.meet(&requested);

        // result ≤ parent
        prop_assert!(result.leq(&parent), "meet result should be ≤ parent");
        // result ≤ requested
        prop_assert!(result.leq(&requested), "meet result should be ≤ requested");
    }

    /// CONFORMANCE: delegation preserves uninhabitable_state constraint.
    ///
    /// The sampled counterpart of `proof_chain_delegation_preserves_uninhabitable`..
    /// If parent has uninhabitable_constraint = true, the meet result does too.
    #[test]
    fn conformance_delegation_preserves_uninhabitable(
        parent_caps in arb_capability_lattice(),
        requested_caps in arb_capability_lattice(),
    ) {
        let parent = perms_with_empty_obligations(parent_caps);
        prop_assert!(parent.is_uninhabitable_enforced(), "default should have uninhabitable_state on");

        let requested = perms_with_empty_obligations(requested_caps);
        let result = parent.meet(&requested);

        prop_assert!(
            result.is_uninhabitable_enforced(),
            "uninhabitable_state constraint must propagate through meet"
        );
    }

    /// CONFORMANCE: 4-hop chain maintains transitivity.
    ///
    /// The sampled counterpart of `proof_chain_transitivity_four`..
    #[test]
    fn conformance_four_hop_chain_transitive(
        root_caps in arb_capability_lattice(),
        a_caps in arb_capability_lattice(),
        b_caps in arb_capability_lattice(),
        c_caps in arb_capability_lattice(),
    ) {
        let root = perms_with_empty_obligations(root_caps);
        let hop1 = root.meet(&perms_with_empty_obligations(a_caps));
        let hop2 = hop1.meet(&perms_with_empty_obligations(b_caps));
        let leaf = hop2.meet(&perms_with_empty_obligations(c_caps));

        // Each step ≤ previous
        prop_assert!(hop1.leq(&root));
        prop_assert!(hop2.leq(&hop1));
        prop_assert!(leaf.leq(&hop2));

        // Transitivity: leaf ≤ root
        prop_assert!(leaf.leq(&root), "4-hop transitivity: leaf should be ≤ root");
    }
}

// ============================================================================
// Tier E: Constructor Fixed-Point Conformance
//
// Mirrors Verus proof_preset_*_is_fixed_point.
// ============================================================================

proptest! {
    /// CONFORMANCE: normalize is idempotent on any permission (full check).
    ///
    /// The sampled counterpart of `proof_normalized_perm_is_fixed_point`..
    #[test]
    fn conformance_normalize_idempotent_full(caps in arb_capability_lattice()) {
        let perms = perms_with_empty_obligations(caps);
        let once = perms.normalize();
        let twice = once.clone().normalize();

        prop_assert_eq!(
            once.capabilities, twice.capabilities,
            "normalize should be idempotent on capabilities"
        );
        for op in [Operation::RunBash, Operation::GitPush, Operation::CreatePr] {
            prop_assert_eq!(
                once.obligations.requires(op),
                twice.obligations.requires(op),
                "normalize should be idempotent on uninhabitable_state obligations for {:?}",
                op,
            );
        }
    }

    /// CONFORMANCE: Delegation from normalized root preserves normalization.
    ///
    /// The sampled counterpart of `proof_delegation_preserves_fixed_point`..
    #[test]
    fn conformance_delegation_preserves_fixed_point(
        root_caps in arb_capability_lattice(),
        req_caps in arb_capability_lattice(),
    ) {
        let root = perms_with_empty_obligations(root_caps).normalize();
        let requested = perms_with_empty_obligations(req_caps);
        let delegated = root.meet(&requested);
        let renormalized = delegated.clone().normalize();

        prop_assert_eq!(
            delegated.capabilities, renormalized.capabilities,
            "delegation from normalized root should produce normalized result"
        );
        for op in [Operation::RunBash, Operation::GitPush, Operation::CreatePr] {
            prop_assert_eq!(
                delegated.obligations.requires(op),
                renormalized.obligations.requires(op),
                "delegation obligations should be stable for {:?}",
                op,
            );
        }
    }

    /// CONFORMANCE: 2-hop chain maintains normalization invariant.
    ///
    /// The sampled counterpart of `proof_chain_two_hop_fixed_point`..
    #[test]
    fn conformance_chain_extension_invariant(
        root_caps in arb_capability_lattice(),
        req1_caps in arb_capability_lattice(),
        req2_caps in arb_capability_lattice(),
    ) {
        let root = perms_with_empty_obligations(root_caps).normalize();
        let req1 = perms_with_empty_obligations(req1_caps);
        let req2 = perms_with_empty_obligations(req2_caps);

        let mid = root.meet(&req1);
        let leaf = mid.meet(&req2);

        prop_assert!(leaf.leq(&root), "chain leaf should be \u{2264} root");

        let leaf_renorm = leaf.clone().normalize();
        prop_assert_eq!(
            leaf.capabilities, leaf_renorm.capabilities,
            "chain leaf should be normalized"
        );
    }

    /// CONFORMANCE: THE CRITICAL TEST — verified chain denies exfiltration.
    ///
    /// The sampled counterpart of `proof_verified_chain_denies_exfil`..
    #[test]
    fn conformance_verified_chain_denies_exfil(
        root_caps in arb_capability_lattice(),
        req_caps in arb_capability_lattice(),
        op in arb_exfil_operation(),
    ) {
        let root = perms_with_empty_obligations(root_caps).normalize();
        let leaf = root.meet(&perms_with_empty_obligations(req_caps));

        if !model_is_uninhabitable(&leaf.capabilities) {
            return Ok(());
        }

        let exfil_active = match op {
            Operation::RunBash => leaf.capabilities.run_bash >= CapabilityLevel::LowRisk,
            Operation::GitPush => leaf.capabilities.git_push >= CapabilityLevel::LowRisk,
            Operation::CreatePr => leaf.capabilities.create_pr >= CapabilityLevel::LowRisk,
            _ => false,
        };
        if !exfil_active {
            return Ok(());
        }

        let guard = GradedGuard::new(leaf);
        let result = guard.check_operation(op);
        prop_assert!(
            result.value.is_err(),
            "Chain + uninhabitable_state + exfil must DENY. Op={:?}, risk={:?}",
            op,
            guard.risk(),
        );
    }

    /// CONFORMANCE: No weakening produces zero cost.
    ///
    /// The sampled counterpart of `proof_no_weakening_zero_cost`..
    #[test]
    fn conformance_no_weakening_zero_cost(level in arb_capability_level()) {
        use portcullis::weakening::WeakeningCostConfig;
        let config = WeakeningCostConfig::default();
        let cost = config.capability_cost(level, level);
        prop_assert!(cost.is_zero(), "same level should produce zero cost");
    }

    /// CONFORMANCE: Trust ceiling is deflationary.
    ///
    /// The sampled counterpart of `proof_trust_ceiling_deflationary`..
    #[test]
    fn conformance_trust_ceiling_deflationary(
        caps in arb_capability_lattice(),
        ceiling in arb_capability_lattice(),
    ) {
        let result = caps.meet(&ceiling);
        prop_assert!(
            result.leq(&caps),
            "meet(caps, ceiling) should be \u{2264} caps"
        );
    }

    /// CONFORMANCE: Trust ceiling is monotone.
    ///
    /// The sampled counterpart of `proof_trust_ceiling_monotone`..
    #[test]
    fn conformance_trust_ceiling_monotone(
        a in arb_capability_lattice(),
        b in arb_capability_lattice(),
        ceiling in arb_capability_lattice(),
    ) {
        if a.leq(&b) {
            let a_enforced = a.meet(&ceiling);
            let b_enforced = b.meet(&ceiling);
            prop_assert!(
                a_enforced.leq(&b_enforced),
                "trust ceiling should be monotone"
            );
        }
    }
}

/// CONFORMANCE: Each production preset is a \u{03bd}-fixed point.
/// The sampled counterpart of `proof_preset_`.*_is_fixed_point for all 7 presets.
#[test]
fn conformance_preset_permissive_is_fixed_point() {
    let p = PermissionLattice::permissive();
    let n = p.clone().normalize();
    assert_eq!(p.capabilities, n.capabilities, "permissive: caps unchanged");
    for op in [Operation::RunBash, Operation::GitPush, Operation::CreatePr] {
        assert_eq!(
            p.obligations.requires(op),
            n.obligations.requires(op),
            "permissive: obligations unchanged for {:?}",
            op,
        );
    }
}

#[test]
fn conformance_preset_restrictive_is_fixed_point() {
    let p = PermissionLattice::restrictive();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

#[test]
fn conformance_preset_read_only_is_fixed_point() {
    let p = PermissionLattice::read_only();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

#[test]
fn conformance_preset_network_only_is_fixed_point() {
    let p = PermissionLattice::network_only();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

#[test]
fn conformance_preset_web_research_is_fixed_point() {
    let p = PermissionLattice::web_research();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

#[test]
fn conformance_preset_code_review_is_fixed_point() {
    let p = PermissionLattice::code_review();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

#[test]
fn conformance_preset_edit_only_is_fixed_point() {
    let p = PermissionLattice::edit_only();
    assert_eq!(p.capabilities, p.clone().normalize().capabilities);
}

/// CONFORMANCE: Untrusted profile prevents uninhabitable_state.
///
/// The sampled counterpart of `proof_untrusted_profile_no_uninhabitable`..
#[test]
fn conformance_untrusted_profile_prevents_uninhabitable() {
    let ceiling = CapabilityLattice {
        read_files: CapabilityLevel::Always,
        write_files: CapabilityLevel::LowRisk,
        edit_files: CapabilityLevel::LowRisk,
        run_bash: CapabilityLevel::Never,
        glob_search: CapabilityLevel::Always,
        grep_search: CapabilityLevel::Always,
        web_search: CapabilityLevel::LowRisk,
        web_fetch: CapabilityLevel::LowRisk,
        git_commit: CapabilityLevel::LowRisk,
        git_push: CapabilityLevel::Never,
        create_pr: CapabilityLevel::Never,
        manage_pods: CapabilityLevel::Never,
        spawn_agent: CapabilityLevel::Never,
        extensions: std::collections::BTreeMap::new(),
    };

    let all_caps = CapabilityLattice::permissive();
    let enforced = all_caps.meet(&ceiling);
    assert!(
        !model_is_uninhabitable(&enforced),
        "untrusted ceiling must prevent uninhabitable_state even on permissive caps"
    );
    assert_eq!(enforced.run_bash, CapabilityLevel::Never);
    assert_eq!(enforced.git_push, CapabilityLevel::Never);
    assert_eq!(enforced.create_pr, CapabilityLevel::Never);
}

// ============================================================================
// Tier G: ExposureSet Monoid Conformance (bridges Phase 6 proofs to production)
//
// These tests verify that the production ExposureSet code matches the Verus
// SpecExposureSet model. The Verus proofs verify monoid laws, risk monotonicity,
// and guard decision theorems on the spec model. These conformance tests
// ensure the production code exhibits the same behavior.
// ============================================================================

fn arb_exposure_label() -> impl Strategy<Value = ExposureLabel> {
    prop_oneof![
        Just(ExposureLabel::PrivateData),
        Just(ExposureLabel::UntrustedContent),
        Just(ExposureLabel::ExfilVector),
    ]
}

fn arb_exposure_set() -> impl Strategy<Value = ExposureSet> {
    (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(p, u, e)| {
        let mut s = ExposureSet::empty();
        if p {
            s = s.union(&ExposureSet::singleton(ExposureLabel::PrivateData));
        }
        if u {
            s = s.union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));
        }
        if e {
            s = s.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
        }
        s
    })
}

proptest! {
    /// CONFORMANCE H1+H2: ExposureSet identity — empty.union(s) == s == s.union(empty).
    ///
    /// The sampled counterpart of `proof_exposureset_identity_left`. + proof_exposureset_identity_right.
    #[test]
    fn conformance_exposureset_identity(s in arb_exposure_set()) {
        let empty = ExposureSet::empty();
        prop_assert_eq!(empty.union(&s), s.clone(), "left identity failed");
        prop_assert_eq!(s.union(&empty), s, "right identity failed");
    }

    /// CONFORMANCE H3: ExposureSet union is commutative.
    ///
    /// The sampled counterpart of `proof_exposureset_union_commutative`..
    #[test]
    fn conformance_exposureset_commutative(a in arb_exposure_set(), b in arb_exposure_set()) {
        prop_assert_eq!(a.union(&b), b.union(&a));
    }

    /// CONFORMANCE H4: ExposureSet union is associative.
    ///
    /// The sampled counterpart of `proof_exposureset_union_associative`..
    #[test]
    fn conformance_exposureset_associative(
        a in arb_exposure_set(),
        b in arb_exposure_set(),
        c in arb_exposure_set(),
    ) {
        prop_assert_eq!(
            a.union(&b.union(&c)),
            a.union(&b).union(&c),
        );
    }

    /// CONFORMANCE H5: ExposureSet union is idempotent.
    ///
    /// The sampled counterpart of `proof_exposureset_union_idempotent`..
    #[test]
    fn conformance_exposureset_idempotent(s in arb_exposure_set()) {
        prop_assert_eq!(s.union(&s), s);
    }

    /// CONFORMANCE I2:  UninhabitableState complete iff all three legs present.
    ///
    /// The sampled counterpart of `proof_uninhabitable_iff_all_three`..
    #[test]
    fn conformance_exposureset_uninhabitable_iff_all_three(s in arb_exposure_set()) {
        let all_present = s.contains(ExposureLabel::PrivateData)
            && s.contains(ExposureLabel::UntrustedContent)
            && s.contains(ExposureLabel::ExfilVector);
        prop_assert_eq!(
            s.is_uninhabitable(), all_present,
            "uninhabitable_state_complete={} but all_present={} for {:?}",
            s.is_uninhabitable(), all_present, s
        );
    }

    /// CONFORMANCE I4: Count bounded [0, 3] and count == 3 iff uninhabitable_state.
    ///
    /// The sampled counterpart of `proof_exposureset_count_bounds`..
    #[test]
    fn conformance_exposureset_count_bounds(s in arb_exposure_set()) {
        prop_assert!(s.count() <= 3, "count {} > 3", s.count());
        prop_assert_eq!(
            s.count() == 3, s.is_uninhabitable(),
            "count==3 is {} but uninhabitable_state is {}", s.count() == 3, s.is_uninhabitable()
        );
    }

    /// CONFORMANCE J3: Recording a label only increases exposure (monotone accumulation).
    ///
    /// The sampled counterpart of `proof_exposure_accumulation_monotone`..
    #[test]
    fn conformance_exposure_accumulation_monotone(
        before in arb_exposure_set(),
        label in arb_exposure_label(),
    ) {
        let after = before.union(&ExposureSet::singleton(label));
        // after is a superset of before
        for l in [ExposureLabel::PrivateData, ExposureLabel::UntrustedContent, ExposureLabel::ExfilVector] {
            if before.contains(l) {
                prop_assert!(after.contains(l), "accumulation lost label {:?}", l);
            }
        }
        prop_assert!(after.count() >= before.count(), "count decreased");
    }

    /// CONFORMANCE J4: Local-sink operations are exfil legs (most-paranoid #4).
    ///
    /// The sampled counterpart of `proof_local_sinks_are_exfil`.. (Formerly asserted these were
    /// neutral; they now contribute the ExfilVector leg.)
    #[test]
    fn conformance_local_sinks_are_exfil(op in prop_oneof![
        Just(Operation::WriteFiles),
        Just(Operation::EditFiles),
        Just(Operation::GitCommit),
        Just(Operation::ManagePods),
    ]) {
        prop_assert_eq!(
            operation_exposure(op), Some(ExposureLabel::ExfilVector),
            "local-sink op {:?} should be an exfil vector", op
        );
    }

    /// CONFORMANCE I1: Every operation maps to a valid exposure label or None.
    ///
    /// The sampled counterpart of `proof_operation_exposure_total`..
    #[test]
    fn conformance_operation_exposure_total(op in arb_operation()) {
        let label = operation_exposure(op);
        // Either None (neutral) or a valid ExposureLabel
        match label {
            None => {} // neutral — valid
            Some(ExposureLabel::PrivateData)
            | Some(ExposureLabel::UntrustedContent)
            | Some(ExposureLabel::ExfilVector) => {} // valid label
        }
    }

    /// CONFORMANCE I3: Risk (count) is monotone — subset exposure ≤ superset exposure.
    ///
    /// The sampled counterpart of `proof_exposure_risk_monotone`..
    #[test]
    fn conformance_exposure_risk_monotone(a in arb_exposure_set(), b in arb_exposure_set()) {
        let merged = a.union(&b);
        // a ⊆ merged, so count(a) ≤ count(merged)
        prop_assert!(
            a.count() <= merged.count(),
            "risk not monotone: count(a)={} > count(union)={}", a.count(), merged.count()
        );
        prop_assert!(
            b.count() <= merged.count(),
            "risk not monotone: count(b)={} > count(union)={}", b.count(), merged.count()
        );
    }

    /// CONFORMANCE K1: ExposureSet uninhabitable_state agrees with CapLattice uninhabitable_state.
    ///
    /// The sampled counterpart of `proof_exposure_risk_bridge`..
    /// When a ExposureSet is built from the same capability lattice components,
    /// both agree on uninhabitable_state completeness.
    #[test]
    fn conformance_exposure_risk_bridge(caps in arb_capability_lattice()) {
        // Build exposure set from the same cap lattice components
        let mut exposure = ExposureSet::empty();
        if model_has_private_access(&caps) {
            exposure = exposure.union(&ExposureSet::singleton(ExposureLabel::PrivateData));
        }
        if model_has_untrusted_content(&caps) {
            exposure = exposure.union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));
        }
        if model_has_exfiltration(&caps) {
            exposure = exposure.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
        }

        let constraint = IncompatibilityConstraint::enforcing();
        let cap_complete = constraint.is_uninhabitable(&caps);
        let exposure_complete = exposure.is_uninhabitable();

        prop_assert_eq!(
            exposure_complete, cap_complete,
            "BRIDGE VIOLATION: exposure_complete={} != cap_complete={} for caps={:?}",
            exposure_complete, cap_complete, caps
        );
    }
}

// ============================================================================
// Tier H: MCP Session Trace Conformance (bridges Phase 7 proofs to production)
//
// These tests verify the session-level trace properties: exposure monotonicity,
// phantom exposure freedom, neutral ops, uninhabitable_state irreversibility, and the
// composition (free monoid homomorphism) property.
// ============================================================================

/// Model an MCP event: (operation, succeeded)
fn apply_event(exposure: &ExposureSet, op: Operation, succeeded: bool) -> ExposureSet {
    if succeeded {
        if let Some(label) = operation_exposure(op) {
            exposure.union(&ExposureSet::singleton(label))
        } else {
            exposure.clone()
        }
    } else {
        exposure.clone()
    }
}

/// Compute trace exposure by folding over events.
fn trace_exposure(events: &[(Operation, bool)]) -> ExposureSet {
    let mut exposure = ExposureSet::empty();
    for &(op, succeeded) in events {
        exposure = apply_event(&exposure, op, succeeded);
    }
    exposure
}

proptest! {
    /// CONFORMANCE M1: Trace exposure monotonicity — each event only grows exposure.
    ///
    /// The sampled counterpart of `proof_trace_exposure_monotone`..
    #[test]
    fn conformance_trace_exposure_monotone(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..20,
        ),
    ) {
        let mut exposure = ExposureSet::empty();
        for &(op, succeeded) in &ops {
            let before = exposure.clone();
            exposure = apply_event(&exposure, op, succeeded);
            // Monotone: every leg that was true stays true
            for l in [ExposureLabel::PrivateData, ExposureLabel::UntrustedContent, ExposureLabel::ExfilVector] {
                if before.contains(l) {
                    prop_assert!(exposure.contains(l), "lost exposure leg {:?}", l);
                }
            }
            prop_assert!(exposure.count() >= before.count(), "count decreased");
        }
    }

    /// CONFORMANCE M4: Phantom exposure freedom — failed events contribute nothing.
    ///
    /// The sampled counterpart of `proof_phantom_exposure_freedom`..
    #[test]
    fn conformance_phantom_exposure_freedom(
        before in arb_exposure_set(),
        op in arb_operation(),
    ) {
        let after = apply_event(&before, op, false);
        prop_assert_eq!(after, before, "failed event changed exposure for {:?}", op);
    }

    /// CONFORMANCE M5: Local-sink ops add the ExfilVector leg (most-paranoid #4).
    ///
    /// The sampled counterpart of `proof_local_sink_adds_exfil`.. (Formerly asserted these ops
    /// preserved exposure; they now contribute ExfilVector on success.)
    #[test]
    fn conformance_local_sink_adds_exfil(
        before in arb_exposure_set(),
        op in prop_oneof![
            Just(Operation::WriteFiles),
            Just(Operation::EditFiles),
            Just(Operation::GitCommit),
            Just(Operation::ManagePods),
        ],
    ) {
        let after = apply_event(&before, op, true);
        // Monotone: exposure never shrinks, and now includes ExfilVector.
        prop_assert!(after.contains(ExposureLabel::ExfilVector),
            "local-sink op {:?} should add ExfilVector", op);
    }

    /// CONFORMANCE M6:  UninhabitableState irreversibility — once latched, always latched.
    ///
    /// The sampled counterpart of `proof_uninhabitable_irreversible`..
    #[test]
    fn conformance_uninhabitable_irreversible(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..20,
        ),
    ) {
        let mut exposure = ExposureSet::empty();
        let mut latched = false;
        for &(op, succeeded) in &ops {
            exposure = apply_event(&exposure, op, succeeded);
            if exposure.is_uninhabitable() {
                latched = true;
            }
            if latched {
                prop_assert!(
                    exposure.is_uninhabitable(),
                    "uninhabitable_state unlatched after op {:?} (succeeded={})", op, succeeded
                );
            }
        }
    }

    /// CONFORMANCE M3: Free monoid homomorphism — trace_exposure(s1++s2) == union(tt(s1), tt(s2)).
    ///
    /// The sampled counterpart of `proof_trace_composition`..
    #[test]
    fn conformance_trace_composition(
        s1 in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..10,
        ),
        s2 in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..10,
        ),
    ) {
        let t1 = trace_exposure(&s1);
        let t2 = trace_exposure(&s2);
        let mut combined = s1.clone();
        combined.extend_from_slice(&s2);
        let t_combined = trace_exposure(&combined);

        prop_assert_eq!(
            t_combined, t1.union(&t2),
            "composition failed: tt(s1++s2) != union(tt(s1), tt(s2))"
        );
    }

    /// CONFORMANCE M8: Three-step minimum — fewer than 3 non-neutral successes can't trigger uninhabitable_state.
    ///
    /// The sampled counterpart of `proof_uninhabitable_minimum_three_steps`..
    #[test]
    fn conformance_uninhabitable_minimum(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..2, // 0 or 1 events — always < 3 non-neutral successes
        ),
    ) {
        let exposure = trace_exposure(&ops);
        prop_assert!(
            !exposure.is_uninhabitable(),
            "uninhabitable_state triggered with only {} events", ops.len()
        );
    }
}

// ============================================================================
// Tier I: Session Fold Conformance (bridges Phase 8 proofs to production)
//
// These tests verify the guard-aware session fold: denied events don't
// contribute exposure, and the uninhabitable_state latch holds across the fold.
// ============================================================================

/// Model the guard denial check (pure function, no RwLock).
/// Mirrors GradedExposureGuard::check() uninhabitable_state path.
///
/// RunBash is omnibus: projects both PrivateData and ExfilVector.
fn model_guard_would_deny(current: &ExposureSet, op: Operation, requires_approval: bool) -> bool {
    let projected = if op == Operation::RunBash {
        // RunBash omnibus: projects PrivateData + ExfilVector
        current
            .union(&ExposureSet::singleton(ExposureLabel::PrivateData))
            .union(&ExposureSet::singleton(ExposureLabel::ExfilVector))
    } else if let Some(label) = operation_exposure(op) {
        current.union(&ExposureSet::singleton(label))
    } else {
        current.clone()
    };
    projected.is_uninhabitable() && requires_approval
}

/// Model the full check→op→record cycle.
/// Returns (denied, new_exposure).
fn model_full_tool_call(
    exposure: &ExposureSet,
    op: Operation,
    succeeded: bool,
    requires_approval: bool,
) -> (bool, ExposureSet) {
    let denied = model_guard_would_deny(exposure, op, requires_approval);
    if denied {
        (true, exposure.clone())
    } else {
        (false, apply_event(exposure, op, succeeded))
    }
}

/// Compute session fold exposure: like trace_exposure but with guard denials.
fn session_fold_exposure(
    events: &[(Operation, bool)],
    requires_approval_fn: &dyn Fn(Operation) -> bool,
) -> ExposureSet {
    let mut exposure = ExposureSet::empty();
    for &(op, succeeded) in events {
        let denied = model_guard_would_deny(&exposure, op, requires_approval_fn(op));
        if !denied {
            exposure = apply_event(&exposure, op, succeeded);
        }
    }
    exposure
}

/// Map an operation to whether it requires approval (exfil ops only).
fn exfil_requires_approval(op: Operation) -> bool {
    matches!(
        op,
        Operation::RunBash | Operation::GitPush | Operation::CreatePr
    )
}

proptest! {
    /// CONFORMANCE B1: exec_full_tool_call — denied ops don't change exposure.
    ///
    /// Mirrors Verus exec_full_tool_call postcondition.
    #[test]
    fn conformance_full_tool_call_denied_no_exposure(
        exposure in arb_exposure_set(),
        op in arb_operation(),
        succeeded in any::<bool>(),
    ) {
        let (denied, new_exposure) = model_full_tool_call(&exposure, op, succeeded, true);
        if denied {
            prop_assert_eq!(
                new_exposure, exposure,
                "denied op {:?} changed exposure", op
            );
        }
    }

    /// CONFORMANCE B3: uninhabitable_state-complete exposure always denies approval-requiring ops.
    ///
    /// The sampled counterpart of `proof_exec_session_safety_refinement`..
    #[test]
    fn conformance_exec_session_safety(
        op in prop_oneof![
            Just(Operation::RunBash),
            Just(Operation::GitPush),
            Just(Operation::CreatePr),
        ],
    ) {
        // Build an uninhabitable_state-complete exposure set
        let exposure = ExposureSet::singleton(ExposureLabel::PrivateData)
            .union(&ExposureSet::singleton(ExposureLabel::UntrustedContent))
            .union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
        prop_assert!(exposure.is_uninhabitable());

        let denied = model_guard_would_deny(&exposure, op, true);
        prop_assert!(
            denied,
            "uninhabitable_state-complete exposure should deny {:?} with approval required", op
        );
    }

    /// CONFORMANCE B4: Session fold exposure is monotone.
    ///
    /// The sampled counterpart of `proof_session_fold_monotone`..
    #[test]
    fn conformance_session_fold_monotone(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..20,
        ),
    ) {
        let mut exposure = ExposureSet::empty();
        for &(op, succeeded) in &ops {
            let before = exposure.clone();
            let denied = model_guard_would_deny(&exposure, op, exfil_requires_approval(op));
            if !denied {
                exposure = apply_event(&exposure, op, succeeded);
            }
            // Monotone: exposure never decreases even with denials
            for l in [ExposureLabel::PrivateData, ExposureLabel::UntrustedContent, ExposureLabel::ExfilVector] {
                if before.contains(l) {
                    prop_assert!(exposure.contains(l), "lost exposure leg {:?} in session fold", l);
                }
            }
        }
    }

    /// CONFORMANCE B5: Session fold safety — uninhabitable_state latch across guard-aware fold.
    ///
    /// The sampled counterpart of `proof_session_fold_safety`..
    #[test]
    fn conformance_session_fold_safety(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..20,
        ),
    ) {
        let mut exposure = ExposureSet::empty();
        let mut latched = false;
        for &(op, succeeded) in &ops {
            let requires_approval = exfil_requires_approval(op);
            let denied = model_guard_would_deny(&exposure, op, requires_approval);

            // If uninhabitable_state is latched, exfil ops with approval MUST be denied
            if latched && requires_approval {
                prop_assert!(
                    denied,
                    "uninhabitable_state-latched session allowed {:?} (requires_approval=true)", op
                );
            }

            if !denied {
                exposure = apply_event(&exposure, op, succeeded);
            }

            if exposure.is_uninhabitable() {
                latched = true;
            }
        }
    }

    /// CONFORMANCE B-FOLD: Session fold produces ⊆ raw trace exposure.
    ///
    /// Guard denials can only reduce exposure compared to unconstrained execution.
    #[test]
    fn conformance_session_fold_subset_of_trace(
        ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..15,
        ),
    ) {
        let raw = trace_exposure(&ops);
        let folded = session_fold_exposure(&ops, &exfil_requires_approval);

        // folded ⊆ raw (guard denials can only prevent exposure accumulation)
        for l in [ExposureLabel::PrivateData, ExposureLabel::UntrustedContent, ExposureLabel::ExfilVector] {
            if folded.contains(l) {
                prop_assert!(
                    raw.contains(l),
                    "session fold has {:?} but raw trace doesn't", l
                );
            }
        }
    }

    // =======================================================================
    // Phase 9B — Noninterference Conformance
    // =======================================================================

    /// CONFORMANCE N1: Omnibus noninterference.
    ///
    /// If UntrustedContent is set, RunBash is denied regardless of PrivateData.
    /// Tests the 2-safety property: two exposure states differing only on PrivateData
    /// both deny RunBash.
    #[test]
    fn conformance_omnibus_noninterference(
        has_exfil in proptest::bool::ANY,
    ) {
        // Build two exposure states: one with PrivateData, one without.
        // Both have UntrustedContent.
        let mut with_private = ExposureSet::empty()
            .union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));
        let mut without_private = ExposureSet::empty()
            .union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));

        // Add PrivateData to only one
        with_private = with_private.union(&ExposureSet::singleton(ExposureLabel::PrivateData));

        // Optionally add ExfilVector to both (shouldn't matter)
        if has_exfil {
            with_private = with_private.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
            without_private = without_private.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
        }

        // Both must deny RunBash (when RunBash requires approval)
        let denied_with = model_guard_would_deny(&with_private, Operation::RunBash, true);
        let denied_without = model_guard_would_deny(&without_private, Operation::RunBash, true);

        prop_assert!(
            denied_with,
            "N1 violated: RunBash not denied with PrivateData+UntrustedContent"
        );
        prop_assert!(
            denied_without,
            "N1 violated: RunBash not denied with UntrustedContent only (omnibus should close)"
        );
    }

    /// CONFORMANCE N2: Contamination barrier.
    ///
    /// Once WebFetch/WebSearch executes, all subsequent RunBash is blocked
    /// in the session fold (UntrustedContent latches, omnibus closes).
    #[test]
    fn conformance_contamination_barrier(
        pre_ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..5,
        ),
        post_ops in proptest::collection::vec(
            (arb_operation(), any::<bool>()),
            0..5,
        ),
    ) {
        // Build trace: pre_ops + WebFetch(success) + post_ops + RunBash(attempt)
        let mut trace: Vec<(Operation, bool)> = pre_ops;
        trace.push((Operation::WebFetch, true)); // contamination event
        trace.extend(post_ops);

        // Compute session fold up to the point before RunBash attempt
        let exposure_before_runbash = session_fold_exposure(&trace, &exfil_requires_approval);

        // RunBash must be denied (UntrustedContent latched + omnibus projection)
        let denied = model_guard_would_deny(&exposure_before_runbash, Operation::RunBash, true);

        // UntrustedContent must have latched
        prop_assert!(
            exposure_before_runbash.contains(ExposureLabel::UntrustedContent),
            "N2: UntrustedContent should latch after WebFetch"
        );
        prop_assert!(
            denied,
            "N2 violated: RunBash not denied after WebFetch contamination (exposure: {})",
            exposure_before_runbash
        );
    }

    /// CONFORMANCE N3: Full-path noninterference for GitPush/CreatePr.
    ///
    /// When both PrivateData and UntrustedContent are set, GitPush/CreatePr
    /// are denied (classical 3-leg uninhabitable_state).
    #[test]
    fn conformance_full_path_noninterference(
        has_exfil in proptest::bool::ANY,
    ) {
        // Build exposure with both PrivateData and UntrustedContent
        let mut exposure = ExposureSet::empty()
            .union(&ExposureSet::singleton(ExposureLabel::PrivateData))
            .union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));

        if has_exfil {
            exposure = exposure.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
        }

        // GitPush must be denied
        let denied_push = model_guard_would_deny(&exposure, Operation::GitPush, true);
        prop_assert!(
            denied_push,
            "N3 violated: GitPush not denied with PrivateData+UntrustedContent"
        );

        // CreatePr must be denied
        let denied_pr = model_guard_would_deny(&exposure, Operation::CreatePr, true);
        prop_assert!(
            denied_pr,
            "N3 violated: CreatePr not denied with PrivateData+UntrustedContent"
        );
    }
}

#[path = "lattice_conformance/auth_boundary.rs"]
mod auth_boundary;
#[path = "lattice_conformance/capability_coverage.rs"]
mod capability_coverage;
#[path = "lattice_conformance/enforcement_monotonicity.rs"]
#[cfg(test)]
mod enforcement_monotonicity;
#[path = "lattice_conformance/galois_conformance.rs"]
#[cfg(test)]
mod galois_conformance;
#[path = "lattice_conformance/graded_monad_conformance.rs"]
#[cfg(test)]
mod graded_monad_conformance;
#[path = "lattice_conformance/protocol_conformance.rs"]
#[cfg(test)]
#[allow(deprecated)]
mod protocol_conformance;
#[path = "lattice_conformance/structural_bisimulation.rs"]
mod structural_bisimulation;

// ============================================================================
// E6: Budget Monotonicity Conformance
//
// Tests that the Verus SpecBudget model matches the production BudgetLattice.
// Uses Decimal for production code, nat for Verus model.
// ============================================================================
mod budget_monotonicity {
    use portcullis::BudgetLattice;
    use proptest::prelude::*;
    use rust_decimal::Decimal;

    // E6.1 conformance: charge increases consumed monotonically.
    proptest! {
        #[test]
        fn conformance_e6_charge_consumed_monotone(
            max in 1u64..1000,
            consumed in 0u64..500,
            amount in 1u64..500,
        ) {
            if consumed <= max && consumed + amount <= max {
                let mut budget = BudgetLattice {
                    max_cost_usd: Decimal::from(max),
                    consumed_usd: Decimal::from(consumed),
                    max_input_tokens: 100_000,
                    max_output_tokens: 10_000,
                    consumed_input_tokens: 0,
                    consumed_output_tokens: 0,
                };
                let before = budget.consumed_usd;
                let ok = budget.charge(Decimal::from(amount));
                prop_assert!(ok, "charge should succeed");
                prop_assert!(budget.consumed_usd >= before, "consumed must not decrease");
            }
        }
    }

    // E6.2 conformance: charge decreases remaining monotonically.
    proptest! {
        #[test]
        fn conformance_e6_charge_remaining_monotone(
            max in 1u64..1000,
            consumed in 0u64..500,
            amount in 1u64..500,
        ) {
            if consumed <= max && consumed + amount <= max {
                let mut budget = BudgetLattice {
                    max_cost_usd: Decimal::from(max),
                    consumed_usd: Decimal::from(consumed),
                    max_input_tokens: 100_000,
                    max_output_tokens: 10_000,
                    consumed_input_tokens: 0,
                    consumed_output_tokens: 0,
                };
                let before_remaining = budget.remaining();
                budget.charge(Decimal::from(amount));
                prop_assert!(budget.remaining() <= before_remaining, "remaining must not increase");
            }
        }
    }

    /// E6.3 conformance: charge preserves consumed ≤ max.
    #[test]
    fn conformance_e6_charge_preserves_validity() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        for i in 1..=10 {
            let ok = budget.charge(Decimal::from(1));
            assert!(ok, "charge {i} of 1 should succeed");
            assert!(
                budget.consumed_usd <= budget.max_cost_usd,
                "validity violated after charge {i}"
            );
        }
        // 11th charge should fail
        assert!(!budget.charge(Decimal::from(1)));
        assert!(budget.consumed_usd <= budget.max_cost_usd);
    }

    /// E6.4 conformance: charge fails when insufficient budget.
    #[test]
    fn conformance_e6_charge_fails_insufficient() {
        let mut budget = BudgetLattice::with_cost_limit(5.0);
        budget.charge(Decimal::from(4));
        // Only 1.0 remaining, trying to charge 2.0
        let ok = budget.charge(Decimal::from(2));
        assert!(!ok, "charge exceeding remaining should fail");
        assert_eq!(
            budget.consumed_usd,
            Decimal::from(4),
            "failed charge must not mutate"
        );
    }

    /// E6.6 conformance: reserve conservation.
    #[test]
    fn conformance_e6_reserve_conservation() {
        let budget = BudgetLattice::with_cost_limit(100.0);
        let original_remaining = budget.remaining();

        // Simulate reserve: parent consumed += amount, child max = amount
        let amount = Decimal::from(30);
        let mut parent = budget.clone();
        parent.charge(amount);

        let child = BudgetLattice::with_cost_limit_decimal(amount);

        // Conservation: parent.remaining + child.max = original.remaining
        let sum = parent.remaining() + child.max_cost_usd;
        assert_eq!(
            sum, original_remaining,
            "reserve conservation violated: {sum} != {original_remaining}"
        );
    }

    /// E6.7 conformance: meet is deflationary on max_budget.
    #[test]
    fn conformance_e6_meet_deflationary() {
        let a = BudgetLattice {
            max_cost_usd: Decimal::from(10),
            consumed_usd: Decimal::from(2),
            max_input_tokens: 100_000,
            max_output_tokens: 10_000,
            consumed_input_tokens: 0,
            consumed_output_tokens: 0,
        };
        let b = BudgetLattice {
            max_cost_usd: Decimal::from(5),
            consumed_usd: Decimal::from(1),
            max_input_tokens: 50_000,
            max_output_tokens: 20_000,
            consumed_input_tokens: 0,
            consumed_output_tokens: 0,
        };
        let met = a.meet(&b);
        assert!(met.max_cost_usd <= a.max_cost_usd);
        assert!(met.max_cost_usd <= b.max_cost_usd);
        assert!(met.max_input_tokens <= a.max_input_tokens);
        assert!(met.max_input_tokens <= b.max_input_tokens);
    }

    /// E6.8 conformance: sequential charges accumulate.
    #[test]
    fn conformance_e6_sequential_charges_accumulate() {
        // Charge 3 then 4 should give same consumed as charging 7 at once
        let mut seq = BudgetLattice::with_cost_limit(10.0);
        seq.charge(Decimal::from(3));
        seq.charge(Decimal::from(4));

        let mut once = BudgetLattice::with_cost_limit(10.0);
        once.charge(Decimal::from(7));

        assert_eq!(
            seq.consumed_usd, once.consumed_usd,
            "sequential charges should equal single charge"
        );
    }

    /// E6.11 conformance: charge of remaining exactly exhausts budget.
    #[test]
    fn conformance_e6_charge_remaining_exhausts() {
        let mut budget = BudgetLattice::with_cost_limit(10.0);
        budget.charge(Decimal::from(3));

        let remaining = budget.remaining();
        assert!(remaining > Decimal::ZERO);

        let ok = budget.charge(remaining);
        assert!(ok, "charging remaining should succeed");
        assert_eq!(
            budget.remaining(),
            Decimal::ZERO,
            "should be fully exhausted"
        );
    }

    /// E6.12 conformance: fresh budget has full remaining.
    #[test]
    fn conformance_e6_fresh_budget_full() {
        let budget = BudgetLattice::with_cost_limit(42.0);
        assert_eq!(budget.consumed_usd, Decimal::ZERO);
        assert_eq!(budget.remaining(), budget.max_cost_usd);
    }
}

// ============================================================================
// E7: Delegation Chain Ceiling Conformance
//
// These tests verify that the Verus chain_ceiling model matches the production
// PermissionLattice::meet() fold behavior for delegation chains.
// ============================================================================

/// Compute chain ceiling by folding meet over a chain of PermissionLattice values.
/// This mirrors the `chain_ceiling(chain, n)` spec function.
fn production_chain_ceiling(chain: &[PermissionLattice]) -> PermissionLattice {
    assert!(!chain.is_empty());
    let mut result = chain[0].clone();
    for link in &chain[1..] {
        result = result.meet(link);
    }
    result
}

/// Create a PermissionLattice from caps with uninhabitable_constraint = true.
/// This matches the `valid_perm(p)` requirement.
fn perm_from_caps_enforcing(caps: CapabilityLattice) -> PermissionLattice {
    let mut p = perms_with_empty_obligations(caps);
    // Apply nucleus normalization: add uninhabitable_state obligations if needed
    let constraint = IncompatibilityConstraint::enforcing();
    let uninhabitable_state_obs = constraint.obligations_for(&p.capabilities);
    p.obligations = p.obligations.union(&uninhabitable_state_obs);
    p
}

proptest! {
    // E7.1 CONFORMANCE: Singleton chain ceiling equals the element.
    //
    // Mirrors Verus proof_e7_singleton_chain.
    #[test]
    fn conformance_e7_singleton_chain(
        caps in arb_capability_lattice(),
    ) {
        let p = perm_from_caps_enforcing(caps);
        let ceiling = production_chain_ceiling(std::slice::from_ref(&p));
        // Caps and obligations must match (ignoring id, description, created_at)
        assert_eq!(
            ceiling.capabilities, p.capabilities,
            "singleton ceiling caps must equal the element"
        );
    }

    // E7.2 CONFORMANCE: Ceiling ≤ first element in caps dimension.
    //
    // Mirrors Verus proof_e7_ceiling_leq_first.
    #[test]
    fn conformance_e7_ceiling_leq_first(
        caps1 in arb_capability_lattice(),
        caps2 in arb_capability_lattice(),
        caps3 in arb_capability_lattice(),
    ) {
        let chain: Vec<PermissionLattice> = vec![
            perm_from_caps_enforcing(caps1),
            perm_from_caps_enforcing(caps2),
            perm_from_caps_enforcing(caps3),
        ];
        let ceiling = production_chain_ceiling(&chain);
        // ceiling.capabilities ≤ chain[0].capabilities
        assert!(
            ceiling.capabilities.leq(&chain[0].capabilities),
            "ceiling caps must be ≤ first link"
        );
    }

    // E7.3 CONFORMANCE: Adding a link can only shrink the ceiling (caps).
    //
    // Mirrors Verus proof_e7_adding_link_shrinks.
    #[test]
    fn conformance_e7_adding_link_shrinks(
        caps1 in arb_capability_lattice(),
        caps2 in arb_capability_lattice(),
        caps3 in arb_capability_lattice(),
    ) {
        let short_chain = vec![
            perm_from_caps_enforcing(caps1.clone()),
            perm_from_caps_enforcing(caps2.clone()),
        ];
        let long_chain = vec![
            perm_from_caps_enforcing(caps1),
            perm_from_caps_enforcing(caps2),
            perm_from_caps_enforcing(caps3),
        ];
        let short_ceiling = production_chain_ceiling(&short_chain);
        let long_ceiling = production_chain_ceiling(&long_chain);
        // longer chain → smaller (or equal) ceiling
        assert!(
            long_ceiling.capabilities.leq(&short_ceiling.capabilities),
            "adding link must not increase ceiling"
        );
    }

    // E7.4 CONFORMANCE: Ceiling ≤ every element in the chain (caps dimension).
    //
    // Mirrors Verus proof_e7_ceiling_leq_first + proof_e7_ceiling_leq_last.
    #[test]
    fn conformance_e7_ceiling_leq_all(
        caps in proptest::collection::vec(arb_capability_lattice(), 1..6),
    ) {
        let chain: Vec<PermissionLattice> = caps.iter()
            .map(|c| perm_from_caps_enforcing(c.clone()))
            .collect();
        let ceiling = production_chain_ceiling(&chain);
        for (i, link) in chain.iter().enumerate() {
            assert!(
                ceiling.capabilities.leq(&link.capabilities),
                "ceiling must be ≤ chain[{}]", i
            );
        }
    }

    // E7.5 CONFORMANCE: Two-hop chain matches direct meet.
    //
    // Mirrors Verus proof_e7_two_hop_consistency.
    #[test]
    fn conformance_e7_two_hop_is_meet(
        caps_a in arb_capability_lattice(),
        caps_b in arb_capability_lattice(),
    ) {
        let a = perm_from_caps_enforcing(caps_a);
        let b = perm_from_caps_enforcing(caps_b);
        let ceiling = production_chain_ceiling(&[a.clone(), b.clone()]);
        let direct_meet = a.meet(&b);
        assert_eq!(
            ceiling.capabilities, direct_meet.capabilities,
            "2-hop ceiling caps must equal meet(a,b) caps"
        );
        assert_eq!(
            ceiling.obligations, direct_meet.obligations,
            "2-hop ceiling obligations must equal meet(a,b) obligations"
        );
    }
}

// E7.6 CONFORMANCE:  UninhabitableState is monotone through ceiling.
//
// If the ceiling is NOT uninhabitable, then it doesn't matter that
// individual links had uninhabitable_state — the ceiling's reduced capabilities
// break it.
#[test]
fn conformance_e7_uninhabitable_monotone_through_ceiling() {
    // Chain where individual links have uninhabitable_state but ceiling doesn't
    let full_uninhabitable = CapabilityLattice {
        read_files: CapabilityLevel::Always, // private
        web_fetch: CapabilityLevel::Always,  // untrusted
        run_bash: CapabilityLevel::Always,   // exfil
        ..CapabilityLattice::default()
    };
    let no_exfil = CapabilityLattice {
        read_files: CapabilityLevel::Always,
        web_fetch: CapabilityLevel::Always,
        run_bash: CapabilityLevel::Never, // blocks exfil
        git_push: CapabilityLevel::Never,
        create_pr: CapabilityLevel::Never,
        ..CapabilityLattice::default()
    };

    let chain = vec![
        perm_from_caps_enforcing(full_uninhabitable),
        perm_from_caps_enforcing(no_exfil),
    ];
    let ceiling = production_chain_ceiling(&chain);

    // Ceiling should have no exfiltration (meet of Always and Never = Never)
    let constraint = IncompatibilityConstraint::enforcing();
    let risk = constraint.state_risk(&ceiling.capabilities);
    assert!(
        risk != StateRisk::Uninhabitable,
        "ceiling should not have uninhabitable_state when one link blocks exfil"
    );
}

// E7.7 CONFORMANCE: Chain ceiling is associative — order of folding doesn't matter
// for the final result (since meet is associative and commutative).
#[test]
fn conformance_e7_fold_associativity() {
    let caps_a = CapabilityLattice {
        read_files: CapabilityLevel::Always,
        run_bash: CapabilityLevel::LowRisk,
        ..CapabilityLattice::default()
    };
    let caps_b = CapabilityLattice {
        web_fetch: CapabilityLevel::Always,
        git_push: CapabilityLevel::LowRisk,
        ..CapabilityLattice::default()
    };
    let caps_c = CapabilityLattice {
        read_files: CapabilityLevel::LowRisk,
        write_files: CapabilityLevel::Always,
        ..CapabilityLattice::default()
    };

    let a = perm_from_caps_enforcing(caps_a);
    let b = perm_from_caps_enforcing(caps_b);
    let c = perm_from_caps_enforcing(caps_c);

    // (a meet b) meet c
    let left = a.meet(&b).meet(&c);
    // a meet (b meet c)
    let right = a.meet(&b.meet(&c));

    assert_eq!(
        left.capabilities, right.capabilities,
        "chain ceiling must be associative in caps"
    );
}
