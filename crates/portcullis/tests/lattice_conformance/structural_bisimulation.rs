// ============================================================================
// Phase 9C: Structural Bisimulation Conformance Tests
//
// These tests bridge the Verus exec functions to the production
// exposure_core functions, completing the verification chain:
//
//   Verus spec fns ←[SMT proof]→ Verus exec fns ←[these tests]→ exposure_core fns
//
// The Verus exec functions are re-implemented here in plain Rust
// (identical logic, no Verus syntax) and tested against the production
// exposure_core module exhaustively over all 12 operations × 8 exposure states.
// ============================================================================

use portcullis::exposure_core;
use portcullis::{operation_exposure, ExposureLabel, ExposureSet, Operation};
use proptest::prelude::*;

/// All 12 operations for exhaustive testing.
const ALL_OPS: [Operation; 12] = [
    Operation::ReadFiles,  // 0
    Operation::WriteFiles, // 1
    Operation::EditFiles,  // 2
    Operation::RunBash,    // 3
    Operation::GlobSearch, // 4
    Operation::GrepSearch, // 5
    Operation::WebSearch,  // 6
    Operation::WebFetch,   // 7
    Operation::GitCommit,  // 8
    Operation::GitPush,    // 9
    Operation::CreatePr,   // 10
    Operation::ManagePods, // 11
];

/// Re-implementation of Verus `exec_operation_exposure_label`.
fn verus_operation_exposure_label(op: u8) -> u8 {
    if op == 0 || op == 4 || op == 5 {
        0 // PrivateData
    } else if op == 6 || op == 7 {
        1 // UntrustedContent
    } else if op == 3 || op == 9 || op == 10 || op == 1 || op == 2 || op == 8 || op == 11 {
        // ExfilVector — local sinks (WriteFiles=1, EditFiles=2, GitCommit=8,
        // ManagePods=11) are exfil legs too now (most-paranoid #4).
        2
    } else {
        3 // Neutral (no op in ALL_OPS maps here after #4)
    }
}

/// Map Operation enum to its nat index (Verus convention).
fn op_to_nat(op: Operation) -> u8 {
    match op {
        Operation::ReadFiles => 0,
        Operation::WriteFiles => 1,
        Operation::EditFiles => 2,
        Operation::RunBash => 3,
        Operation::GlobSearch => 4,
        Operation::GrepSearch => 5,
        Operation::WebSearch => 6,
        Operation::WebFetch => 7,
        Operation::GitCommit => 8,
        Operation::GitPush => 9,
        Operation::CreatePr => 10,
        Operation::ManagePods => 11,
        Operation::SpawnAgent => 12,
    }
}

/// Convert Verus label (0,1,2) to ExposureLabel.
fn label_to_exposure(label: u8) -> Option<ExposureLabel> {
    match label {
        0 => Some(ExposureLabel::PrivateData),
        1 => Some(ExposureLabel::UntrustedContent),
        2 => Some(ExposureLabel::ExfilVector),
        _ => None,
    }
}

/// Re-implementation of Verus `exec_guard_check`.
fn verus_guard_check(exposure: &ExposureSet, op: u8, requires_approval: bool) -> bool {
    let projected = if op == 3 {
        // RunBash omnibus
        exposure
            .union(&ExposureSet::singleton(ExposureLabel::PrivateData))
            .union(&ExposureSet::singleton(ExposureLabel::ExfilVector))
    } else {
        let label = verus_operation_exposure_label(op);
        if label <= 2 {
            exposure.union(&ExposureSet::singleton(label_to_exposure(label).unwrap()))
        } else {
            exposure.clone()
        }
    };
    projected.is_uninhabitable() && requires_approval
}

/// Re-implementation of Verus `exec_apply_event` (succeeded=true).
fn verus_apply_event(exposure: &ExposureSet, op: u8) -> ExposureSet {
    let label = verus_operation_exposure_label(op);
    if label <= 2 {
        exposure.union(&ExposureSet::singleton(label_to_exposure(label).unwrap()))
    } else {
        exposure.clone()
    }
}

/// All 8 possible exposure states (3 bools = 2^3).
fn all_exposure_states() -> Vec<ExposureSet> {
    let mut states = Vec::new();
    for pd in [false, true] {
        for uc in [false, true] {
            for ev in [false, true] {
                let mut t = ExposureSet::empty();
                if pd {
                    t = t.union(&ExposureSet::singleton(ExposureLabel::PrivateData));
                }
                if uc {
                    t = t.union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));
                }
                if ev {
                    t = t.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
                }
                states.push(t);
            }
        }
    }
    states
}

// --- S1: classify_operation ↔ exec_operation_exposure_label ---

#[test]
fn bisim_s1_classify_exhaustive() {
    // Exhaustively verify all 12 operations match between
    // exposure_core::classify_operation and verus exec_operation_exposure_label
    for op in ALL_OPS {
        let production = exposure_core::classify_operation(op);
        let verus_label = verus_operation_exposure_label(op_to_nat(op));
        let production_label: u8 = match production {
            Some(ExposureLabel::PrivateData) => 0,
            Some(ExposureLabel::UntrustedContent) => 1,
            Some(ExposureLabel::ExfilVector) => 2,
            None => 3,
        };
        assert_eq!(
            production_label, verus_label,
            "S1 bisim failed for {:?}: production={}, verus={}",
            op, production_label, verus_label
        );
    }
}

#[test]
fn bisim_s1_classify_agrees_with_operation_exposure() {
    // Verify exposure_core::classify_operation == guard::operation_exposure
    // (since classify_operation IS operation_exposure's backing impl)
    for op in ALL_OPS {
        assert_eq!(
            exposure_core::classify_operation(op),
            operation_exposure(op),
            "classify_operation disagrees with operation_exposure for {:?}",
            op
        );
    }
}

// --- S2: project_exposure ↔ guard_would_deny projection arm ---

#[test]
fn bisim_s2_project_exhaustive() {
    // Exhaustively verify all 12 ops × 8 exposure states
    for exposure in all_exposure_states() {
        for op in ALL_OPS {
            let production = exposure_core::project_exposure(&exposure, op);
            // Re-implement the Verus projection logic
            let verus = if op == Operation::RunBash {
                exposure
                    .union(&ExposureSet::singleton(ExposureLabel::PrivateData))
                    .union(&ExposureSet::singleton(ExposureLabel::ExfilVector))
            } else {
                let label = verus_operation_exposure_label(op_to_nat(op));
                if label <= 2 {
                    exposure.union(&ExposureSet::singleton(label_to_exposure(label).unwrap()))
                } else {
                    exposure.clone()
                }
            };
            assert_eq!(
                production, verus,
                "S2 bisim failed for {:?} with exposure {}: production={}, verus={}",
                op, exposure, production, verus
            );
        }
    }
}

// --- S3: should_deny ↔ exec_guard_check ---

#[test]
fn bisim_s3_should_deny_exhaustive() {
    // Exhaustively verify all 12 ops × 8 exposure states × 2 approval × 2 constraint
    for exposure in all_exposure_states() {
        for op in ALL_OPS {
            for requires_approval in [false, true] {
                for uninhabitable_constraint in [false, true] {
                    let production = exposure_core::should_deny(
                        &exposure,
                        op,
                        requires_approval,
                        uninhabitable_constraint,
                    );
                    let verus = if uninhabitable_constraint {
                        verus_guard_check(&exposure, op_to_nat(op), requires_approval)
                    } else {
                        false
                    };
                    assert_eq!(
                        production, verus,
                        "S3 bisim failed for {:?} exposure={} approval={} constraint={}: prod={}, verus={}",
                        op, exposure, requires_approval, uninhabitable_constraint, production, verus
                    );
                }
            }
        }
    }
}

// --- S4: apply_record ↔ exec_apply_event ---

#[test]
fn bisim_s4_apply_record_exhaustive() {
    // Exhaustively verify all 12 ops × 8 exposure states
    for exposure in all_exposure_states() {
        for op in ALL_OPS {
            let production = exposure_core::apply_record(&exposure, op);
            let verus = verus_apply_event(&exposure, op_to_nat(op));
            assert_eq!(
                production, verus,
                "S4 bisim failed for {:?} with exposure {}: production={}, verus={}",
                op, exposure, production, verus
            );
        }
    }
}

// --- S5: Record-project soundness (production) ---

#[test]
fn bisim_s5_record_subset_of_project() {
    // For all ops × all exposure states, apply_record result is a
    // subset of project_exposure result
    for exposure in all_exposure_states() {
        for op in ALL_OPS {
            let recorded = exposure_core::apply_record(&exposure, op);
            let projected = exposure_core::project_exposure(&exposure, op);
            // Check subset: each leg of recorded implies leg of projected
            assert!(
                (!recorded.contains(ExposureLabel::PrivateData)
                    || projected.contains(ExposureLabel::PrivateData))
                    && (!recorded.contains(ExposureLabel::UntrustedContent)
                        || projected.contains(ExposureLabel::UntrustedContent))
                    && (!recorded.contains(ExposureLabel::ExfilVector)
                        || projected.contains(ExposureLabel::ExfilVector)),
                "S5 violated for {:?} with exposure {}: recorded={} not subset of projected={}",
                op,
                exposure,
                recorded,
                projected
            );
        }
    }
}

// --- S5-gap: The gap only exists for RunBash ---

#[test]
fn bisim_s5_gap_only_runbash() {
    // For all non-RunBash ops, record == project (no gap)
    for exposure in all_exposure_states() {
        for op in ALL_OPS {
            if op == Operation::RunBash {
                continue;
            }
            let recorded = exposure_core::apply_record(&exposure, op);
            let projected = exposure_core::project_exposure(&exposure, op);
            assert_eq!(
                recorded, projected,
                "S5-gap: non-RunBash op {:?} has record≠project gap (exposure={})",
                op, exposure
            );
        }
    }
}

// --- Proptest: random exposure + random op bisimulation ---

fn arb_exposure() -> impl Strategy<Value = ExposureSet> {
    (
        proptest::bool::ANY,
        proptest::bool::ANY,
        proptest::bool::ANY,
    )
        .prop_map(|(pd, uc, ev)| {
            let mut t = ExposureSet::empty();
            if pd {
                t = t.union(&ExposureSet::singleton(ExposureLabel::PrivateData));
            }
            if uc {
                t = t.union(&ExposureSet::singleton(ExposureLabel::UntrustedContent));
            }
            if ev {
                t = t.union(&ExposureSet::singleton(ExposureLabel::ExfilVector));
            }
            t
        })
}

fn arb_op() -> impl Strategy<Value = Operation> {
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

proptest! {
    /// Proptest: classify_operation matches Verus exec on random inputs.
    #[test]
    fn proptest_bisim_classify(op in arb_op()) {
        let production = exposure_core::classify_operation(op);
        let verus_label = verus_operation_exposure_label(op_to_nat(op));
        let production_label: u8 = match production {
            Some(ExposureLabel::PrivateData) => 0,
            Some(ExposureLabel::UntrustedContent) => 1,
            Some(ExposureLabel::ExfilVector) => 2,
            None => 3,
        };
        prop_assert_eq!(production_label, verus_label);
    }

    /// Proptest: should_deny matches Verus exec_guard_check on random inputs.
    #[test]
    fn proptest_bisim_should_deny(
        exposure in arb_exposure(),
        op in arb_op(),
        requires_approval in proptest::bool::ANY,
    ) {
        let production = exposure_core::should_deny(&exposure, op, requires_approval, true);
        let verus = verus_guard_check(&exposure, op_to_nat(op), requires_approval);
        prop_assert_eq!(production, verus);
    }

    /// Proptest: apply_record matches Verus exec_apply_event on random inputs.
    #[test]
    fn proptest_bisim_apply_record(
        exposure in arb_exposure(),
        op in arb_op(),
    ) {
        let production = exposure_core::apply_record(&exposure, op);
        let verus = verus_apply_event(&exposure, op_to_nat(op));
        prop_assert_eq!(production, verus);
    }

    /// Proptest: project_exposure result is always a superset of apply_record result.
    #[test]
    fn proptest_bisim_record_subset_project(
        exposure in arb_exposure(),
        op in arb_op(),
    ) {
        let recorded = exposure_core::apply_record(&exposure, op);
        let projected = exposure_core::project_exposure(&exposure, op);
        prop_assert!(
            (!recorded.contains(ExposureLabel::PrivateData)
                || projected.contains(ExposureLabel::PrivateData))
            && (!recorded.contains(ExposureLabel::UntrustedContent)
                || projected.contains(ExposureLabel::UntrustedContent))
            && (!recorded.contains(ExposureLabel::ExfilVector)
                || projected.contains(ExposureLabel::ExfilVector)),
            "record not subset of project for {:?} exposure={}",
            op, exposure
        );
    }
}
