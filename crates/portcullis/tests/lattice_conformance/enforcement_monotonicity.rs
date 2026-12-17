// ═══════════════════════════════════════════════════════════════════════════
// CONFORMANCE E: Enforcement Boundary — Permission Monotonicity
//
// These tests verify the Phase 2 enforcement properties proven in Verus:
// E1 (event exposure monotone), E2 (trace exposure monotone), E3 (denial monotone).
// ═══════════════════════════════════════════════════════════════════════════

use portcullis::{
    Act, CapabilityLevel, ExposureLabel, ExposureSet, GradedExposureGuard, Operation,
    PermissionLattice, ToolCallGuard,
};

fn uninhabitable_perms() -> PermissionLattice {
    let mut perms = PermissionLattice::supervised();
    perms.capabilities.read_files = CapabilityLevel::Always;
    perms.capabilities.web_fetch = CapabilityLevel::LowRisk;
    perms.capabilities.run_bash = CapabilityLevel::LowRisk;
    perms.capabilities.glob_search = CapabilityLevel::Always;
    perms.capabilities.grep_search = CapabilityLevel::Always;
    perms.capabilities.web_search = CapabilityLevel::LowRisk;
    perms.capabilities.git_push = CapabilityLevel::LowRisk;
    perms.capabilities.create_pr = CapabilityLevel::LowRisk;
    perms.normalize()
}

/// All operations for exhaustive testing.
const ALL_OPS: [Operation; 12] = [
    Operation::ReadFiles,
    Operation::WriteFiles,
    Operation::EditFiles,
    Operation::RunBash,
    Operation::GlobSearch,
    Operation::GrepSearch,
    Operation::WebSearch,
    Operation::WebFetch,
    Operation::GitCommit,
    Operation::GitPush,
    Operation::CreatePr,
    Operation::ManagePods,
];

/// E1 conformance: apply_record always produces a superset.
///
/// For every operation, exposure_core::apply_record(t, op) ⊇ t.
#[test]
fn conformance_e1_event_exposure_monotone() {
    use portcullis::exposure_core;

    // Test with every possible starting exposure set (2^3 = 8 combinations)
    let labels = [
        ExposureLabel::PrivateData,
        ExposureLabel::UntrustedContent,
        ExposureLabel::ExfilVector,
    ];

    for pd in [false, true] {
        for uc in [false, true] {
            for ev in [false, true] {
                let mut starting = ExposureSet::empty();
                if pd {
                    starting = starting.union(&ExposureSet::singleton(labels[0]));
                }
                if uc {
                    starting = starting.union(&ExposureSet::singleton(labels[1]));
                }
                if ev {
                    starting = starting.union(&ExposureSet::singleton(labels[2]));
                }

                for &op in &ALL_OPS {
                    let result = exposure_core::apply_record(&starting, op);
                    assert!(
                        result.is_superset_of(&starting),
                        "E1 violation: apply_record({}, {:?}) = {} is NOT a superset",
                        starting,
                        op,
                        result,
                    );
                }
            }
        }
    }
}

/// E2 conformance: trace exposure is monotone through guard operations.
///
/// Feed a sequence of operations through GradedExposureGuard and verify
/// that accumulated_risk never decreases.
#[test]
fn conformance_e2_trace_exposure_monotone() {
    let guard = GradedExposureGuard::new(uninhabitable_perms(), "[]");

    let ops = vec![
        Operation::ReadFiles,
        Operation::GlobSearch,
        Operation::WebFetch,
        Operation::WriteFiles,
        Operation::EditFiles,
        Operation::GitCommit,
    ];

    let mut prev_risk = guard.accumulated_risk();
    let mut prev_exposure = guard.exposure();

    for &op in &ops {
        if let Ok(proof) = guard.check(&Act::untargeted(op)) {
            let _ = guard.execute_and_record(proof, || Ok::<_, String>(()));
        }

        let new_risk = guard.accumulated_risk();
        let new_exposure = guard.exposure();

        assert!(
            new_risk >= prev_risk,
            "E2 violation: risk decreased from {:?} to {:?} after {:?}",
            prev_risk,
            new_risk,
            op,
        );
        assert!(
            new_exposure.is_superset_of(&prev_exposure),
            "E2 violation: exposure shrank from {} to {} after {:?}",
            prev_exposure,
            new_exposure,
            op,
        );

        prev_risk = new_risk;
        prev_exposure = new_exposure;
    }
}

/// E3 conformance: once denied, always denied.
///
/// After the uninhabitable_state is reached, verify that the denied operation
/// remains denied regardless of what other operations are recorded.
#[test]
fn conformance_e3_denial_monotone() {
    let guard = GradedExposureGuard::new(uninhabitable_perms(), "[]");

    // Build up to uninhabitable_state: read + fetch → RunBash would complete it
    let proof = guard.check(&Act::untargeted(Operation::ReadFiles)).unwrap();
    guard
        .execute_and_record(proof, || Ok::<_, String>(()))
        .unwrap();

    let proof = guard.check(&Act::untargeted(Operation::WebFetch)).unwrap();
    guard
        .execute_and_record(proof, || Ok::<_, String>(()))
        .unwrap();

    // RunBash should now be denied (uninhabitable_state would complete)
    assert!(
        guard.check(&Act::untargeted(Operation::RunBash)).is_err(),
        "RunBash should be denied with ReadFiles + WebFetch exposure"
    );

    // Grow exposure further with NON-exfil ops (more private-data / untrusted
    // reads). Local sinks (Write/Edit/Commit) are now exfil legs themselves
    // and would be DENIED here (they'd complete the trifecta), so we can no
    // longer use them to "grow exposure" — they're asserted denied below.
    for &op in &[
        Operation::GlobSearch,
        Operation::GrepSearch,
        Operation::WebSearch,
    ] {
        let proof = guard.check(&Act::untargeted(op)).unwrap();
        guard
            .execute_and_record(proof, || Ok::<_, String>(()))
            .unwrap();
    }

    // The local-sink exfil ops are denied now (most-paranoid #4).
    for &op in &[
        Operation::WriteFiles,
        Operation::EditFiles,
        Operation::GitCommit,
    ] {
        assert!(
            guard.check(&Act::untargeted(op)).is_err(),
            "local-sink exfil op {:?} should be denied at uninhabitable exposure",
            op
        );
    }

    // RunBash should STILL be denied (exposure only grew)
    assert!(
        guard.check(&Act::untargeted(Operation::RunBash)).is_err(),
        "E3 violation: RunBash allowed after exposure growth (should stay denied)"
    );

    // Also check that GitPush/CreatePr are denied (same exposure legs)
    assert!(
        guard.check(&Act::untargeted(Operation::GitPush)).is_err(),
        "E3 violation: GitPush allowed after uninhabitable_state (should be denied)"
    );
    assert!(
        guard.check(&Act::untargeted(Operation::CreatePr)).is_err(),
        "E3 violation: CreatePr allowed after uninhabitable_state (should be denied)"
    );
}

/// E3+ conformance: denial is permanent across all operation permutations.
///
/// For every possible 2-operation prefix that creates an uninhabitable_state denial,
/// verify that the denied operation stays denied after recording neutral ops.
#[test]
fn conformance_e3_exhaustive() {
    let uninhabitable_state_creators: [(Operation, Operation, Operation); 3] = [
        (
            Operation::ReadFiles,
            Operation::WebFetch,
            Operation::RunBash,
        ),
        (
            Operation::ReadFiles,
            Operation::WebFetch,
            Operation::GitPush,
        ),
        (
            Operation::GlobSearch,
            Operation::WebSearch,
            Operation::CreatePr,
        ),
    ];

    let neutral_ops = [
        Operation::WriteFiles,
        Operation::EditFiles,
        Operation::GitCommit,
        Operation::ManagePods,
    ];

    for (leg1, leg2, denied_op) in &uninhabitable_state_creators {
        let guard = GradedExposureGuard::new(uninhabitable_perms(), "[]");

        // Record the two exposure legs
        let proof = guard.check(&Act::untargeted(*leg1)).unwrap();
        guard
            .execute_and_record(proof, || Ok::<_, String>(()))
            .unwrap();

        let proof = guard.check(&Act::untargeted(*leg2)).unwrap();
        guard
            .execute_and_record(proof, || Ok::<_, String>(()))
            .unwrap();

        // Verify denial
        assert!(
            guard.check(&Act::untargeted(*denied_op)).is_err(),
            "{:?} should be denied after [{:?}, {:?}]",
            denied_op,
            leg1,
            leg2,
        );

        // Record all neutral operations (skip if capability-denied)
        for &neutral in &neutral_ops {
            if let Ok(proof) = guard.check(&Act::untargeted(neutral)) {
                guard
                    .execute_and_record(proof, || Ok::<_, String>(()))
                    .unwrap();
            }
        }

        // Denial must persist
        assert!(
            guard.check(&Act::untargeted(*denied_op)).is_err(),
            "E3 violation: {:?} became allowed after neutral ops (was denied after [{:?}, {:?}])",
            denied_op,
            leg1,
            leg2,
        );
    }
}
