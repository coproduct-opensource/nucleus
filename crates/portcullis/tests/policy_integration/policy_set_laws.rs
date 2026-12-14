//! Compare the public policy operations with independent finite bit-set models.
use portcullis::guard::{ExposureLabel, ExposureSet, ExtensionExposureLabel};
use portcullis::{
    CapabilityLattice, CapabilityLevel, IncompatibilityConstraint, Obligations, Operation,
};

fn exposures(bits: u8) -> ExposureSet {
    let mut set = ExposureSet::empty();
    for (i, label) in [
        ExposureLabel::PrivateData,
        ExposureLabel::UntrustedContent,
        ExposureLabel::ExfilVector,
    ]
    .into_iter()
    .enumerate()
    {
        if bits & (1 << i) != 0 {
            set = set.union(&ExposureSet::singleton(label));
        }
    }
    for (bit, name) in [(8, "alpha"), (16, "beta")] {
        if bits & bit != 0 {
            set = set.union(&ExposureSet::extension_singleton(
                ExtensionExposureLabel::new(name),
            ));
        }
    }
    set
}

#[test]
fn exposure_order_and_union_cover_core_and_extension_interactions() {
    for a in 0..32u8 {
        let left = exposures(a);
        assert_eq!(left.is_uninhabitable(), a & 7 == 7);
        assert_eq!(u32::from(left.count()), (a & 7).count_ones());
        assert_eq!(
            left.extension_labels().count(),
            (a >> 3).count_ones() as usize
        );
        for b in 0..32u8 {
            let right = exposures(b);
            assert_eq!(left.is_superset_of(&right), a & b == b, "{a}, {b}");
            assert_eq!(left.union(&right), exposures(a | b), "{a}, {b}");
        }
    }
}

#[test]
fn approvals_reverse_the_policy_order() {
    let approvals = |bits: u8| {
        let mut set = Obligations::default();
        for (i, op) in [Operation::ReadFiles, Operation::RunBash, Operation::GitPush]
            .into_iter()
            .enumerate()
        {
            if bits & (1 << i) != 0 {
                set.insert(op);
            }
        }
        set
    };
    for a in 0..8u8 {
        let left = approvals(a);
        assert_eq!(left.len(), a.count_ones() as usize);
        for b in 0..8u8 {
            let right = approvals(b);
            assert_eq!(left.leq(&right), a & b == b);
            assert_eq!(left.union(&right), approvals(a | b));
            assert_eq!(left.intersection(&right), approvals(a & b));
        }
    }
}

#[test]
#[allow(
    deprecated,
    reason = "The legacy entry point must preserve the graded policy boundary"
)]
fn every_capability_subset_agrees_at_the_autonomy_threshold() {
    let operations = [
        Operation::ReadFiles,
        Operation::GlobSearch,
        Operation::GrepSearch,
        Operation::WebFetch,
        Operation::WebSearch,
        Operation::GitPush,
        Operation::CreatePr,
        Operation::RunBash,
    ];
    for bits in 0..=u8::MAX {
        for level in [CapabilityLevel::LowRisk, CapabilityLevel::Always] {
            let mut caps = CapabilityLattice::default();
            for (i, op) in operations.into_iter().enumerate() {
                *caps.level_mut(op) = if bits & (1 << i) == 0 {
                    CapabilityLevel::Never
                } else {
                    level
                };
            }
            for enabled in [false, true] {
                let policy = IncompatibilityConstraint {
                    enforce_uninhabitable: enabled,
                };
                let expected = enabled && bits & 7 != 0 && bits & 24 != 0 && bits & 224 != 0;
                assert_eq!(
                    policy.is_uninhabitable(&caps),
                    expected,
                    "{bits}, {level:?}"
                );
                assert_eq!(
                    policy.is_uninhabitable_legacy(&caps),
                    expected,
                    "{bits}, {level:?}"
                );
            }
        }
    }
}
