// ═══════════════════════════════════════════════════════════════════════════
// CONFORMANCE GM: Graded Monad Laws
//
// These tests verify that the production Graded<StateRisk, A> type
// satisfies the monad laws proven in Verus (proof_ml1 through proof_ml3).
// ═══════════════════════════════════════════════════════════════════════════

use portcullis::graded::{Graded, RiskGrade};
use portcullis::StateRisk;

/// All four StateRisk levels for exhaustive testing.
const ALL_RISKS: [StateRisk; 4] = [
    StateRisk::Safe,
    StateRisk::Low,
    StateRisk::Medium,
    StateRisk::Uninhabitable,
];

/// Mon1 conformance: left identity — compose(identity, g) = g
#[test]
fn conformance_mon1_left_identity() {
    for &g in &ALL_RISKS {
        assert_eq!(
            StateRisk::identity().compose(&g),
            g,
            "Mon1 failed for {:?}",
            g,
        );
    }
}

/// Mon2 conformance: right identity — compose(g, identity) = g
#[test]
fn conformance_mon2_right_identity() {
    for &g in &ALL_RISKS {
        assert_eq!(
            g.compose(&StateRisk::identity()),
            g,
            "Mon2 failed for {:?}",
            g,
        );
    }
}

/// Mon3 conformance: associativity — compose(compose(a,b), c) = compose(a, compose(b,c))
#[test]
fn conformance_mon3_associativity() {
    for &a in &ALL_RISKS {
        for &b in &ALL_RISKS {
            for &c in &ALL_RISKS {
                assert_eq!(
                    a.compose(&b).compose(&c),
                    a.compose(&b.compose(&c)),
                    "Mon3 failed for ({:?}, {:?}, {:?})",
                    a,
                    b,
                    c,
                );
            }
        }
    }
}

/// Mon4 conformance: commutativity — compose(a, b) = compose(b, a)
#[test]
fn conformance_mon4_commutativity() {
    for &a in &ALL_RISKS {
        for &b in &ALL_RISKS {
            assert_eq!(
                a.compose(&b),
                b.compose(&a),
                "Mon4 failed for ({:?}, {:?})",
                a,
                b,
            );
        }
    }
}

/// Mon5 conformance: idempotence — compose(a, a) = a
#[test]
fn conformance_mon5_idempotence() {
    for &a in &ALL_RISKS {
        assert_eq!(a.compose(&a), a, "Mon5 failed for {:?}", a);
    }
}

/// ML1 conformance: left identity — pure(a).and_then(f) = f(a)
#[test]
fn conformance_ml1_left_identity() {
    for &fg in &ALL_RISKS {
        let a = 42i32;
        let f = |_: i32| Graded::new(fg, 99i32);

        let lhs: Graded<StateRisk, i32> = Graded::pure(a).and_then(f);
        let rhs = f(a);

        assert_eq!(lhs.grade, rhs.grade, "ML1 grade failed for {:?}", fg);
        assert_eq!(lhs.value, rhs.value, "ML1 value failed for {:?}", fg);
    }
}

/// ML2 conformance: right identity — m.and_then(pure) = m
#[test]
fn conformance_ml2_right_identity() {
    for &g in &ALL_RISKS {
        let m: Graded<StateRisk, i32> = Graded::new(g, 42);
        let result = m.clone().and_then(Graded::pure);

        assert_eq!(result.grade, m.grade, "ML2 grade failed for {:?}", g);
        assert_eq!(result.value, m.value, "ML2 value failed for {:?}", g);
    }
}

/// ML3 conformance: associativity
/// m.and_then(f).and_then(g) = m.and_then(|a| f(a).and_then(g))
#[test]
fn conformance_ml3_associativity() {
    for &mg in &ALL_RISKS {
        for &fg in &ALL_RISKS {
            for &gg in &ALL_RISKS {
                let m: Graded<StateRisk, i32> = Graded::new(mg, 1);
                let f = |x: i32| Graded::new(fg, x + 10);
                let g = |x: i32| Graded::new(gg, x * 2);

                // LHS: (m >>= f) >>= g
                let lhs = m.clone().and_then(f).and_then(g);
                // RHS: m >>= (|a| f(a) >>= g)
                let rhs = m.and_then(|a| f(a).and_then(g));

                assert_eq!(
                    lhs.grade, rhs.grade,
                    "ML3 grade failed for ({:?}, {:?}, {:?})",
                    mg, fg, gg,
                );
                assert_eq!(
                    lhs.value, rhs.value,
                    "ML3 value failed for ({:?}, {:?}, {:?})",
                    mg, fg, gg,
                );
            }
        }
    }
}
