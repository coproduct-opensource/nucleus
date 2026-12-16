//! #3310. Independent finite tables for three public decision paths.
//! Each row starts with a fresh kernel unless it explicitly tests a sequence.
use portcullis::{
    kernel::{Decision, DecisionToken, DenyReason, Kernel, Verdict},
    ActionInput, ActionTerm, CapabilityLevel, ConsentMode, EffectDisposition, FlowTracker,
    Operation, PermissionLattice, PreflightVerdict, TaskRef,
};
use portcullis_core::{flow::NodeKind, DerivationClass};

const PATH: &str = "src/lib.rs";
const EDIT: Operation = Operation::EditFiles;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Outcome {
    Allow,
    Approval,
    Expired,
    Exhausted,
    Incapable,
    Rejected,
    Unsafe,
}

fn check(
    k: &Kernel,
    before: portcullis::ExposureSet,
    result: (Decision, Option<DecisionToken>),
    op: Operation,
    expected: Outcome,
) {
    let (d, token) = result;
    assert_eq!(d.exposure_transition.pre_count, before.count());
    assert_eq!(d.exposure_transition.post_count, k.exposure().count());
    assert_eq!(d.sequence + 1, k.trace().len() as u64);
    let observed = match d.verdict {
        Verdict::Allow => Outcome::Allow,
        Verdict::RequiresApproval => Outcome::Approval,
        Verdict::Deny(DenyReason::TimeExpired { .. }) => Outcome::Expired,
        Verdict::Deny(DenyReason::BudgetExhausted { .. }) => Outcome::Exhausted,
        Verdict::Deny(DenyReason::InsufficientCapability) => Outcome::Incapable,
        Verdict::Deny(DenyReason::ActionTermRejected { .. }) => Outcome::Rejected,
        Verdict::Deny(DenyReason::IfcUnsafe { .. }) => Outcome::Unsafe,
        ref v => panic!("unexpected {op:?} verdict {v:?}"),
    };
    assert_eq!(observed, expected, "{op:?}: {:?}", d.verdict);
    assert_eq!(d.operation, op);
    assert_eq!(d.subject, PATH);
    let recorded = k.trace().last().unwrap();
    assert_eq!(recorded.id, d.id);
    assert_eq!(recorded.verdict, d.verdict);
    assert_eq!(recorded.action_term, d.action_term);
    assert_eq!(recorded.preflight_result, d.preflight_result);
    assert_eq!(token.is_some(), expected == Outcome::Allow);
    if let Some(token) = token {
        assert_eq!(token.sequence(), d.sequence);
        token.redeem(&k.effective().checksum(), op).unwrap();
    } else {
        assert_eq!(d.pre_permissions_hash, d.post_permissions_hash);
        assert_eq!(k.exposure(), &before);
    }
}

#[test]
#[allow(deprecated)] // The legacy entry itself is a registered obligation.
fn direct_decision_precedence_and_consent() {
    for op in Operation::ALL {
        for expired in [false, true] {
            for exhausted in [false, true] {
                let mut p = PermissionLattice::permissive();
                *p.capabilities.level_mut(op) = CapabilityLevel::Never;
                if expired {
                    p.time.valid_until = chrono::DateTime::UNIX_EPOCH;
                }
                if exhausted {
                    p.budget.max_cost_usd = rust_decimal::Decimal::ZERO;
                }
                let expected = match (expired, exhausted) {
                    (true, _) => Outcome::Expired,
                    (false, true) => Outcome::Exhausted,
                    (false, false) => Outcome::Incapable,
                };
                let mut k = Kernel::new(p);
                k.grant_approval(op, 1);
                let before = k.exposure().clone();
                let result = k.decide(op, PATH);
                check(&k, before, result, op, expected);
            }
        }
    }
    let mut policy = PermissionLattice::permissive();
    policy.declare(EDIT, ConsentMode::RequiresApproval);
    let mut k = Kernel::new(policy);
    for (step, expected) in [Outcome::Approval, Outcome::Allow, Outcome::Approval]
        .into_iter()
        .enumerate()
    {
        if step == 1 {
            k.grant_approval(EDIT, 1);
        }
        let before = k.exposure().clone();
        let result = k.decide(EDIT, PATH);
        assert_eq!(result.0.sequence, [0, 2, 3][step]);
        check(&k, before, result, EDIT, expected);
    }
    assert_eq!(k.trace().len(), 4);
    assert_eq!(k.trace()[1].subject, "grant_approval(count=1)");
}

fn edit(in_scope: bool, valid_input: bool) -> ActionTerm {
    let prefix = if in_scope { "src/" } else { "docs/" };
    let task = TaskRef::new("t", "review", vec![EDIT], vec![prefix.to_owned()]);
    let hash = if valid_input { "sha256:abc123" } else { "" };
    let mut term = ActionTerm::edit_file(
        Some(task),
        PATH,
        "diff",
        vec![ActionInput::new(
            "input",
            hash,
            DerivationClass::Deterministic,
        )],
        EffectDisposition::Proposed,
    );
    term.authority.requested_level = CapabilityLevel::Always;
    term.obligations = term.derive_obligations();
    term
}

#[test]
fn term_preflight_precedes_runtime_checks() {
    for in_scope in [false, true] {
        for valid in [false, true] {
            for exhausted in [false, true] {
                let mut p = PermissionLattice::permissive();
                if exhausted {
                    p.budget.max_cost_usd = rust_decimal::Decimal::ZERO;
                }
                let mut k = Kernel::new(p);
                let term = edit(in_scope, valid);
                let before = k.exposure().clone();
                let result = k.decide_term(term.clone());
                let (preflight, expected) = match (valid, in_scope, exhausted) {
                    (false, _, _) => (PreflightVerdict::Deny, Outcome::Rejected),
                    (true, false, _) => (PreflightVerdict::RequiresApproval, Outcome::Approval),
                    (true, true, true) => (PreflightVerdict::Pass, Outcome::Exhausted),
                    (true, true, false) => (PreflightVerdict::Pass, Outcome::Allow),
                };
                assert_eq!(result.0.action_term.as_ref(), Some(&term));
                assert_eq!(
                    result.0.preflight_result.as_ref().unwrap().verdict,
                    preflight
                );
                check(&k, before, result, EDIT, expected);
            }
        }
    }
}

#[test]
fn flow_refusal_precedes_preflight_and_preserves_consent() {
    let clean = FlowTracker::new();
    let mut web = FlowTracker::new();
    web.observe(NodeKind::WebContent).unwrap();
    let mut poisoned = FlowTracker::new();
    poisoned.poison();
    for op in Operation::ALL {
        let mut k = Kernel::new(PermissionLattice::permissive());
        let before = k.exposure().clone();
        let result = k.decide_term_with_flow(ActionTerm::from_operation(op, PATH), Some(&poisoned));
        check(&k, before, result, op, Outcome::Unsafe);
    }
    for (tracker, blocked) in [
        (None, false),
        (Some(&clean), false),
        (Some(&web), true),
        (Some(&poisoned), true),
    ] {
        for valid in [false, true] {
            let mut p = PermissionLattice::permissive();
            p.declare(EDIT, ConsentMode::RequiresApproval);
            let mut k = Kernel::new(p);
            k.grant_approval(EDIT, 1);
            let term = edit(true, valid);
            let before = k.exposure().clone();
            let result = k.decide_term_with_flow(term.clone(), tracker);
            let expected = match (blocked, valid) {
                (true, _) => Outcome::Unsafe,
                (false, false) => Outcome::Rejected,
                (false, true) => Outcome::Allow,
            };
            assert_eq!(result.0.action_term.as_ref(), Some(&term));
            assert_eq!(result.0.preflight_result.is_none(), blocked);
            check(&k, before, result, EDIT, expected);
            let before = k.exposure().clone();
            let next = k.decide_term_with_flow(edit(true, true), Some(&clean));
            check(
                &k,
                before,
                next,
                EDIT,
                if expected == Outcome::Allow {
                    Outcome::Approval
                } else {
                    Outcome::Allow
                },
            );
        }
    }
}
