//! #3311. A child slot is reusable after retirement. Spent authority is not.
use super::*;

#[tokio::test]
async fn admission_matches_slot_and_cost_model() {
    const LIMIT: u32 = 3;
    for cap in [1, 2] {
        for first in 1..=LIMIT {
            for second in 1..=LIMIT + 1 {
                let dir = tempfile::tempdir().unwrap();
                let mut config = args();
                config.max_children_per_pod = cap;
                let auth = authority(dir.path(), config);
                let parent = Uuid::new_v4();
                let mut ceiling = lattice(LIMIT);
                ceiling.capabilities.git_push = CapabilityLevel::Never;
                auth.admit_kept(&by(MINTER), &spec_with(ceiling), parent)
                    .await
                    .unwrap();
                let caller = from_pod(parent);
                let initial = Uuid::new_v4();
                auth.admit_kept(&caller, &spec_with(lattice(first)), initial)
                    .await
                    .unwrap();

                // An independent integer model: slot exhaustion wins even
                // when the second child also asks for too much money.
                let accepted = cap > 1 && first + second <= LIMIT;
                let id = Uuid::new_v4();
                let mut request = lattice(second);
                request.capabilities.git_push = CapabilityLevel::Always;
                let spec = spec_with(request);
                let result = auth
                    .admit_as(&caller, &spec, id, test_starting_label(&spec))
                    .await;
                if accepted {
                    let issued = result.expect("within both limits");
                    assert_eq!(issued.chain_depth, 2);
                    assert_eq!(issued.effective.budget.max_cost_usd, Decimal::from(second));
                    assert_eq!(
                        issued.effective.capabilities.git_push,
                        CapabilityLevel::Never
                    );
                    issued.reservation.commit();
                } else {
                    let reason = if cap == 1 {
                        "live children"
                    } else {
                        "budget conservation"
                    };
                    assert!(
                        matches!(&result, Err(ApiError::Authority(msg)) if msg.contains(reason)),
                        "cap={cap} first={first} second={second}: {result:?}"
                    );
                }
                assert_eq!(auth.boot_certificate(id).await.is_some(), accepted);
                let live = usize::from(accepted);
                assert_eq!(auth.live_children(parent).await, Some(1 + live));

                auth.release_child(initial).await;
                assert!(auth.boot_certificate(initial).await.is_none());
                assert_eq!(auth.live_children(parent).await, Some(live));

                // Probe both sides of the remaining limit: a refund would
                // admit the excess, a leaked reservation would refuse the fit.
                let remaining = LIMIT - first - if accepted { second } else { 0 };
                let probe = Uuid::new_v4();
                let excess = auth
                    .admit_kept(&caller, &spec_with(lattice(remaining + 1)), probe)
                    .await;
                assert!(
                    matches!(&excess, Err(ApiError::Authority(msg)) if msg.contains("budget conservation")),
                    "cap={cap} first={first} second={second}: {excess:?}"
                );
                assert!(auth.boot_certificate(probe).await.is_none());
                assert_eq!(auth.live_children(parent).await, Some(live));
                if remaining > 0 {
                    auth.admit_kept(&caller, &spec_with(lattice(remaining)), probe)
                        .await
                        .expect("exact remainder is still available");
                    assert_eq!(auth.live_children(parent).await, Some(live + 1));
                }
            }
        }
    }
}
