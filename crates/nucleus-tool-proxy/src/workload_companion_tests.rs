use super::*;

const WORKLOAD_UID: u32 = 65534;
const COMPANION_UID: u32 = 65533;

fn companion(uid: u32) -> nucleus_spec::CompanionSpec {
    nucleus_spec::CompanionSpec {
        command: "/bin/sh".into(),
        args: vec!["-c".into(), "id -u".into()],
        env: BTreeMap::from([("MODE".to_string(), "exec".to_string())]),
        uid,
    }
}

fn workload() -> WorkloadSpec {
    WorkloadSpec {
        command: "/bin/true".into(),
        args: vec![],
        env: BTreeMap::new(),
        artifacts: BTreeMap::new(),
        namespace: nucleus_spec::WorkloadNamespace::Runtime {},
        workspace_bind: None,
        uid: Some(WORKLOAD_UID),
        companion: Some(companion(COMPANION_UID)),
    }
}

/// Its own HOME beside the workload's, its spec's env, and nothing of the runtime's:
/// no door URL, no egress URL, no inherited variable. Never handed the work dir.
#[test]
fn a_companion_gets_its_own_home_and_none_of_the_runtimes_variables() {
    let dir = tempfile::tempdir().unwrap();
    let launch = WorkloadLaunch::companion(&companion(COMPANION_UID), dir.path());
    assert_eq!(
        launch.env.get("HOME").map(std::path::PathBuf::from),
        Some(
            dir.path()
                .join(nucleus_spec::guest_layout::COMPANION_HOME_NAME)
        )
    );
    assert_eq!(launch.env.get("MODE").map(String::as_str), Some("exec"));
    assert_eq!(
        launch.env.len(),
        2,
        "{:?}",
        launch.env.keys().collect::<Vec<_>>()
    );
    assert!(!launch.owns_work_dir);
    assert!(WorkloadLaunch::build(&workload(), "u", dir.path(), &[]).owns_work_dir);
}

/// Root, the workload's uid (which the door admits), and a uid this runtime cannot
/// drop to are refused; a distinct uid on a root runtime is admitted.
#[test]
fn a_companion_uid_must_be_a_distinct_drop() {
    let dir = tempfile::tempdir().unwrap();
    let mode = nucleus::ContainmentMode::MicroVM;
    let opt_in = nucleus::UnsandboxedOptIn::Explicit;
    let waiver = nucleus::LandlockWaiver::Absent;
    let Ok(plan) =
        WorkloadLaunch::build(&workload(), "u", dir.path(), &[]).admit(mode, opt_in, waiver)
    else {
        // A non-root runtime cannot drop to the workload's uid either: nothing to compare.
        assert_ne!(nix_getuid(), 0);
        return;
    };
    for uid in [0, WORKLOAD_UID] {
        assert!(
            admit_companion(&companion(uid), dir.path(), &plan, mode, opt_in, waiver).is_err(),
            "{uid}"
        );
    }
    let admitted = admit_companion(
        &companion(COMPANION_UID),
        dir.path(),
        &plan,
        mode,
        opt_in,
        waiver,
    )
    .expect("a distinct uid on a root runtime");
    assert!(matches!(admitted.runs_as(), RunsAs::Dropped(COMPANION_UID)));
}

/// Spawned through the one spawn, the companion runs as its uid and leaves the work
/// dir's owner alone. Root only: dropping to another uid needs it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_spawned_companion_runs_as_its_uid_and_never_owns_the_work_dir() {
    if nix_getuid() != 0 {
        return;
    }
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let owner = std::fs::metadata(dir.path()).unwrap().uid();
    let mode = nucleus::ContainmentMode::MicroVM;
    let (opt_in, waiver) = (
        nucleus::UnsandboxedOptIn::Explicit,
        nucleus::LandlockWaiver::Absent,
    );
    let plan = WorkloadLaunch::build(&workload(), "u", dir.path(), &[])
        .admit(mode, opt_in, waiver)
        .unwrap();
    let admitted = admit_companion(
        &companion(COMPANION_UID),
        dir.path(),
        &plan,
        mode,
        opt_in,
        waiver,
    )
    .unwrap();
    let rlimits = nucleus::RlimitPolicy::node_ceiling().at_ceiling();
    let syscalls = portcullis::SeccompPolicy::derive(
        &portcullis::PermissionLattice::permissive(),
        portcullis::NetworkEgress::Declared,
    );
    let (child, _) = spawn_admitted(
        admitted,
        rlimits,
        syscalls,
        &nucleus::WorkspaceWrites::Writable,
    )
    .unwrap();
    let out = child.wait_with_output().await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        COMPANION_UID.to_string()
    );
    assert_eq!(
        std::fs::metadata(dir.path()).unwrap().uid(),
        owner,
        "the work dir stays the workload's"
    );
    let home = dir
        .path()
        .join(nucleus_spec::guest_layout::COMPANION_HOME_NAME);
    assert_eq!(std::fs::metadata(home).unwrap().uid(), COMPANION_UID);
}
