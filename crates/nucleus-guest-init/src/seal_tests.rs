use super::{Boot, boot::BootError, mount_specs, remount_root_ro};
use nix::errno::Errno;

/// #3323. Inject only the syscall result. Neither the mounts nor the
/// executable touch the host, even on a privileged Linux test runner.
#[test]
fn remount_failure_prevents_launch() {
    for outcome in [
        Ok(()),
        Err(Errno::EBUSY),
        Err(Errno::EPERM),
        Err(Errno::EIO),
    ] {
        let mut steps = Vec::new();
        let boot = Boot::start()
            .mount_all(&mount_specs(), |_| Ok(()))
            .unwrap()
            .provisioned();
        let result = boot.seal(|| {
            remount_root_ro(|target, flags| {
                assert_eq!(target, "/");
                #[cfg(target_os = "linux")]
                assert_eq!(
                    flags,
                    super::MsFlags::MS_REMOUNT | super::MsFlags::MS_RDONLY
                );
                #[cfg(not(target_os = "linux"))]
                let _ = flags;
                steps.push("remount");
                outcome
            })
        });
        let launched = result.map(|sealed| sealed.exec(|_| steps.push("exec")));
        match outcome {
            Ok(()) => {
                launched.unwrap();
                assert_eq!(steps, ["remount", "exec"]);
            }
            Err(errno) => {
                assert_eq!(
                    launched.unwrap_err(),
                    BootError::SealFailed(errno.to_string())
                );
                assert_eq!(steps, ["remount"]);
            }
        }
    }
}
