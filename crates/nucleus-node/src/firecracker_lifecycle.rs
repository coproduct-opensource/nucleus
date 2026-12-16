//! Release Firecracker capacity only after observing process exit and cleanup.
use std::path::Path;
use std::sync::atomic::Ordering;

use crate::{
    ApiError, FirecrackerPod, PodState, Stop, egress_link, firecracker_config, jail_reclaim, net,
    pod_receipt,
};

/// Only `stopped` constructs this witness, while holding the process lock.
/// Cleanup consumes it; a caller's `AlreadyExited` hint is not exit evidence.
/// The bound on identity cleanup during teardown (`FirecrackerPod::teardown`).
const IDENTITY_DRAIN: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(300)
} else {
    std::time::Duration::from_secs(15)
};

#[must_use]
struct StoppedVm<'a> {
    pod: &'a FirecrackerPod,
}

impl FirecrackerPod {
    /// Observed through the VMM itself, never the process the node spawned: under the jailer that
    /// one exits as soon as the VMM exists (#2571, `vmm_process.rs`).
    pub(crate) async fn status(&self) -> PodState {
        let mut vmm = self.vmm.lock().await;
        match vmm.try_wait() {
            Ok(Some(exit)) => PodState::Exited { code: exit.code() },
            Ok(None) => PodState::Running,
            Err(err) => PodState::Error {
                message: err.to_string(),
            },
        }
    }

    async fn stopped(&self, stop: Stop) -> Result<StoppedVm<'_>, ApiError> {
        let mut vmm = self.vmm.lock().await;
        if stop == Stop::Kill {
            vmm.kill().await.map_err(ApiError::Io)?;
        }
        match vmm.try_wait().map_err(ApiError::Io)? {
            Some(_) => Ok(StoppedVm { pod: self }),
            None => Err(ApiError::Driver(
                "Firecracker process is still running; retaining its resources".into(),
            )),
        }
    }

    pub(crate) async fn teardown(&self, stop: Stop) -> Result<(), ApiError> {
        // Drain identity-backed effects before stopping the VMM. Revocation is the
        // drain's first step and takes effect at once, so no effect is served past
        // it; the rest is bounded as a whole, so a wait that never ends cannot keep
        // the VMM (and the node's capacity) alive. Stage node, 2026-10-13: a cancel
        // after an unresolved model call held the VMM for 23+ minutes with every
        // listener join already bounded (`teardown_bound`).
        // A stuck listener must not consume the time needed to evict the
        // certificate. Keep the overall deadline and give unused time back
        // to registry/cache removal. Never retry a partially completed release.
        let deadline = tokio::time::Instant::now() + IDENTITY_DRAIN;
        let release_reserve = (IDENTITY_DRAIN / 5).min(std::time::Duration::from_secs(1));
        if tokio::time::timeout_at(deadline - release_reserve, self.drain_identity_services())
            .await
            .is_err()
        {
            tracing::error!("identity service drain timed out; proceeding to identity release");
        }
        let released = tokio::time::timeout_at(deadline, self.release_identity()).await;
        if released.is_err() {
            tracing::error!("identity release timed out; stopping the VMM anyway");
        }
        if let Some(proxy) = self.signed_proxy.lock().await.take() {
            proxy.shutdown().await;
        }
        {
            let mut dns = self.dns_proxy.lock().await;
            if let Some(proxy) = dns.as_mut() {
                proxy.child.kill().await.map_err(ApiError::Io)?;
            }
            dns.take();
        }
        self.drift_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.drift_monitor.lock().await.take() {
            handle.abort();
        }
        self.stopped(stop).await?.cleanup().await?;
        released.map_err(|_| ApiError::Driver("pod identity release timed out".into()))
    }
}

impl StoppedVm<'_> {
    async fn cleanup(self) -> Result<(), ApiError> {
        let pod = self.pod;
        egress_link::shutdown(&pod.egress_link).await?;
        if let Some(bridge) = pod.bridge.lock().await.take() {
            bridge.shutdown().await;
        }
        {
            let mut plan = pod.net_plan.lock().await;
            if let Some(plan) = plan.as_mut() {
                net::cleanup_network(plan).await?;
                // The plan's namespace was included in confirmed cleanup.
                pod.netns.lock().await.take();
            } else {
                let mut name = pod.netns.lock().await;
                if let Some(name) = name.as_ref() {
                    net::cleanup_netns(name).await?;
                }
                name.take();
            }
            plan.take();
        }
        let mut placement = pod.direct_cgroup.lock().await;
        if let Some(group) = placement.as_mut() {
            group.cleanup().await?;
        }
        placement.take();
        let mut jail = pod.jail.lock().await;
        // The jailer creates the VMM's cgroup and never removes it, so each jailed pod used to
        // leave an empty `<cgroup root>/<exec>/<id>` behind. The VMM has exited (this is a
        // `StoppedVm`); a leaf that will not go keeps the jail held, so teardown is retried.
        if let Some(dir) = jail.as_ref().and_then(|layout| {
            jail_reclaim::jailer_cgroup_dir(Path::new(jail_reclaim::CGROUP_ROOT), layout)
        }) {
            jail_reclaim::remove_cgroup_leaf(&dir)
                .await
                .map_err(ApiError::Io)?;
        }
        if let Some(layout) = jail.take() {
            pod_receipt::preserve_exit_report(&layout, &pod.pod_dir);
            if let Some(to) = &pod.scratch_export {
                let disk = layout.host_path(firecracker_config::in_jail::SCRATCH);
                crate::scratch_export::export_and_record(&disk, to, &pod.pod_dir).await;
            }
            firecracker_config::cleanup_jail(&layout);
        }
        drop(jail);
        // Both the VMM exit and fallible cleanup have completed. The aggregate
        // capacity reservation is released by PodHandle after this returns.
        pod.permit.lock().await.take();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::Path, sync::Arc};
    use tokio::sync::{Mutex, Semaphore};

    async fn fixture(path: &Path) -> (FirecrackerPod, Arc<Semaphore>) {
        let pool = Arc::new(Semaphore::new(1));
        let child = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pod = FirecrackerPod {
            direct_cgroup: Mutex::new(None),
            workload_filesystem: crate::net::confinement::WorkloadFilesystem::Unreported,
            pod_dir: path.to_owned(),
            scratch_export: None,
            vmm: Arc::new(Mutex::new(crate::vmm_process::VmmProcess::direct_for_test(
                child,
            ))),
            bridge: Mutex::new(None),
            signed_proxy: Mutex::new(None),
            permit: Mutex::new(Some(pool.clone().acquire_owned().await.unwrap())),
            net_plan: Mutex::new(None),
            netns: Mutex::new(None),
            dns_proxy: Mutex::new(None),
            drift_monitor: Mutex::new(None),
            egress_link: Mutex::new(None),
            drift_stop: Arc::default(),
            identity: None,
            identity_manager: None,
            identity_registry_key: Mutex::new(None),
            workload_api_bridge: Mutex::new(None),
            broker: Mutex::new(None),
            decide: Mutex::new(None),
            egress_proxy: Mutex::new(None),
            jail: Mutex::new(None),
            snapshot: None,
        };
        (pod, pool)
    }

    #[tokio::test]
    async fn cleanup_after_cancel_does_not_unregister_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let (mut pod, _) = fixture(dir.path()).await;
        let manager = crate::identity::IdentityManager::new(
            "example.org",
            std::time::Duration::from_secs(3600),
        )
        .unwrap();
        let id = uuid::Uuid::new_v4();
        let identity = manager.identity_for_pod(id, "default", "agent");
        manager.register_pod(id.to_string(), identity.clone()).await;
        pod.identity = Some(identity);
        pod.identity_manager = Some(manager.clone());
        *pod.identity_registry_key.get_mut() = Some(id.to_string());

        pod.teardown(Stop::Kill).await.unwrap();
        assert!(!manager.unregister_pod(&id.to_string()).await);
        let replacement = manager.identity_for_pod(id, "default", "replacement");
        manager.register_pod(id.to_string(), replacement).await;
        pod.teardown(Stop::AlreadyExited).await.unwrap();
        assert!(manager.unregister_pod(&id.to_string()).await);
    }

    #[tokio::test]
    async fn a_stuck_listener_does_not_skip_identity_release() {
        let dir = tempfile::tempdir().unwrap();
        let (mut pod, pool) = fixture(dir.path()).await;
        let manager = crate::identity::IdentityManager::new(
            "drain.local",
            std::time::Duration::from_secs(3600),
        )
        .unwrap();
        let id = uuid::Uuid::new_v4();
        let identity = manager.pod_identity(id);
        manager.register_pod(id.to_string(), identity.clone()).await;
        manager
            .issue_unmeasured_certificate(&identity, nucleus_identity::UnmeasuredTier::Local)
            .await
            .unwrap();
        let cache = manager.secret_manager();
        assert!(cache.cached_identities().await.contains(&identity));
        pod.identity = Some(identity.clone());
        pod.identity_manager = Some(manager.clone());
        *pod.identity_registry_key.get_mut() = Some(id.to_string());

        // Stall after bridge shutdown, before the final registry/cache cleanup.
        let held = pod.egress_proxy.lock().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), pod.teardown(Stop::Kill))
            .await
            .unwrap()
            .unwrap();
        drop(held);
        assert!(matches!(pod.status().await, PodState::Exited { .. }));
        assert_eq!(pool.available_permits(), 1);
        assert!(!cache.cached_identities().await.contains(&identity));
        assert!(!manager.unregister_pod(&id.to_string()).await);
    }

    /// A drain that never ends still reaches the VMM kill. The broker's mutex is
    /// held, so identity cleanup cannot get past its first await.
    #[tokio::test]
    async fn a_stuck_identity_drain_still_kills_the_vmm_and_returns_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let (pod, pool) = fixture(dir.path()).await;
        let held = pod.broker.lock().await;
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(5), pod.teardown(Stop::Kill)).await;
        drop(held);
        result
            .expect("teardown must not wait on a stuck drain")
            .unwrap();
        assert!(matches!(pod.status().await, PodState::Exited { .. }));
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test]
    async fn observed_exit_is_required_before_returning_the_concurrency_slot() {
        let dir = tempfile::tempdir().unwrap();
        let (pod, pool) = fixture(dir.path()).await;
        assert_eq!(pool.available_permits(), 0);
        let error = pod.teardown(Stop::AlreadyExited).await.unwrap_err();
        assert!(error.to_string().contains("still running"));
        assert!(matches!(pod.status().await, PodState::Running));
        assert_eq!(pool.available_permits(), 0);
        pod.teardown(Stop::Kill).await.unwrap();
        assert!(matches!(pod.status().await, PodState::Exited { .. }));
        assert_eq!(pool.available_permits(), 1);
        pod.teardown(Stop::AlreadyExited).await.unwrap();
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test]
    async fn failed_cgroup_cleanup_keeps_the_slot_until_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (pod, pool) = fixture(dir.path()).await;
        let group = dir.path().join("group");
        let placement = crate::cgroup::Placement::create(&group).await.unwrap();
        let retained = group.join("retained");
        std::fs::write(&retained, b"cleanup still pending").unwrap();
        *pod.direct_cgroup.lock().await = Some(placement);
        assert!(pod.teardown(Stop::Kill).await.is_err());
        assert!(matches!(pod.status().await, PodState::Exited { .. }));
        assert_eq!(pool.available_permits(), 0);
        assert!(pod.direct_cgroup.lock().await.is_some());
        std::fs::remove_file(retained).unwrap();
        pod.teardown(Stop::AlreadyExited).await.unwrap();
        assert_eq!(pool.available_permits(), 1);
        assert!(!group.exists());
    }
}
