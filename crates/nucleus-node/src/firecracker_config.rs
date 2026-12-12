// =============================================================================
// Firecracker VM configuration
// =============================================================================
//
// Extracted from main.rs to reduce file size. Builds the Firecracker JSON
// configuration from a PodSpec, including kernel arguments, networking,
// vsock, audit sinks, and sandbox proof tokens.

#[cfg(target_os = "linux")]
use std::path::Path;

// NOTE: `serde`, `nucleus_spec::PodSpec` and `crate::net` are intentionally NOT
// gated behind `target_os = "linux"`. The pure lowering seams below
// (`lower_drives`, `lower_vsock`, `lower_network_interfaces`, `seccomp_args`)
// are platform-independent so the isolation invariants they enforce can be
// property-tested on any host (see `mod tests`). Only the side-effecting
// `from_spec` / `apply_seccomp_flags` (which spawn Firecracker via `Command`)
// remain Linux-only.
use serde::Serialize;
#[cfg(target_os = "linux")]
use tokio::process::Command;

use nucleus_spec::PodSpec;

use crate::net;
use crate::rootfs_source::HostImage;

#[cfg(target_os = "linux")]
use {crate::ApiError, nucleus_spec::guest_layout::INIT};

// ---------------------------------------------------------------------------
// Config structs
// ---------------------------------------------------------------------------

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
pub(crate) struct FirecrackerConfig {
    #[serde(rename = "boot-source")]
    boot_source: BootSource,
    drives: Vec<DriveConfig>,
    #[serde(rename = "machine-config")]
    machine_config: MachineConfig,
    #[serde(rename = "network-interfaces", skip_serializing_if = "Vec::is_empty")]
    network_interfaces: Vec<NetworkInterface>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vsock: Option<VsockConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logger: Option<LoggerConfig>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
struct BootSource {
    kernel_image_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_args: Option<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
struct DriveConfig {
    drive_id: String,
    path_on_host: String,
    is_root_device: bool,
    is_read_only: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, Serialize)]
struct MachineConfig {
    vcpu_count: i64,
    mem_size_mib: i64,
    smt: bool,
    /// Omitted unless asked: an unchanged spec must produce an unchanged request.
    #[serde(skip_serializing_if = "Option::is_none")]
    huge_pages: Option<&'static str>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
struct NetworkInterface {
    iface_id: String,
    host_dev_name: String,
    guest_mac: String,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
struct LoggerConfig {
    log_path: String,
    level: String,
    show_level: bool,
    show_log_origin: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
struct VsockConfig {
    guest_cid: u32,
    uds_path: String,
}

/// Where the jailer puts things, and what those things are called INSIDE the jail.
///
/// The jailer chroots to `<chroot_base>/<exec_file_name>/<id>/root`, so every
/// path Firecracker reads must be expressed relative to that root, while the
/// host must still know the outside path to hard-link resources in and to reach
/// the vsock socket. This type holds both halves so no caller has to reconstruct
/// either by string surgery.
#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct JailLayout {
    /// Host path of the jail root — `<chroot_base>/<exec>/<id>/root`.
    pub jail_root: std::path::PathBuf,
}

/// In-jail names. Fixed, not derived from the host path: a jailed Firecracker
/// sees `/kernel`, never `/var/lib/nucleus/images/<sha>/vmlinux`.
/// Default size of a node-provisioned scratch disk. Sparse, so this is a
/// ceiling on what the guest may write to `/work`, not an upfront cost. Four
/// GiB is what the #2789 report used by hand to confirm `/work` became
/// writable. Sizing from the pod's `resources` is the obvious follow-up.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const DEFAULT_SCRATCH_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod in_jail {
    pub const KERNEL: &str = "/kernel";
    pub const ROOTFS: &str = "/rootfs.ext4";
    pub const SCRATCH: &str = "/scratch.ext4";
    /// The read-only data image. Fixed like the rest, and here the fixity is what makes a base
    /// restorable: Firecracker has no `drive_overrides` on `/snapshot/load`, so a restored VM
    /// reopens its drives at the paths inside the snapshot.
    pub const DATA: &str = "/data.img";
    /// A service guest's persistent volume (`service_guest::ServiceVolume`). Writable, and the
    /// only writable drive that outlives a pod: a service guest is therefore never a snapshot
    /// base (a snapshot would freeze one life's view of state the next life changes).
    pub const VOLUME: &str = "/volume.img";
    pub const VSOCK: &str = "/vsock.sock";
    pub const LOG: &str = "/firecracker.log";
    pub const CONFIG: &str = "/config.json";
    pub const SECCOMP: &str = "/seccomp.bpf";
    /// A base snapshot placed for restore. Fixed names like the rest — and here the fixity is
    /// load-bearing rather than tidy, because the vsock path inside a snapshot is fixed too.
    pub const SNAPSHOT_VMSTATE: &str = "/snapshot.vmstate";
    pub const SNAPSHOT_MEM: &str = "/snapshot.mem";
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl JailLayout {
    /// Derive the layout the jailer will create. Pure — no filesystem access —
    /// so the path arithmetic is testable on any host.
    pub fn new(
        chroot_base: &std::path::Path,
        firecracker_path: &std::path::Path,
        pod_id: &str,
    ) -> Self {
        JailLayout {
            jail_root: chroot_base
                .join(jail_exec_name(firecracker_path))
                .join(pod_id)
                .join("root"),
        }
    }

    /// Host path of an in-jail file. `in_jail::*` names are absolute-in-jail, so
    /// the leading slash is stripped before joining — `jail_root.join("/kernel")`
    /// would silently yield `/kernel` on the HOST, which is how a jail escape
    /// gets written by accident.
    pub fn host_path(&self, in_jail_name: &str) -> std::path::PathBuf {
        self.jail_root.join(in_jail_name.trim_start_matches('/'))
    }

    /// Where the jailer records the VMM's pid: `<exec file name>.pid` in the jail root, next to
    /// the copy of the exec file it makes (v1.17.0 `save_exec_file_pid`). Under `--new-pid-ns`
    /// this file is the only place that pid exists (#2571, `vmm_process.rs`).
    pub fn vmm_pid_file(&self, firecracker_path: &std::path::Path) -> std::path::PathBuf {
        self.jail_root
            .join(format!("{}.pid", jail_exec_name(firecracker_path)))
    }
}

// Placement and ownership are one decision per artifact role, made in `jail_placement` (#3152).
pub(crate) use crate::jail_placement::{ArtifactRole, JailResource};

/// Everything that must be inside the jail, derived from the spec.
///
/// Pure — no filesystem access — so the placement policy is testable on any host,
/// which matters because the whole launch path below it is Linux-only and cannot
/// be exercised where this is being developed.
///
/// The config file and the log file are NOT here: they are produced rather than
/// relocated, so `prepare_jail` writes them directly.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn jail_resources(
    image: &HostImage,
    spec: &PodSpec,
    scratch_is_node_provisioned: bool,
) -> Vec<JailResource> {
    let mut resources = vec![
        JailResource {
            host_source: image.kernel_path.clone(),
            role: ArtifactRole::Kernel,
        },
        JailResource {
            host_source: image.rootfs_path().to_path_buf(),
            // The rootfs is the node's shared artifact (#3070/#3071), so it is
            // attached read-only whatever the spec says (`lower_drives`). It used
            // to be hard-link-only under `read_only: false`, which made the guest
            // write through to the artifact every later pod boots (#2784, #3132).
            role: ArtifactRole::Rootfs,
        },
    ];

    // A NODE-PROVISIONED scratch disk is created at its in-jail path already
    // (see `provision_pod_scratch`), so there is nothing to bring inside and a
    // `JailResource` for it would try to hard-link the file onto itself. Only a
    // caller-supplied `scratch_path` names a file that lives elsewhere on the
    // host and has to be placed.
    //
    // An eval cell's caller disks are COPIED into node-owned inodes, never linked (ADR 0013
    // rule 7): the guest boots the bytes `image_identity::verify` checks after placement and
    // nothing else, and its writes return only through the node's export at pod exit. A profile
    // label that does not parse was refused at admission; were one to reach here it gets the
    // eval cell's copies, never the weaker links (B-3).
    use nucleus_spec::isolation_profile::IsolationProfile;
    let (scratch_role, data_role) = match IsolationProfile::of(spec) {
        Ok(IsolationProfile::Standard) => (ArtifactRole::CallerScratch, ArtifactRole::Data),
        Ok(IsolationProfile::EvalCell) | Err(_) => {
            (ArtifactRole::EvalCellScratch, ArtifactRole::EvalCellData)
        }
    };
    if let Some(ref scratch) = image.scratch_path {
        if !scratch_is_node_provisioned {
            resources.push(JailResource {
                host_source: scratch.clone(),
                role: scratch_role,
            });
        }
    }

    if let Some(ref data) = image.data_path {
        resources.push(JailResource {
            host_source: data.clone(),
            role: data_role,
        });
    }

    // A custom seccomp filter is opened by Firecracker AFTER the chroot, so the
    // BPF file has to come inside too. Missing this does not fail open — the VMM
    // cannot find its filter and dies — but it dies opaquely, which is its own
    // kind of bad.
    if let Some(nucleus_spec::SeccompSpec::Custom { filter_path }) = spec.spec.seccomp.as_ref() {
        resources.push(JailResource {
            host_source: filter_path.clone(),
            role: ArtifactRole::SeccompFilter,
        });
    }

    resources
}

/// The per-pod scratch disk that makes `/work` writable (#2789).
///
/// `/work` mounts `/dev/vdb`, which exists only when a scratch drive is
/// attached — and nothing created one, so a `codegen` pod met `EROFS` on its
/// first write. The other route to a writable guest, `read_only: false`, wrote
/// through the shared rootfs artifact; #2784 and #3132 closed it.
///
/// BORN INSIDE THE JAIL. Under the jailer `lower_drives` gives the drive a
/// `path_on_host` of `in_jail::SCRATCH`, resolved after `chroot`, so the file
/// must exist at `jail_root/scratch.ext4`. Creating it there leaves no
/// host-side source to bring in — no hard link, so none of the cross-device
/// failure modes `Placement` exists to reason about. `jail_resources` skips it
/// for that reason.
///
/// FAIL-SAFE. `None`, not an error, when the disk cannot be made (no
/// `mkfs.ext4`, no space): the caller then boots with no scratch drive, exactly
/// today's behaviour. This can add a writable `/work`; it cannot turn a pod
/// that boots into one that does not. The reason is logged, because a silently
/// read-only `/work` is the bug being fixed. The image is sparse, so 4 GiB
/// costs what the guest writes, and it is removed with the jail.
/// Decide what image the pod boots with, and whether its scratch disk is the
/// node's. Unchanged when the spec names a `scratch_path`, when there is no
/// jail to make one in, or when making one failed — the last being the fallback
/// that keeps this unable to break a boot. Here, not at the call site, so the
/// decision is testable without a node.
#[cfg(target_os = "linux")]
pub(crate) fn scratch_for_pod(
    image: &HostImage,
    jail_layout: Option<&JailLayout>,
    uid: u32,
    gid: u32,
) -> (HostImage, bool) {
    let mut effective = image.clone();
    if effective.scratch_path.is_some() {
        return (effective, false);
    }
    let Some(jail) = jail_layout else {
        return (effective, false);
    };
    match provision_pod_scratch(&jail.jail_root, DEFAULT_SCRATCH_BYTES, uid, gid) {
        Some(path) => {
            effective.set_scratch_path(path);
            (effective, true)
        }
        None => (effective, false),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn provision_pod_scratch(
    jail_root: &Path,
    size_bytes: u64,
    uid: u32,
    gid: u32,
) -> Option<std::path::PathBuf> {
    let path = jail_root.join(in_jail::SCRATCH.trim_start_matches('/'));

    match build_scratch_image(jail_root, &path, size_bytes, uid, gid) {
        Ok(()) => Some(path),
        Err(err) => {
            tracing::warn!(
                scratch = %path.display(),
                error = %err,
                "could not provision a scratch disk; /work will be read-only in this pod.                  Install e2fsprogs (mkfs.ext4) on the node host, or give the spec its own                  image.scratch_path."
            );
            // Leave nothing half-made behind for the next boot to trip over.
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn build_scratch_image(
    jail_root: &Path,
    path: &Path,
    size_bytes: u64,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    // `prepare_jail` also does this and the jailer tolerates an existing root;
    // doing it here lets the disk be made BEFORE the config that declares the
    // drive is written, which is what keeps the fallback honest.
    std::fs::create_dir_all(jail_root)
        .map_err(|e| format!("creating {}: {e}", jail_root.display()))?;

    // Born in the jail, never through whatever a previous jail left at this path.
    let disk = crate::jail_placement::BornInJail::create(path)?;
    disk.file()
        .set_len(size_bytes)
        .map_err(|e| format!("sizing {} to {size_bytes} bytes: {e}", path.display()))?;

    let out = std::process::Command::new("mkfs.ext4")
        .args(["-q", "-F", &path.display().to_string()])
        .output()
        .map_err(|e| format!("running mkfs.ext4: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "mkfs.ext4 failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Firecracker runs unprivileged after the jailer's drop, and the guest
    // writes through this disk — a root-owned image would leave `/work`
    // read-only for the very workload it exists to serve. It is this pod's own
    // inode, so it is the jail user's to own.
    disk.give_to_jail(crate::jail_placement::JailUser { uid, gid })
}

/// Build the jail's contents so the jailer has something to chroot into.
///
/// ORDERING. This runs BEFORE the jailer is spawned, which is safe because the
/// jailer's documented behaviour on an existing `<chroot_base>/<exec>/<id>/root`
/// is "nothing is done if the path already exists" — it does not refuse, and it
/// does not clear what is there. It does `chown` the root directory to
/// `<uid>:<gid>`, the directory only.
///
/// OWNERSHIP (#3152). What is placed here is never chowned: a hard link is the
/// installed artifact's own inode, so chowning it gave the artifact every pod
/// boots to the jail user. `jail_placement::place` instead refuses, by name, an
/// artifact the jail user cannot read (or, for a shared one, could modify). Only
/// what is born here for this pod — the config and the log — is given to the
/// jail user, through `BornInJail`.
///
/// The vsock socket is deliberately absent: Firecracker CREATES it at `uds_path`
/// inside the jail, and the host reaches it through `layout.host_path(VSOCK)`.
#[cfg(target_os = "linux")]
#[tracing::instrument(skip_all, fields(boot.stage = "prepare_jail"))]
pub(crate) fn prepare_jail(
    layout: &JailLayout,
    image: &HostImage,
    spec: &PodSpec,
    config_json: &[u8],
    uid: u32,
    gid: u32,
    scratch_is_node_provisioned: bool,
) -> Result<(), String> {
    use crate::jail_placement::{BornInJail, JailUser, place};
    let who = JailUser { uid, gid };

    std::fs::create_dir_all(&layout.jail_root).map_err(|e| {
        format!(
            "cannot create jail root {}: {e}",
            layout.jail_root.display()
        )
    })?;

    for resource in jail_resources(image, spec, scratch_is_node_provisioned) {
        place(&resource, &layout.host_path(resource.in_jail()), who)?;
    }

    // The VM config, written where the jailed Firecracker will read it.
    let mut config = BornInJail::create(&layout.host_path(in_jail::CONFIG))?;
    config.write_all(config_json)?;
    config.give_to_jail(who)?;

    // Firecracker's logger opens this after dropping privileges and won't create it.
    BornInJail::create(&layout.host_path(in_jail::LOG))?.give_to_jail(who)?;

    // The jail root itself must be writable by the dropped uid: Firecracker
    // creates the vsock socket inside it. A directory this function created.
    std::os::unix::fs::chown(&layout.jail_root, Some(uid), Some(gid))
        .map_err(|e| format!("cannot chown jail root to {uid}:{gid}: {e}"))
}

/// The directory the jailer nests pods under: the basename of the Firecracker binary.
///
/// Written once because two callers need it -- `JailLayout::new`, which creates the path, and
/// `reclaim_orphaned_jails`, which removes what is left in it. A second copy of this arithmetic
/// that drifted would leave the reclaim sweeping a directory no jail was ever placed in, and
/// reporting success.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn jail_exec_name(firecracker_path: &std::path::Path) -> String {
    firecracker_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "firecracker".to_string())
}

/// Reclaim every jail left by a PREVIOUS life of this node.
///
/// `cleanup_jail` is the deterministic release and it runs on every teardown path. It cannot run
/// on the one path that matters most for disk: the node being killed. A pod cannot outlive the
/// node -- this module already relies on that, which is why caller tokens are a per-process
/// secret -- so at startup **every** jail under the base belongs to a life that has ended, and
/// the set of orphans is known exactly rather than guessed.
///
/// That exactness is the point, and it is what a periodic sweeper cannot have. A janitor running
/// alongside live pods has to infer death from age, or from a process table it races: on
/// 2026-09-19 the builder had accumulated **18 chroots holding 82 GB**, the oldest two days old,
/// across ten node restarts, while a sweeper written to catch them would have had to guess which
/// of them was the running gate. Here there is nothing to guess. Startup is the moment the
/// answer is free.
///
/// PRECONDITION: the chroot base belongs to this node. It is an operator flag
/// (`--jailer-chroot-base`) and two nodes sharing one would already collide on pod ids and vsock
/// paths; if that ever becomes possible, this must take a lock on the base and hold it for the
/// process lifetime, because it would otherwise delete a live peer's jails.
///
/// Best-effort per entry, like `cleanup_jail`: a jail that cannot be removed is disk leaked, not
/// isolation lost, and refusing to start over it would turn a full disk into an outage.
///
/// "A pod cannot outlive the node" holds only once `jail_reclaim::reclaim_stranded_vms` has run:
/// a node stopped by SIGKILL leaves its VMMs RUNNING (#3204), so main kills them, by their jail's
/// cgroup, before this deletes the directories they were chrooted into.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reclaim_orphaned_jails(
    chroot_base: &std::path::Path,
    firecracker_path: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    let base = chroot_base.join(jail_exec_name(firecracker_path));
    let mut reclaimed = Vec::new();
    let Ok(entries) = std::fs::read_dir(&base) else {
        // No base yet is the normal first-boot case, and says nothing is stranded.
        return reclaimed;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        match std::fs::remove_dir_all(&path) {
            Ok(()) => reclaimed.push(path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(
                path = %path.display(),
                error = %err,
                "could not reclaim a jail stranded by a previous node; leaking disk, not isolation"
            ),
        }
    }
    reclaimed
}

/// Remove a pod's jail directory.
///
/// Best-effort by design, and it takes the pod directory (`<...>/<id>`) rather
/// than the `root` beneath it so a teardown does not leave an empty shell behind.
/// A failure here leaks disk, not isolation, so it is logged rather than fatal —
/// but note what it means for WRITABLE resources: those are hard links, so
/// unlinking them here drops only this jail's reference and the caller's file
/// keeps every byte the guest wrote.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn cleanup_jail(layout: &JailLayout) {
    let pod_dir = layout.jail_root.parent().unwrap_or(&layout.jail_root);
    if let Err(err) = std::fs::remove_dir_all(pod_dir)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %pod_dir.display(),
            error = %err,
            "failed to remove pod jail directory; leaking disk, not isolation"
        );
    }
}

// ---------------------------------------------------------------------------
// Jailer lowering (pure seam — see the module note on why this is not gated)
// ---------------------------------------------------------------------------

/// Build the `jailer` argv that launches Firecracker under cgroups, a chroot and
/// a dropped uid/gid.
///
/// WHY THE JAILER AT ALL. Today Firecracker is spawned directly with
/// `--config-file`, which boots the VM IMMEDIATELY, and `apply_cgroup` then runs
/// against the resulting pid. The guest therefore executes for a window before
/// its cpu/memory limits exist. The jailer closes that by construction: it
/// creates the cgroup, writes its own pid into it, sets up the chroot and mount
/// namespace, drops privileges, and only THEN `exec()`s Firecracker. Cgroups
/// cannot be late if they are established before the VMM exists.
///
/// It also buys three things we do not have: a chroot with `pivot_root` into a
/// fresh mount namespace, an unprivileged VMM process, and — because the jailer
/// copies the exec-file into the jail — no shared memory between Firecracker
/// processes.
///
/// THIS FUNCTION IS THE ARGV ONLY, AND THAT IS DELIBERATE. The cutover is a
/// launch-path change for every pod and cannot be exercised without a Linux host
/// running real Firecracker, which is not available where this was written. The
/// argv is the part that is easy to get subtly wrong and easy to test, so it
/// lands first with its invariants pinned; flipping the spawn to use it is a
/// separate, reviewable change that needs an integration test behind it.
///
/// STILL OWED BY THAT CUTOVER, listed so the remaining work is not a surprise:
/// every path in `FirecrackerConfig` is a HOST absolute path — `kernel_image_path`,
/// each drive's `path_on_host`, the vsock `uds_path` — and under a chroot they
/// must be relative to the jail, with the kernel and rootfs hard-linked or
/// bind-mounted in and the vsock socket created inside. `--netns` also replaces
/// the current `ip netns exec` wrapper, so the netns plumbing moves too.
/// Everything the jailer needs, as one value. A struct rather than eight
/// parameters because the ordering of eight strings is exactly the kind of thing
/// a caller gets wrong silently.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct JailerPlan<'a> {
    /// The Firecracker binary the jailer copies into the jail and execs.
    pub firecracker_path: &'a str,
    /// Pod id — becomes the jail directory and the cgroup leaf.
    pub pod_id: &'a str,
    /// Base under which the jailer builds `<base>/<exec>/<id>/root`.
    pub chroot_base: &'a str,
    /// Unprivileged uid the VMM drops to.
    pub uid: crate::production_confinement::NonRootUid,
    /// Unprivileged gid the VMM drops to.
    pub gid: u32,
    /// Network namespace path, replacing the `ip netns exec` wrapper.
    pub netns: Option<&'a str>,
    /// Limits applied BEFORE exec — the whole reason for the jailer. Node-derived and never
    /// absent: a spec without a `cgroup` used to run with no limit at all (#3130).
    pub cgroup: &'a crate::pod_resources::NodeCgroup,
    /// `--resource-limit` values from node config, applied before exec like the cgroup (#2571).
    pub limits: &'a crate::jailer_limits::JailerLimits,
    /// Config path as seen from INSIDE the jail.
    /// The in-jail config file to boot from, or `None` to leave the VMM idle in its API loop.
    ///
    /// `Some` is the historical path: Firecracker parses the file and boots immediately, which is
    /// why it can never be snapshotted — there is no moment at which to ask it to pause. `None`
    /// means the caller will build the machine over the API socket instead.
    pub config_file_in_jail: Option<&'a str>,
}

/// One call on Firecracker's HTTP API: what to send, where, and with what body.
///
/// Held as data rather than issued directly so the LOWERING is separable from the transport.
/// The mapping from a [`FirecrackerConfig`] to a request sequence is the part that can be wrong
/// in ways nothing notices until a guest misbehaves; the part that opens a Unix socket is not.
/// Keeping them apart means the first can be tested on a machine with no KVM, which is the same
/// discipline this module already applies to `lower_drives` and `seccomp_args`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiRequest {
    /// `PUT` for configuration, `PATCH` for state transitions.
    pub method: &'static str,
    /// The API path, e.g. `/boot-source` or `/drives/rootfs`.
    pub path: String,
    /// The JSON body.
    pub body: String,
}

/// Lower a boot configuration into the ordered API calls that build the same VM.
///
/// This is the API-socket twin of writing the config file. Firecracker accepts either; the file
/// form boots the machine the moment it is parsed, which is exactly why it cannot be snapshotted
/// — `/snapshot/create` needs a VMM that is configured, running, and then PAUSED, and a
/// `--config-file` launch gives no window in which to ask.
///
/// **`InstanceStart` is deliberately not here.** The caller issues it, because the gap between
/// "configured" and "running" is where the seccomp filter is verified: today
/// `verify_seccomp_active_within` races a guest that is already booting, and in API mode the VMM
/// sits idle in its API loop with its filter installed, so the check can happen BEFORE the vCPUs
/// run. Returning the boot action here would hand that window back.
///
/// Order is a property, not an accident, and is asserted in the tests: the logger goes first so
/// that a fault configuring anything after it is written down, and everything the machine is
/// made of precedes the action that would run it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn config_to_requests(cfg: &FirecrackerConfig) -> Vec<ApiRequest> {
    // Every sub-struct here is the API's own body shape — that correspondence is why this
    // function is a re-serialization rather than a translation.
    fn put(path: impl Into<String>, body: &impl Serialize) -> ApiRequest {
        ApiRequest {
            method: "PUT",
            path: path.into(),
            body: serde_json::to_string(body).expect("config sub-structs serialize"),
        }
    }

    let mut out = Vec::new();
    if let Some(logger) = &cfg.logger {
        out.push(put("/logger", logger));
    }
    out.push(put("/boot-source", &cfg.boot_source));
    for drive in &cfg.drives {
        out.push(put(format!("/drives/{}", drive.drive_id), drive));
    }
    out.push(put("/machine-config", &cfg.machine_config));
    for nic in &cfg.network_interfaces {
        out.push(put(format!("/network-interfaces/{}", nic.iface_id), nic));
    }
    if let Some(vsock) = &cfg.vsock {
        out.push(put("/vsock", vsock));
    }
    out
}

/// The action that starts the vCPUs, issued only after the sandbox has been verified.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn instance_start_request() -> ApiRequest {
    ApiRequest {
        method: "PUT",
        path: "/actions".into(),
        body: r#"{"action_type":"InstanceStart"}"#.into(),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn jailer_args(plan: &JailerPlan<'_>) -> Vec<String> {
    let JailerPlan {
        firecracker_path,
        pod_id,
        chroot_base,
        uid,
        gid,
        netns,
        cgroup,
        limits,
        config_file_in_jail,
    } = *plan;
    let mut args: Vec<String> = vec![
        "--id".to_string(),
        pod_id.to_string(),
        "--exec-file".to_string(),
        firecracker_path.to_string(),
        "--chroot-base-dir".to_string(),
        chroot_base.to_string(),
        "--uid".to_string(),
        uid.to_string(),
        "--gid".to_string(),
        gid.to_string(),
    ];

    if let Some(ns) = netns {
        args.push("--netns".to_string());
        args.push(ns.to_string());
    }

    // THE JAILER DEFAULTS TO CGROUP V1, AND MODERN LINUX IS V2-ONLY. Driving the real jailer
    // (v1.16.1) against a `cgroup2fs` host without `--cgroup-version 2` refused outright with
    // `CgroupHierarchyMissing("No hierarchy found for this cgroup version.")`. Every pod now
    // carries the node's limits (#3130), so the version is always declared.
    args.push("--cgroup-version".to_string());
    args.push(cgroup.version().as_arg().to_string());

    // Each setting becomes a `--cgroup file=value`, which the jailer applies
    // BEFORE exec. This is the whole point: the limit exists before the guest.
    for setting in cgroup.settings() {
        args.push("--cgroup".to_string());
        args.push(format!("{}={}", setting.file, setting.value));
    }

    // `setrlimit` before clone and exec, from node config (`jailer_limits.rs`).
    for limit in limits.resource_limits() {
        args.push("--resource-limit".to_string());
        args.push(limit);
    }

    // The VMM becomes pid 1 of its own pid namespace, so it cannot see or signal any host process
    // (#2571). The jailer then exits after recording the VMM's pid in the jail, so the process
    // the node spawned is NOT the VMM: `vmm_process::Launch::Jailed` takes the pid from that file.
    args.push("--new-pid-ns".to_string());

    // Everything after the separator is Firecracker's own argv.
    args.push("--".to_string());
    // Nothing after the separator in API mode: an argv that names a config file is an argv that
    // boots, and the point of API mode is to be configured while still stopped.
    if let Some(cfg) = config_file_in_jail {
        args.push("--config-file".to_string());
        args.push(cfg.to_string());
    }
    args
}

// ---------------------------------------------------------------------------
// FirecrackerConfig construction
// ---------------------------------------------------------------------------

/// Force `pci=off` onto a guest kernel command line.
///
/// # Why this is a floor rather than a default
///
/// `pci=off` used to live only in the `default_args` literal, which is
/// **discarded wholesale** when a `PodSpec` supplies `image.boot_args`. So any
/// spec with a custom command line silently lost it, while `ipv6.disable=1`
/// three lines below was correctly enforced by appending. The right idiom was
/// already in the file, applied to one hardening flag and not the other.
///
/// It matters because nucleus's PCI posture is the guest half of its defence
/// against the virtio-PCI transport (CVE-2026-5747, escape-class). The host half
/// is that nucleus never passes `--enable-pci`, which
/// `jailer_argv_never_enables_the_pci_transport` pins. Neither half should be
/// reachable from spec input.
///
/// A spec-supplied `pci=` used to be **stripped** here because `from_spec` had
/// no error channel. Since #3124 it is **refused at admission**
/// (`nucleus_spec::boot_args`): the node builds the whole line, so this strip
/// is a closure over the node's own assembly and never edits spec input.
/// Ungated although its only caller is Linux-only, so the logic is compiled and
/// unit-tested on a macOS dev host rather than only in CI.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn enforce_pci_off(args: &str) -> String {
    let mut out: Vec<&str> = args
        .split_whitespace()
        .filter(|tok| !tok.starts_with("pci="))
        .collect();
    out.push("pci=off");
    out.join(" ")
}

#[cfg(target_os = "linux")]
impl FirecrackerConfig {
    /// A device-less configuration, for tests exercising the parts of the restore path that read
    /// a config rather than a machine. Deliberately minimal: anything a restore actually needs
    /// comes out of the SNAPSHOT, which is the property under test.
    #[cfg(test)]
    pub(crate) fn without_devices() -> Self {
        Self {
            boot_source: BootSource {
                kernel_image_path: String::new(),
                boot_args: None,
            },
            drives: Vec::new(),
            machine_config: MachineConfig {
                vcpu_count: 1,
                mem_size_mib: 256,
                smt: false,
                huge_pages: None,
            },
            network_interfaces: Vec::new(),
            vsock: None,
            logger: None,
        }
    }

    /// The `(iface_id, host_dev_name)` pairs this pod's network interfaces use.
    ///
    /// For `network_overrides` on snapshot restore: the base was frozen holding another pod's tap,
    /// and this is the only thing `/snapshot/load` lets a caller change.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn interface_names(&self) -> Vec<(String, String)> {
        self.network_interfaces
            .iter()
            .map(|n| (n.iface_id.clone(), n.host_dev_name.clone()))
            .collect()
    }

    /// The furthest file offset this VMM must be able to write, for the jailer's `fsize` limit
    /// (`jailer_limits.rs`). That is the larger of its biggest writable drive in the jail and its
    /// memory size, which is the size of a snapshot's memory file. Read-only drives are not
    /// counted: the limit restricts writes, not reads.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn vmm_write_extent(&self, jail: &JailLayout) -> std::io::Result<u64> {
        let memory = u64::try_from(self.machine_config.mem_size_mib)
            .map_err(std::io::Error::other)?
            .saturating_mul(1024 * 1024);
        self.drives
            .iter()
            .filter(|d| !d.is_read_only)
            .map(|d| std::fs::metadata(jail.host_path(&d.path_on_host)).map(|m| m.len()))
            .try_fold(memory, |widest, len| len.map(|len| widest.max(len)))
    }

    /// What a snapshot of this machine would have to name, read off the config that booted it.
    ///
    /// Here rather than in `main.rs` for two reasons: the fields are private to this module, and
    /// `main.rs` sits on its line ceiling — so the assembly belongs on the side of the seam that
    /// can afford it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn snapshot_inputs(
        &self,
        vmm_version: nucleus_spec::vmm_version::VmmVersion,
    ) -> crate::snapshot_store::SnapshotInputs {
        crate::snapshot_store::SnapshotInputs {
            boot_args: self.boot_source.boot_args.clone().unwrap_or_default(),
            // Rendered here rather than by the caller: `main.rs` should hand over the version it
            // observed, not a formatting of it.
            vmm_version: vmm_version.to_string(),
            // The API takes these as unsigned; they are `i64` here only because that is what the
            // config file wants. `max(0)` covers the low end and `try_from` the high end: `as`
            // truncates rather than saturates, so a value above `u32::MAX` would arrive as a
            // small plausible one — an absurd memory size silently becoming a bootable one is
            // the failure this path least wants to hand a VMM.
            vcpu_count: u32::try_from(self.machine_config.vcpu_count.max(0)).unwrap_or(u32::MAX),
            mem_size_mib: u32::try_from(self.machine_config.mem_size_mib.max(0))
                .unwrap_or(u32::MAX),
            smt: self.machine_config.smt,
            // A scratch drive is the writable, non-root one. `is_read_only` is the property that
            // matters, not the drive's name, because a name is a convention and this is not.
            scratch_path: self.drives.iter().find_map(|d| {
                (!d.is_root_device && !d.is_read_only)
                    .then(|| std::path::PathBuf::from(&d.path_on_host))
            }),
        }
    }

    pub(crate) fn requiring_host_spec(mut self, required: bool) -> Self {
        if required {
            let args = self.boot_source.boot_args.get_or_insert_with(String::new);
            args.push(' ');
            args.push_str(nucleus_spec::guest_layout::HOST_SPEC_REQUIRED_ARG);
        }
        self
    }

    /// Carry the operator's Landlock waiver to the guest (#2696 P3c). The
    /// guest refuses its workload on a kernel without Landlock unless this
    /// token is on the command line. Not a secret, and not per-pod material:
    /// it is the node's configuration, the same for every pod.
    pub(crate) fn waiving_workload_landlock(mut self, waiver: nucleus::LandlockWaiver) -> Self {
        match waiver {
            nucleus::LandlockWaiver::Explicit => {
                let args = self.boot_source.boot_args.get_or_insert_with(String::new);
                args.push(' ');
                args.push_str(nucleus_spec::guest_layout::WORKLOAD_LANDLOCK_WAIVED_ARG);
            }
            nucleus::LandlockWaiver::Absent => {}
        }
        self
    }

    /// Confirm to the guest that nothing in this VM can fetch bytes from outside the session
    /// except through a path the tool-proxy labels (#3493).
    ///
    /// The NIC half is read off the configuration the VMM is about to be given, after
    /// lowering, not off the spec: a spec with no network section that still lowered to a NIC
    /// is never confirmed. The other two halves only ever WITHHOLD the confirmation:
    ///
    /// * a pod that may get an egress proxy (`egress_proxy::may_attach`), whose replies the
    ///   tool-proxy does not observe;
    /// * a pod with credentialed upstreams. Their replies cross vsock through the broker, and
    ///   `egress::credentialed_egress` observes them as `NodeKind::ModelPlan`, which is not
    ///   adversarial, so today the only adversarial label on a model reply a workload script
    ///   fetched is the one the egress classifier gives the script's `run` output.
    ///
    /// When confirmed, the line carries `guest_layout::WORKLOAD_NETWORK_ISOLATED_ARG` and
    /// guest-init hands the tool-proxy `--workload-network-isolated`. The guest cannot add a
    /// device the VMM was not configured with, and a snapshot base taken with the token is
    /// named apart from one without it (`snapshot_store::Derivation::network_isolated`).
    pub(crate) fn confirming_network_isolation(
        mut self,
        spec: &PodSpec,
        egress_proxy: &crate::egress_proxy::ProxyConfig,
    ) -> Self {
        if network_isolation_confirmed(
            &self.network_interfaces,
            crate::egress_proxy::may_attach(spec, egress_proxy),
            !spec.spec.credentialed_egress.is_empty(),
        ) {
            let args = self.boot_source.boot_args.get_or_insert_with(String::new);
            args.push(' ');
            args.push_str(nucleus_spec::guest_layout::WORKLOAD_NETWORK_ISOLATED_ARG);
        }
        self
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the launch plan takes the independently resolved host and pod inputs"
    )]
    pub(crate) fn from_spec(
        spec: &PodSpec,
        log_path: &Path,
        vsock_path: &Path,
        image: &HostImage,
        net_plan: Option<&net::NetPlan>,
        approval_pubkeys: &str,
        workload_api_port: Option<u32>,
        // The pod's audit sink as admission resolved it (`spec_posture::admit`).
        audit_sink: Option<&crate::audit_sink::AuditTarget>,
        // When jailed, every path emitted below is IN-JAIL, not host.
        jail: Option<&JailLayout>,
    ) -> Self {
        // The size `spec_posture::admit` held to the node's ceilings, defaults applied in one place.
        let size = crate::pod_resources::PodSize::of(spec);
        let vcpu_count = i64::from(size.vcpus());
        let mem_size_mib = i64::try_from(size.memory_mib()).unwrap_or(i64::MAX);
        let huge_pages = size.huge_pages();
        // The node owns the command line (#3124), and this is its one builder: the node's base,
        // then the tokens the spec was admitted to add, then the node's own keys, then the audit
        // sink as rendered by the parser admission ran (#3120). The spec's tokens come from
        // `HostImage::spec_boot_args`, which admission parsed against the allowlist, and never
        // from the raw `image.boot_args` string. So no branch here asks what the spec wrote, and
        // no spec token can stand in for `init=`, `nucleus.net=` or `ipv6.disable=`, or precede
        // a `nucleus.*` key the guest reads first-match.
        let mut base = vec![
            "console=ttyS0".to_string(),
            "reboot=k".to_string(),
            "panic=1".to_string(),
            format!("init={INIT}"),
        ];
        let admitted = image.spec_boot_args().tokens();
        base.extend(admitted.iter().map(ToString::to_string));
        base.extend(net_plan.map(net::NetPlan::kernel_arg));
        base.push("ipv6.disable=1".to_string());
        // A spec can no longer supply `pci=`, so this strips nothing. It stays as the
        // Lean-modelled closure (`GuestDeviceSurfaceProofs`): every line the node builds ends in
        // exactly one `pci=off`. See `enforce_pci_off`.
        let mut line = enforce_pci_off(&base.join(" "));
        let mut push = |token: &str| {
            line.push(' ');
            line.push_str(token);
        };

        // OS assumption: KB-VSOCK-PEER-CID; docs/assumptions/kernel-behaviour.md.
        // `nucleus.auth_secret` is NO LONGER EMITTED.
        //
        // The kernel command line is world-readable inside the guest
        // (`/proc/cmdline`), so every process there — including the agent the
        // sandbox exists to contain — could read the HMAC key and sign requests
        // as the host. That is a trust boundary drawn inside a single trust
        // domain, and it cannot hold.
        //
        // It is not relocated, it is deleted: the tool-proxy is bound to a vsock
        // listener that accepts only `VMADDR_CID_HOST`, and the guest kernel
        // sets that CID. Origin is now established by something no guest process
        // can forge. Firecracker pods always have vsock (`spawn_firecracker_pod`
        // requires `spec.vsock`), so the HMAC tier is unreachable on this path.
        //
        // `nucleus.approval_secret` is NO LONGER EMITTED either.
        //
        // It was the last real secret on this command line: an HMAC key is
        // symmetric, so the guest's VERIFICATION key was also a signing key,
        // and any workload that read `/proc/cmdline` could forge approvals
        // for its own operations — an authority bypass, not just a leak.
        //
        // What rides here instead is `nucleus.approval_pubkeys`: the Ed25519
        // PUBLIC half of the node's approval signing key. The guest verifies
        // an approver's signature (drand-anchored, `verify_strict`) and can do
        // nothing else with the key — reading it grants no forging power, so
        // it is safe on a world-readable channel, and it is per-node config,
        // so it does not block a snapshot base (see `SHARED_CONFIG_KEYS`).
        push(&format!("nucleus.approval_pubkeys={approval_pubkeys}"));

        // Inject workload API port if identity management is enabled
        if let Some(port) = workload_api_port {
            push(&format!("nucleus.workload_api_port={port}"));
        }

        // Render only the target resolved against the operator's configured sinks.
        if let Some(target) = audit_sink {
            for token in crate::audit_sink::audit_sink_boot_args(target) {
                push(&token);
            }
            // The AWS credentials are NO LONGER EMITTED here.
            //
            // They were forwarded as `nucleus.aws_access_key_id` /
            // `_secret_access_key` / `_session_token`, which put long-lived
            // cloud credentials on the world-readable `/proc/cmdline` — the C1
            // exposure, and the sharpest instance of it: these keys write the
            // audit trail, so the workload they were readable by could erase
            // its own record. They now ride the workload API
            // (`FETCH_AUDIT_CREDENTIALS`, served once, before any workload
            // exists) — see `handle_fetch_audit_credentials`. Only the REGION
            // stays: it is per-fleet configuration, not a secret, and the
            // snapshot guard classifies it as shared.
            if let Ok(region) = std::env::var("AWS_DEFAULT_REGION") {
                push(&format!("nucleus.aws_default_region={region}"));
            }
        }

        // NO per-pod material is written to the kernel command line.
        //
        // The Tier-3 `nucleus.sandbox_token` fallback and the identity-less
        // task-token copy (`nucleus.task_token_hex` and siblings) have both been
        // RETIRED (2026-08-08). This
        // is the deletion that lets C1's `Cmdline` channel theorem be proved
        // GREEN over EVERY pod rather than only identity-bearing ones, and it
        // is a deletion rather than a relocation because the fallback was
        // already dead on every rootfs nucleus ships:
        //
        //   * The Tier-3 token is verified with the tool-proxy's auth secret
        //     (`try_orchestrator_token`). The guest gets that secret only from
        //     `nucleus.auth_secret` (DELETED from the cmdline in Phase 1) or
        //     `/etc/nucleus/auth.secret` (written ONLY under
        //     `build-rootfs.sh --legacy-secrets`, which no build path — CI
        //     boot, release, quickstart, Makefile — passes). So on a shipped
        //     rootfs the guest's auth secret is empty, while the NODE signs the
        //     token with its required-non-empty `proxy_auth_secret`. The HMAC
        //     never matches: the token could not be verified, so it proved
        //     nothing and only sat on the world-readable cmdline as a Secret.
        //
        // An identity-BEARING pod reaches Tier 1/2 from its SVID and fetches
        // its task token over the workload API (`FETCH_TASK_TOKEN`), so it is
        // fully served without either cmdline value. An identity-LESS
        // Firecracker pod has no Tier 1/2 SVID and, now, no Tier 3 either — it
        // fails closed with `SandboxProofError::NakedProcess`, which on a
        // shipped rootfs is the outcome it already had. Retiring the dead
        // fallback makes that failure honest instead of routing it through an
        // unverifiable secret on `/proc/cmdline`.
        //
        // If a Tier-3 fallback is ever wanted again, its verification key must
        // arrive over a channel that is not the cmdline (the workload API is
        // the established shape) — not by re-baking a fleet-shared secret.

        // Pure lowering seams (property-tested in `mod tests`): the money/boot
        // path uses the exact same functions the invariant tests assert over.
        // Under the jailer every path below is resolved AFTER chroot, so it must
        // be the in-jail name; unjailed it stays the host path it always was.
        let jailed = jail.is_some();
        let vsock_for_config = if jailed {
            in_jail::VSOCK.to_string()
        } else {
            vsock_path.display().to_string()
        };
        let vsock = lower_vsock(spec, &vsock_for_config);
        let network_interfaces = lower_network_interfaces(net_plan);

        Self {
            boot_source: BootSource {
                kernel_image_path: if jailed {
                    in_jail::KERNEL.to_string()
                } else {
                    image.kernel_path.display().to_string()
                },
                boot_args: Some(line),
            },
            drives: lower_drives(image, jailed),
            machine_config: MachineConfig {
                vcpu_count,
                mem_size_mib,
                smt: false,
                huge_pages: huge_pages.map(nucleus_spec::HugePages::as_firecracker),
            },
            network_interfaces,
            vsock,
            logger: Some(LoggerConfig {
                log_path: if jailed {
                    in_jail::LOG.to_string()
                } else {
                    log_path.display().to_string()
                },
                level: "Info".to_string(),
                show_level: true,
                show_log_origin: false,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure lowering seams
// ---------------------------------------------------------------------------
//
// These functions are the policy -> VM-config lowering. They are deliberately
// pure and platform-independent (no `Command`, no filesystem, no Firecracker)
// so that the security-critical isolation invariants can be property-tested in
// isolation. `from_spec` / `apply_seccomp_flags` delegate to them, so the
// proven invariants hold on the real boot path — not just in the tests.

/// ISOLATION INVARIANT (1) — read-only rootfs.
///
/// The rootfs drive is ALWAYS `is_read_only = true`, and `image.read_only` is
/// not read here (#3132): the rootfs is the node's shared artifact, so there is
/// no spec under which a pod may write it. `spec_posture::admit` refuses
/// `read_only: false` by name; this is what holds if a spec reaches the lowering
/// without passing it. The scratch drive is the writable one, never root.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// ISOLATION INVARIANT: under the jailer, `path_on_host` is a path in the JAIL.
/// Firecracker resolves it after `chroot`, so a host path here would simply not
/// exist for it — and the kernel/rootfs are hard-linked in under these names.
fn lower_drives(image: &HostImage, jailed: bool) -> Vec<DriveConfig> {
    let mut drives = vec![DriveConfig {
        drive_id: "rootfs".to_string(),
        path_on_host: if jailed {
            in_jail::ROOTFS.to_string()
        } else {
            image.rootfs_path().display().to_string()
        },
        is_root_device: true,
        is_read_only: true,
    }];

    if let Some(ref scratch) = image.scratch_path {
        drives.push(DriveConfig {
            drive_id: "scratch".to_string(),
            path_on_host: if jailed {
                in_jail::SCRATCH.to_string()
            } else {
                scratch.display().to_string()
            },
            is_root_device: false,
            is_read_only: false,
        });
    }

    if let Some(ref data) = image.data_path {
        drives.push(DriveConfig {
            drive_id: "data".to_string(),
            path_on_host: if jailed {
                in_jail::DATA.to_string()
            } else {
                data.display().to_string()
            },
            is_root_device: false,
            // The property the whole design rests on, and it is unconditional: there is no spec
            // field that can make this writable. A guest that could write here would corrupt an
            // image other pods are reading, and would make the pod unsnapshottable into the
            // bargain — `snapshot_inputs` counts any writable non-root drive as scratch.
            is_read_only: true,
        });
    }

    drives
}

/// ISOLATION INVARIANT (2) — distinct guest CIDs never collapse.
///
/// `guest_cid` is copied verbatim from the spec, so lowering is injective on the
/// CID: two specs with distinct CIDs always lower to configs with distinct
/// CIDs. A lowering bug that hard-coded, truncated, or otherwise collided CIDs
/// would break the `lowering_preserves_distinct_cids` proptest.
///
/// TODO(vkvm): there is NO host-side CID allocator in nucleus-node today —
/// `VsockSpec.guest_cid` is supplied by the caller (the `--vsock-cid` CLI arg in
/// nucleus-cli). Cross-pod uniqueness must therefore be guaranteed by the
/// caller/scheduler. This lowering only guarantees it never *introduces* a
/// collision; allocating provably-unique CIDs host-side is tracked for the
/// verified-KVM work.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lower_vsock(spec: &PodSpec, uds_path: &str) -> Option<VsockConfig> {
    spec.spec.vsock.as_ref().map(|vsock| VsockConfig {
        guest_cid: vsock.guest_cid,
        uds_path: uds_path.to_string(),
    })
}

/// ISOLATION INVARIANT (3) — no host NIC into the guest unless networking is
/// explicitly provisioned.
///
/// When `net_plan` is `None` (no network policy / network denied) the lowered
/// config exposes ZERO network interfaces, so the guest has no tap device and
/// therefore no host bridge/route reachable from inside the VM. When a plan is
/// present, exactly one `eth0` tap is attached, bound to the plan's host tap
/// device. (Network-namespace creation + default-deny is a separate
/// orchestration concern enforced by `net::NetnsPlan`; see net.rs.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lower_network_interfaces(net_plan: Option<&net::NetPlan>) -> Vec<NetworkInterface> {
    match net_plan {
        Some(plan) => vec![NetworkInterface {
            iface_id: "eth0".to_string(),
            host_dev_name: plan.tap_name.clone(),
            guest_mac: plan.guest_mac.clone(),
        }],
        None => Vec::new(),
    }
}

/// ISOLATION INVARIANT (5) — a writable drive that outlives the pod exists only for a service
/// guest, and it brings no network interface with it.
///
/// `from_spec` never emits this drive: the only argument that produces one is a
/// [`crate::pod_launch::service_guest::ServiceVolume`], which only the operator's service registry
/// constructs (`ServicePlan`). So an ordinary pod's drives are exactly what `lower_drives` gives,
/// and a service guest's are those plus this one. Writable and non-root, like scratch; unlike
/// scratch, its host file is not deleted when the pod ends.
// Stage 1: reached only from tests until the launch path attaches service volumes.
#[cfg_attr(not(test), allow(dead_code))]
fn lower_service_volume(
    volume: &crate::pod_launch::service_guest::ServiceVolume,
    jailed: bool,
) -> DriveConfig {
    DriveConfig {
        drive_id: "volume".to_string(),
        path_on_host: if jailed {
            in_jail::VOLUME.to_string()
        } else {
            volume.host_path().display().to_string()
        },
        is_root_device: false,
        is_read_only: false,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
impl FirecrackerConfig {
    /// Attach a service guest's persistent volume. Touches the drives only: the network
    /// interfaces stay what `from_spec` lowered, which for a service guest is none (the
    /// registry refuses a service spec with a network policy).
    pub(crate) fn with_service_volume(
        mut self,
        volume: &crate::pod_launch::service_guest::ServiceVolume,
        jailed: bool,
    ) -> Self {
        self.drives.push(lower_service_volume(volume, jailed));
        self
    }

    /// Whether this machine carries a service volume. A snapshot of it must be refused (stage 2
    /// wires the refusal into the snapshot path; `snapshot_inputs` would otherwise read the
    /// volume as scratch).
    pub(crate) fn has_service_volume(&self) -> bool {
        self.drives.iter().any(|d| d.drive_id == "volume")
    }

    /// How many network interfaces this machine is configured with.
    pub(crate) fn nic_count(&self) -> usize {
        self.network_interfaces.len()
    }
}

/// Whether the node may confirm a VM network-isolated (#3493): it was configured with no
/// network interface, so the guest has loopback and nothing else; no egress proxy may be
/// attached to it; and it has no credentialed upstream, whose replies are not labelled
/// adversarial. Vsock remains, and the workload cannot open it (the workload syscall filter
/// refuses `AF_VSOCK`); what crosses it then is tool calls the tool-proxy labels itself.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn network_isolation_confirmed(
    nics: &[NetworkInterface],
    egress_proxy_may_attach: bool,
    credentialed_upstreams: bool,
) -> bool {
    nics.is_empty() && !egress_proxy_may_attach && !credentialed_upstreams
}

/// ISOLATION INVARIANT (4) — seccomp is only ever disabled on explicit request.
///
/// Pure derivation of the seccomp CLI flags Firecracker is launched with:
/// * `Default` / absent  -> no flag (Firecracker's built-in filter stays active)
/// * `Disabled`          -> `--no-seccomp` (the ONLY way to turn the filter off)
/// * `Custom { path }`   -> `--seccomp-filter <path>`
///
/// A lowering bug that emitted `--no-seccomp` for any policy other than
/// `Disabled` would silently strip the sandbox and is caught by the
/// `seccomp_never_silently_disabled` proptest.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn seccomp_args(spec: &PodSpec, jailed: bool) -> Vec<std::ffi::OsString> {
    use std::ffi::OsString;
    match spec.spec.seccomp.as_ref() {
        None | Some(nucleus_spec::SeccompSpec::Default) => Vec::new(),
        Some(nucleus_spec::SeccompSpec::Disabled) => vec![OsString::from("--no-seccomp")],
        Some(nucleus_spec::SeccompSpec::Custom { filter_path }) => vec![
            OsString::from("--seccomp-filter"),
            // Under the jailer Firecracker opens this after `chroot`, so the host
            // path would simply not resolve. `jail_resources` puts the BPF file at
            // this name inside the jail.
            if jailed {
                OsString::from(in_jail::SECCOMP)
            } else {
                filter_path.clone().into_os_string()
            },
        ],
    }
}

/// OS assumption: KB-PROCFS-STATUS (docs/assumptions/kernel-behaviour.md).
///
/// Verify that seccomp is active on a Firecracker process by reading /proc/{pid}/status.
/// Returns Ok(()) if seccomp mode is 2 (SECCOMP_MODE_FILTER).
#[cfg(target_os = "linux")]
pub(crate) fn verify_seccomp_active(pid: u32) -> Result<(), String> {
    let status_path = format!("/proc/{}/status", pid);
    let status = std::fs::read_to_string(&status_path)
        .map_err(|e| format!("cannot read {}: {}", status_path, e))?;
    let seccomp_line = status
        .lines()
        .find(|l| l.starts_with("Seccomp:"))
        .ok_or_else(|| format!("no Seccomp field in {}", status_path))?;
    let mode: u8 = seccomp_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if mode < 2 {
        return Err(format!("seccomp mode {} (expected 2 = filter)", mode));
    }
    Ok(())
}

// FAIL-CLOSED, corrected 2026-07-26. This returned `Ok(())` — "seccomp is
// Linux-only; skip verification on other platforms" — which made a VERIFIER
// report success on a platform where it cannot verify anything.
//
// That silently defeated its own caller. main.rs kills the process and aborts
// the launch when seccomp cannot be confirmed, and its comment says so
// explicitly: "The previous behavior only logged a warning and continued
// (fail-open)." The cfg stub reintroduced precisely that, for any non-Linux
// build, one layer down.
//
// THE RULE, worth stating because it generalises: an ENFORCER may refuse when it
// cannot act, but a VERIFIER may never SUCCEED when it cannot check. "I was
// unable to look" and "I looked and it was fine" are different answers, and only
// one of them is safe to return from a function whose caller kills a process on
// Err.
#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub(crate) fn verify_seccomp_active(_pid: u32) -> Result<(), String> {
    Err("seccomp verification requires Linux; cannot confirm a filter is active".to_string())
}

/// Wait, bounded, for the filter to become active — then fail closed.
///
/// WHY A POLL AND NOT A SINGLE READ. `verify_seccomp_active` is a snapshot, and a
/// freshly spawned pid has not installed its filter yet: Firecracker applies its
/// own BPF during startup, after `exec`. Reading `/proc/<pid>/status` immediately
/// therefore observes mode 0 and, under a fail-closed caller, aborts a launch that
/// was about to be perfectly confined.
///
/// The jailer makes this decisive rather than merely likely. Under `--new-pid-ns` the pid
/// is the jailer's clone, read from the jail's pid file (`vmm_process.rs`). The clone drops
/// privileges and only then `exec()`s, and it reports mode 0 until then. A single read
/// against a jailed launch is close to guaranteed to see 0, which would mean no pod ever
/// starts.
///
/// FAIL-CLOSED IS PRESERVED, and that is the point of the bound: this returns Err
/// if the deadline passes without mode >= 2. Waiting longer is not the same as
/// deciding it is fine — see the rule in `check-failclosed-verifiers.sh`. A
/// verifier may never SUCCEED when it cannot check; it may take a moment to look.
#[cfg(target_os = "linux")]
#[tracing::instrument(skip_all, fields(boot.stage = "seccomp.wait"))]
pub(crate) async fn verify_seccomp_active_within(
    pid: crate::vmm_process::VmmPid,
    timeout: std::time::Duration,
) -> Result<(), String> {
    const POLL: std::time::Duration = std::time::Duration::from_millis(20);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match verify_seccomp_active(pid.get()) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if std::time::Instant::now() >= deadline {
                    return Err(format!(
                        "{err} (waited {}ms for the filter to become active)",
                        timeout.as_millis()
                    ));
                }
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_seccomp_flags(
    command: &mut Command,
    spec: &PodSpec,
    jailed: bool,
) -> Result<(), ApiError> {
    // Delegate to the pure `seccomp_args` seam so the launched command carries
    // exactly the flags the invariant tests assert over.
    for arg in seccomp_args(spec, jailed) {
        command.arg(arg);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy -> VM-config lowering: isolation-invariant property tests
// ---------------------------------------------------------------------------
//
// These guard the security-critical lowering. Each test is written to FAIL if
// the invariant it protects is broken (RO->RW flip, colliding CIDs, a host NIC
// leaking into a network-denied guest, or seccomp silently disabled). The
// lowering seams are pure + platform-independent, so these run on every host.
#[cfg(test)]
#[path = "firecracker_config_tests.rs"]
mod tests;
