//! How a spawned child is confined — the ONE decider and the ONE mechanism
//! (ADR 0007 G-1).
//!
//! Every child the runtime starts goes through [`ChildConfinement`]: the
//! [`Executor`](crate::Executor)'s `/v1/run`-style spawns, and the tool-proxy's
//! pod workload. Before this module there were two hardening hooks — this
//! crate's host-only `HostSandbox` and a private copy in the tool-proxy's
//! `workload.rs` — and they disagreed about the case that mattered: under
//! [`ContainmentMode::MicroVM`] the Executor applied *nothing*, so inside a
//! Firecracker guest, where the tool-proxy is PID 1 and root, every permitted
//! command ran as guest root and could read `/proc/1/environ` (the broker
//! secret, the mediation signing key, the audit credentials) — while the
//! workload beside it had been dropped to an unprivileged uid since FM-5.
//!
//! # Shape (ADR 0007 B, C, D)
//!
//! * [`ChildConfinement`] has a private field and two constructors:
//!   [`ChildConfinement::for_containment`] (the Executor's) and
//!   [`ChildConfinement::workload`] (the tool-proxy workload's). There is no
//!   `Default` (B-1).
//! * Both are exhaustive `match`es on [`ContainmentMode`] with no `_` arm
//!   (B-3, E): `Unconfigured` is refused, and a mode added later does not
//!   compile until somebody says how its children are confined.
//! * The Executor holds no `Option<hook>` it could leave empty: every spawn
//!   site asks `for_containment` and hands the result's [`apply`] to the
//!   sealed spawn home, so a MicroVM spawn without the uid drop has no line of
//!   code that could express it.
//!
//! # Separation is enforced or refused, never assumed (#3120)
//!
//! "This child must not share the runtime's uid" is decided in one private
//! function, `separate`, and it has exactly two outcomes: a uid drop, or a
//! named refusal ([`NucleusError::ChildSeparationUnavailable`],
//! [`NucleusError::ChildSharesRuntimeUid`]). Before #3120 it had a third: a
//! runtime that could not drop (anything but root) quietly ran the child at
//! its own uid with inherited fds closed. The tool-proxy's admission refused a
//! same-uid workload and then the spawn produced one, because the check and
//! the effect were two decisions. The admission now IS this decision: the
//! plan carries the `ChildConfinement` it was admitted with, and the spawn
//! applies that value.
//!
//! The one posture that runs a child at the runtime's uid is the bare host
//! tier, [`ContainmentMode::Unsandboxed`] — an explicit, audited opt-in whose
//! own documentation says the child is a normal host process. A non-root
//! runtime cannot reach that posture by failing to drop; it reaches it only by
//! having declared `Unsandboxed`.
//!
//! # Owner decisions (2026-10-02, #3129)
//!
//! 1. **Every bare execution traces to an explicit opt-in.** Declaring
//!    `Unsandboxed` is not enough for any child -- a `/v1/run` child or a pod
//!    *workload* -- to run at a non-root runtime's uid: the operator must also
//!    pass [`UnsandboxedOptIn::Explicit`] (the tool-proxy's `--unsandboxed`,
//!    which `nucleus run --local`, `nucleus shell` and a node's deliberately
//!    unsandboxed local driver pass). Without it the spawn or admission is
//!    refused with [`NucleusError::UnsandboxedNotOptedIn`]. Both kinds of child
//!    reach that answer through one private rule, `bare`. A log line and a
//!    banner are what the opt-in buys, not a substitute for it.
//! 2. **A root runtime's children are never root.** Whenever the runtime is
//!    root, every child drops to [`DEFAULT_CHILD_UID`] — in every mode,
//!    `HostHardened` and `Unsandboxed` included. `Unsandboxed` then means no
//!    namespace or seccomp confinement, but not root.
//! 3. **An explicit `workload.uid` the runtime cannot honour is refused** by
//!    name, never replaced by the runtime's uid.
//!
//! # What the child gets
//!
//! | Mode | runtime root | runtime not root | syscall filter |
//! |---|---|---|---|
//! | `Unconfigured` | refused | refused | — |
//! | `Unsandboxed`, `/v1/run` child, opted in | drop to 65534 | bare: runtime's uid | none |
//! | `Unsandboxed`, `/v1/run` child, no opt-in | drop to 65534 | **refused** | none |
//! | `Unsandboxed`, workload, no `workload.uid`, opted in | drop to 65534 | bare: runtime's uid | none |
//! | `Unsandboxed`, workload, no `workload.uid`, no opt-in | drop to 65534 | **refused** | none |
//! | `Unsandboxed`, workload, explicit `workload.uid` | drop to it | **refused** | none |
//! | `HostHardened`, `/v1/run` child | drop to 65534 | restricted, runtime's uid | denylist |
//! | `HostHardened`, workload | drop | **refused** | denylist |
//! | `MicroVM` (child or workload) | drop | **refused** | denylist |
//!
//! "Bare" = no fd closing, no `no_new_privs`, no rlimits. "Restricted" = fds
//! above 2 close-on-exec, `no_new_privs`, rlimits ([`AppliedRlimits`], from
//! the pod's [`RlimitPolicy`], #2572), no uid change. "Drop" =
//! restricted, and uid/gid changed first. An explicit `workload.uid` is a
//! request the runtime must honour or refuse; only the unset default may
//! collapse to the bare tier, because only then did nobody ask for a uid.
//!
//! A non-root `HostHardened` `/v1/run` child keeps the runtime's uid: that
//! mode's documented contract is self-restriction (it attests
//! `process: Shared`), and a non-root runtime cannot drop. The tool-proxy
//! never selects it — its containment comes only from `SandboxProof`, which
//! yields `MicroVM` or `Unsandboxed`.
//!
//! # The syscall filter (#2696 P3b)
//!
//! Every posture that confines installs the workload denylist
//! (`hardening/seccomp.rs`): no AF_VSOCK socket, no new namespace, no
//! `clone3` (answered `ENOSYS` so libc falls back to the `clone` the filter
//! can read), no ptrace-class access to a sibling, and no io_uring, bpf, perf,
//! keyring, mount or module calls. The P3 spike (#3148) measured a non-root
//! workload opening AF_VSOCK and creating a user namespace on the guest
//! kernel. The uid drop does not take those away, because every uid has them.
//!
//! Which mode gets it is decided once, by `ChildConfinement::syscall_filter_for`,
//! an exhaustive match. `MicroVM` and `HostHardened` get the denylist.
//! `Unsandboxed` gets none, even when a root runtime drops its uid, because
//! that tier is declared to mean "no namespace or seccomp confinement" (owner
//! decision 2). The program is compiled in the parent and installed by the
//! `pre_exec` hook after the uid drop and `no_new_privs`. A program that
//! cannot be compiled or installed fails the spawn; it is never skipped
//! (ADR 0007 A-1).
//!
//! # The pod's derived classes (#2907)
//!
//! The denylist is the same for every pod. A pod's own lattice takes more away:
//! `portcullis::SeccompPolicy::derive` names the classes (`exec` under
//! `run_bash: never`, `inet_socket` under `web_fetch: never` with no declared
//! egress, `inet6_socket` under `web_fetch: never` with no declared IPv6
//! egress), [`ChildConfinement::apply`] takes that policy BY VALUE beside the
//! rlimits, and the program it compiles is the denylist plus those classes in
//! one filter: the union, never fewer. A derived denial answers `EPERM`, like
//! the denylist. The bare tier (`Unfiltered`) installs neither, and the
//! receipt says so ([`InstalledFilter`]).
//!
//! A policy that denies exec cannot let std exec the child: the filter is
//! already installed. The hook starts the child itself through one pinned
//! descriptor (`hardening/exec_pin.rs`, `hardening/seccomp.rs`), and that is
//! the only exec the filter allows.
//!
//! # The filesystem: Landlock (#2696 P3c)
//!
//! A `MicroVM` child is also held to a Landlock ruleset compiled from the
//! guest layout (`hardening/landlock.rs`, `nucleus_spec::guest_layout`): the
//! image read-only, `/work`, `/tmp` and `/cache` read-write, the pod spec,
//! `/etc/nucleus` and `/run` hidden, only the ordinary devices. Which mode gets
//! it, and what happens on a kernel without it, is decided once, by
//! `ChildConfinement::filesystem_for`:
//!
//! | Mode | kernel at ABI ≥ 2 | kernel below ABI 2 / no Landlock |
//! |---|---|---|
//! | `MicroVM` | enforced | **refused** ([`NucleusError::LandlockUnavailable`]), or [`FilesystemConfinement::Waived`] with [`LandlockWaiver::Explicit`] |
//! | `HostHardened`, `Unsandboxed` | not applied | not applied |
//!
//! Fail closed, not best-effort (#3148): "could not confine" is never "fine"
//! (ADR 0007 A-1). The waiver is the node operator's (`nucleus-node
//! --allow-workload-without-landlock`), reaches the guest as
//! `guest_layout::WORKLOAD_LANDLOCK_WAIVED_ARG`, and is recorded in the
//! workload's launch receipt. `HostHardened` is not given the guest's ruleset
//! because the host's filesystem is not the guest layout; a host ruleset is
//! its own decision, not made here.
//!
//! The ruleset is compiled in the parent and only `landlock_restrict_self`
//! runs in the `pre_exec` hook, after `no_new_privs` and before the syscall
//! filter.
//!
//! # A read-only workspace: `write_files: never` (#2907)
//!
//! A pod whose lattice says `write_files: never` and `edit_files: never`
//! ([`WorkspaceWrites::of`]) gets a second Landlock layer on every child: the
//! write layer (`hardening/landlock.rs`). It handles each write right, and
//! grants them only to the runtime's scratch (`/tmp`, `/cache`, the
//! `WORKLOAD_DEVICES`, and the two HOMEs the runtime makes under the
//! workspace), each listed there with its reason. The workspace stays
//! readable and nothing writes it. Before this, the proxy refused the
//! agent's own write tool while a `run_bash` child wrote `/work` freely.
//! Seccomp cannot do it, because seccomp cannot see paths.
//!
//! The layer does not depend on the guest layout, so it holds wherever a
//! hook can install it. The one decider is [`ChildConfinement::workspace_hold`],
//! which asks the kernel, not the mode:
//!
//! | Posture (driver) | kernel at ABI ≥ 2 | no Landlock (kernel without it, macOS) |
//! |---|---|---|
//! | `MicroVM` (Firecracker guest) | layout ruleset + write layer | **refused** by name, even with the operator's Landlock waiver |
//! | root `Unsandboxed` (root container image, root local node) | uid drop + write layer | **refused** |
//! | non-root bare tier (`--unsandboxed`: local driver, `nucleus run --local`) | a hook that installs the write layer and nothing else | **refused** |
//! | `HostHardened` | restricted + write layer | **refused** |
//!
//! "Refused" is [`NucleusError::WorkspaceReadOnlyUnenforceable`]: the child
//! does not start. A workspace that overlaps the scratch (a workspace under
//! `/tmp`) is refused too, as [`NucleusError::LandlockRuleset`], because the
//! layer would grant it. A non-root container image is unchanged: it refuses
//! every child already (`UnsandboxedNotOptedIn`).
//!
//! # A private user and network namespace (#3528)
//!
//! A workload whose spec asks for `private_user_network { inner_uid, loopback }`
//! is placed by [`ChildConfinement::placed`], the one place that posture is
//! made, and only on top of a dropped, denylist-filtered posture whose spawn
//! makes the workload's own PID namespace ([`PidNamespace::Own`], the guest):
//!
//! | base posture | PID namespace | kernel offers user namespaces | `private_user_network` |
//! |---|---|---|---|
//! | `DropTo`, workload denylist | own | yes | **placed** |
//! | `DropTo`, workload denylist | own | no | refused ([`NucleusError::WorkloadNamespaceUnavailable`]) |
//! | `DropTo`, workload denylist | shared (host tiers) | any | refused |
//! | any other (bare tier, `Restricted`, `Isolated`) | any | any | refused |
//!
//! The PID and mount namespaces come first, made by root; the user and network
//! namespaces last, made by the workload once dropped, and mapped by the
//! namespace's init (`hardening/pidns.rs`, `hardening/pidns/user_network.rs`).
//! The receipt's [`Hardened::namespace`] is read off the same [`Isolation`]
//! the hook runs. Why this order, and what each receipt then claims, is
//! `docs/findings/workload-user-network-namespace.md`.
//!
//! [`apply`]: ChildConfinement::apply

use std::path::Path;

use nucleus_spec::{AdmittedNamespace, NamespaceEnforcement};
use portcullis::SeccompPolicy;

pub use nucleus_spec::NamespaceSetup;

use crate::command::ContainmentMode;
use crate::error::{NucleusError, Result};

// The parent half of a pinned exec (#2907). No `unsafe`: the descriptor is
// placed through `rustix`, and the child's `execveat` is in `imp`'s block.
mod bind;
#[cfg(target_os = "linux")]
mod exec_pin;
mod landlock;
mod pidns;
mod rlimit;
#[cfg(target_os = "linux")]
mod seccomp;
mod workspace;

pub use bind::{BindRefused, WorkspaceBind};
pub use landlock::{LandlockSupport, MIN_LANDLOCK_ABI};
pub use pidns::PidNamespace;
pub use rlimit::{AppliedRlimits, RlimitPolicy, RlimitVector};
use workspace::WriteLayer;
pub use workspace::{WorkspaceHold, WorkspaceWrites};

/// The uid a separated child runs as when nothing more specific is
/// configured: `nobody`. A high, unprivileged, non-root value — the guest
/// runtime is root and holds every per-pod secret in its environment, so a
/// child sharing its uid could read them via `/proc/<pid>/environ`.
///
/// The tool-proxy's `DEFAULT_WORKLOAD_UID` is this constant; the guest's
/// seeded workspace and `/cache` are owned by it (`nucleus-guest-init`).
pub const DEFAULT_CHILD_UID: u32 = 65534;

/// How one child process is confined at spawn. See the module docs.
///
/// Private field; minted only by [`Self::for_containment`] and
/// [`Self::workload`]. `Copy` because it is a decision, not an authority: it
/// grants nothing, it only takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildConfinement {
    posture: Posture,
    /// What the kernel's Landlock offered when this was decided: the input
    /// [`Self::workspace_hold`] reads, so a read-only workspace is held at
    /// this ABI or refused by name (#2907).
    kernel: LandlockSupport,
}

// The bind's two fixed path buffers (`bind::PATH_CAP`) make one variant large on
// purpose: the forked init reads them with no allocation, so the posture is a
// `Copy` value and cannot box them.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Posture {
    /// The child is a plain host process at the runtime's uid, and can read
    /// everything the runtime can, its environment included. Reachable ONLY
    /// from `ContainmentMode::Unsandboxed` — never as the fallback of a
    /// separation that could not happen. It carries no filter: a filter needs
    /// `no_new_privs`, which this posture does not set.
    Unsandboxed,
    /// Self-restriction without a uid change (`ContainmentMode::HostHardened`).
    Restricted(SyscallFilter),
    /// Drop to this uid (and gid), then self-restrict.
    DropTo(u32, SyscallFilter, FilesystemConfinement),
    /// A `DropTo` under the workload denylist whose spawn makes a PID
    /// namespace, with a private user and network namespace inside it:
    /// `inner_uid` mapped onto `uid`, `lo` raised iff `loopback`. Made only by
    /// [`ChildConfinement::placed`] (module docs).
    DropToUserNetwork {
        uid: u32,
        filesystem: FilesystemConfinement,
        inner_uid: u32,
        loopback: bool,
        /// The read-only workspace bind the init makes before it forks the
        /// workload ([`ChildConfinement::bound`]); `None` until one is asked.
        bind: Option<WorkspaceBind>,
    },
    /// A host service the runtime starts for one pod (the egress proxy, ADR
    /// 0015 §7): enter a fresh, empty network namespace, THEN drop to `uid`
    /// and `gid`, then self-restrict under the workload denylist. The drop is
    /// done in the hook rather than declared on the command, because std
    /// drops before any hook runs and `unshare(CLONE_NEWNET)` needs the
    /// privilege the drop takes away.
    Isolated { uid: u32, gid: u32 },
}

/// What the hook does before it restricts: nothing, or enter a fresh network
/// namespace and drop to a uid/gid. Two named cases, not an `Option` (ADR
/// 0007 B-2).
// Large on purpose, as `Posture`: the bind's buffers are read after the fork.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Isolation {
    /// The uid, if it changes, was dropped by std before the hook.
    None,
    /// `unshare(CLONE_NEWNET)`, then `setgroups(0)`, `setresgid`, `setresuid`,
    /// then die with `parent` (the spawning process, read in the parent).
    NetnsThenDrop { uid: u32, gid: u32, parent: u32 },
    /// The workload's own PID namespace, then the drop (#3344, `pidns.rs`).
    PidnsThenDrop { uid: u32, gid: u32 },
    /// The workload's own PID namespace, the drop, and only then a private
    /// user and network namespace mapping `inner_uid` onto `uid`, mapped by
    /// the namespace's init (`pidns/user_network.rs`). The one isolation that
    /// carries a map, and it has no shared-PID form.
    PidnsThenUserNetwork {
        uid: u32,
        gid: u32,
        inner_uid: u32,
        loopback: bool,
        /// The read-only bind the init makes in its private mount namespace
        /// before it forks the workload (`bind.rs`).
        bind: Option<WorkspaceBind>,
    },
}

impl Isolation {
    /// The read-only bind the hook makes: the launch receipt's `bind=`, read
    /// off the value the hook runs (ADR 0007 G-1).
    fn workspace_bind(self) -> Option<WorkspaceBind> {
        match self {
            Self::PidnsThenUserNetwork {
                uid: _,
                gid: _,
                inner_uid: _,
                loopback: _,
                bind,
            } => bind,
            Self::None
            | Self::NetnsThenDrop {
                uid: _,
                gid: _,
                parent: _,
            }
            | Self::PidnsThenDrop { uid: _, gid: _ } => None,
        }
    }

    /// What the hook does to the child's PID namespace: the launch receipt's
    /// `pids=`.
    fn pids(self) -> PidNamespace {
        match self {
            Self::PidnsThenDrop { uid: _, gid: _ }
            | Self::PidnsThenUserNetwork {
                uid: _,
                gid: _,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => PidNamespace::Own,
            Self::None
            | Self::NetnsThenDrop {
                uid: _,
                gid: _,
                parent: _,
            } => PidNamespace::Shared,
        }
    }

    /// What the hook does to the child's user and network namespaces: the
    /// launch receipt's `ns=` and the signed claim's `namespace`. Read off
    /// the value the hook runs, so the record and the effect are one fact
    /// (ADR 0007 G-1).
    fn namespace(self) -> NamespaceSetup {
        match self {
            Self::None | Self::PidnsThenDrop { uid: _, gid: _ } => NamespaceSetup::Runtime {},
            Self::NetnsThenDrop {
                uid: _,
                gid: _,
                parent: _,
            } => NamespaceSetup::PrivateNetwork {},
            Self::PidnsThenUserNetwork {
                uid,
                gid: _,
                inner_uid,
                loopback,
                bind: _,
            } => NamespaceSetup::PrivateUserNetwork {
                outer_uid: uid,
                inner_uid,
                loopback,
            },
        }
    }
}

/// Whether this kernel lets an unprivileged process make a user namespace, as
/// far as its sysctls say (#3528). Read before a spawn so the common refusal
/// is named at admission; the hook is still the control, and an LSM that
/// refuses later (Ubuntu's `apparmor_restrict_unprivileged_userns`) fails the
/// spawn there.
///
/// Two named cases, not a `bool` (ADR 0007 A), and no `Default` (B-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserNamespaces {
    /// `user.max_user_namespaces` is above 0, and no distribution switch
    /// turns unprivileged ones off.
    Available,
    /// Why not.
    Unavailable {
        /// What the probe read.
        reason: &'static str,
    },
}

impl UserNamespaces {
    /// Read this kernel's answer.
    #[must_use]
    pub fn probe() -> Self {
        #[cfg(target_os = "linux")]
        {
            let read = |path: &str| std::fs::read_to_string(path).map(|s| s.trim().to_owned());
            match read("/proc/sys/user/max_user_namespaces").as_deref() {
                Err(_) => Self::Unavailable {
                    reason: "no /proc/sys/user/max_user_namespaces: a kernel without user namespaces",
                },
                Ok(limit) if !limit.parse::<u64>().is_ok_and(|n| n > 0) => Self::Unavailable {
                    reason: "user.max_user_namespaces is 0 or unreadable",
                },
                Ok(_) => match (
                    read("/proc/sys/kernel/unprivileged_userns_clone").as_deref(),
                    read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref(),
                ) {
                    (Ok("0"), _) => Self::Unavailable {
                        reason: "kernel.unprivileged_userns_clone is 0",
                    },
                    // The `unshare` succeeds, and AppArmor then denies the
                    // new namespace the capabilities its setup needs.
                    (_, Ok("1")) => Self::Unavailable {
                        reason: "kernel.apparmor_restrict_unprivileged_userns is 1",
                    },
                    (Ok(_) | Err(_), Ok(_) | Err(_)) => Self::Available,
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::Unavailable {
                reason: "user namespaces exist only on Linux",
            }
        }
    }
}

/// How a confined child's filesystem is held (#2696 P3c). Decided per
/// [`ContainmentMode`] and per kernel in one exhaustive match; see the module
/// docs.
///
/// Three named cases rather than an `Option` (ADR 0007 B-2), no `Default`
/// (B-1), and "the kernel could not" is not a case at all: it is the refusal
/// [`NucleusError::LandlockUnavailable`] unless the operator waived it, and
/// then it is [`Self::Waived`], which says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemConfinement {
    /// The guest layout's Landlock ruleset, enforced at this ABI (at least
    /// [`MIN_LANDLOCK_ABI`]). Failing to compile or apply it fails the spawn.
    Landlock {
        /// The kernel's Landlock ABI.
        abi: u32,
    },
    /// The kernel cannot enforce Landlock at the minimum ABI, and the operator
    /// waived it ([`LandlockWaiver::Explicit`]): the child's filesystem is
    /// held by DAC, the uid drop and nothing else. Recorded, never silent.
    Waived {
        /// What the kernel offered instead.
        kernel: LandlockSupport,
    },
    /// This mode does not hold the filesystem with Landlock: the bare tier,
    /// and `HostHardened`, whose filesystem is the host's, not the guest
    /// layout the ruleset is compiled from.
    NotApplied,
}

impl FilesystemConfinement {
    /// The console verdict the tool-proxy prints for this posture, in the
    /// vocabulary the node parses (`guest_layout::WorkloadLandlockVerdict`).
    #[must_use]
    pub fn verdict(self) -> nucleus_spec::guest_layout::WorkloadLandlockVerdict {
        use nucleus_spec::guest_layout::WorkloadLandlockVerdict as V;
        match self {
            Self::Landlock { abi } => V::Enforced { abi },
            Self::Waived { kernel } => V::Waived {
                kernel: kernel.to_string(),
            },
            Self::NotApplied => V::NotApplied,
        }
    }
}

/// The node operator's explicit acceptance that a guest whose kernel cannot
/// enforce Landlock at [`MIN_LANDLOCK_ABI`] may still run its workload and
/// `/v1/run` children, filesystem-unconfined (#2696 P3c).
///
/// A named two-case type rather than a `bool` (ADR 0007 A), with no `Default`
/// (B-1): the absent case is the refusal. It reaches the tool-proxy only as
/// `--workload-without-landlock`, which guest-init passes when the node put
/// `guest_layout::WORKLOAD_LANDLOCK_WAIVED_ARG` on the kernel command line.
/// It changes nothing on a kernel that has Landlock: the waiver cannot turn an
/// enforceable ruleset off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockWaiver {
    /// No waiver: a kernel without Landlock refuses every `MicroVM` child.
    Absent,
    /// The operator waived Landlock for kernels that lack it.
    Explicit,
}

/// Which syscall filter a confined child installs (#2696 P3b).
///
/// Two named cases rather than an `Option` (ADR 0007 B-2: `None` may not mean
/// "unrestricted"), and no `Default` (B-1). Decided per [`ContainmentMode`] in
/// one exhaustive match; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallFilter {
    /// The workload denylist. It refuses AF_VSOCK sockets, new namespaces,
    /// `clone3` (with `ENOSYS`), ptrace-class calls, io_uring, bpf, perf,
    /// keyrings, mounts and kernel modules. It is installed after the uid drop
    /// and `no_new_privs`, and failing to install it fails the spawn.
    WorkloadDenylist,
    /// No filter: the declared bare tier, `ContainmentMode::Unsandboxed`,
    /// whose contract is "no namespace or seccomp confinement".
    Unfiltered,
}

/// The operator's explicit acceptance that a child -- a `/v1/run` command or
/// a pod workload -- may run as a non-root runtime's own uid on the bare host
/// tier (owner decision 1, 2026-10-02).
///
/// A named two-case type rather than a `bool` (ADR 0007 A): the absent case
/// is the refusal, and nothing defaults to the other one — there is no
/// `Default` (B-1). It reaches [`ChildConfinement::for_containment`] and
/// [`ChildConfinement::workload`] only from the tool-proxy's `--unsandboxed`
/// flag (or the Executor's own `allow_unsandboxed_local`); it grants nothing
/// to a root runtime (which drops anyway) or to a mode other than
/// `Unsandboxed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsandboxedOptIn {
    /// No opt-in: a child that would share the runtime's uid is refused with
    /// [`NucleusError::UnsandboxedNotOptedIn`].
    Absent,
    /// The operator passed `--unsandboxed`: under
    /// `ContainmentMode::Unsandboxed` on a non-root runtime, `/v1/run`
    /// children and a default-uid workload run at the runtime's uid,
    /// announced by a log line and a banner.
    Explicit,
}

/// Who the child runs as, relative to the runtime. Two-valued on purpose: a
/// confinement either changes the uid or it does not, and there is no third
/// state now that "wanted to, could not" is a refusal rather than a posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildUid {
    /// A uid that is not the runtime's.
    Distinct(u32),
    /// The runtime's own uid: the child can read the runtime's environment.
    SharedWithRuntime,
}

impl ChildConfinement {
    /// The confinement an [`Executor`](crate::Executor) under `mode` gives
    /// every child it spawns.
    ///
    /// # Errors
    /// * [`NucleusError::IsolationNotConfigured`] for
    ///   [`ContainmentMode::Unconfigured`] — no posture, no spawn.
    /// * [`NucleusError::ChildSeparationUnavailable`] for
    ///   [`ContainmentMode::MicroVM`] when the runtime is not root.
    /// * [`NucleusError::UnsandboxedNotOptedIn`] for
    ///   [`ContainmentMode::Unsandboxed`] on a non-root runtime without
    ///   [`UnsandboxedOptIn::Explicit`].
    ///
    /// * [`NucleusError::LandlockUnavailable`] for [`ContainmentMode::MicroVM`]
    ///   on a kernel below [`MIN_LANDLOCK_ABI`] without
    ///   [`LandlockWaiver::Explicit`].
    ///
    /// A root runtime's child drops to [`DEFAULT_CHILD_UID`] in every mode
    /// (owner decision 2), so it needs no opt-in.
    pub fn for_containment(
        mode: ContainmentMode,
        opt_in: UnsandboxedOptIn,
        landlock: LandlockWaiver,
    ) -> Result<Self> {
        Self::decide(
            mode,
            runtime_uid(),
            opt_in,
            LandlockSupport::probe(),
            landlock,
        )
    }

    /// The decision itself, with the runtime's uid and the kernel's Landlock
    /// support as inputs so the root and no-Landlock cases are testable
    /// anywhere.
    pub(crate) fn decide(
        mode: ContainmentMode,
        runtime_uid: u32,
        opt_in: UnsandboxedOptIn,
        kernel: LandlockSupport,
        landlock: LandlockWaiver,
    ) -> Result<Self> {
        let syscalls = Self::syscall_filter_for(mode)?;
        let filesystem = || Self::filesystem_for(mode, kernel, landlock);
        // Exhaustive and `_`-free on purpose (ADR 0007 B-3): a new mode does
        // not compile until its children's confinement is written here.
        let posture = match mode {
            ContainmentMode::Unconfigured => Err(NucleusError::IsolationNotConfigured),
            // Owner decision 2 (2026-10-02): a root runtime's child is never
            // root, whatever the mode. The bare tier still means "no
            // namespace or seccomp confinement" (its `syscalls` is
            // `Unfiltered`), but a root runtime can always drop, so it does.
            ContainmentMode::Unsandboxed | ContainmentMode::HostHardened if runtime_uid == 0 => {
                Self::separate(DEFAULT_CHILD_UID, runtime_uid, syscalls, filesystem)
            }
            ContainmentMode::Unsandboxed => Self::bare(runtime_uid, opt_in),
            ContainmentMode::HostHardened => Ok(Posture::Restricted(syscalls)),
            // The VM is the boundary against the HOST; inside it, the
            // tool-proxy is PID 1 and root, and holds every pod secret. A
            // command it runs for the agent is separated from it exactly as
            // the workload is — or not run.
            ContainmentMode::MicroVM => {
                Self::separate(DEFAULT_CHILD_UID, runtime_uid, syscalls, filesystem)
            }
        }?;
        Ok(Self { posture, kernel })
    }

    /// The ONE answer to "which syscall filter do this mode's children get"
    /// (ADR 0007 G-1), for the `/v1/run` child and the workload alike.
    /// Exhaustive with no `_` arm (B-3, E): a new mode does not compile until
    /// its filter is stated here.
    fn syscall_filter_for(mode: ContainmentMode) -> Result<SyscallFilter> {
        match mode {
            ContainmentMode::Unconfigured => Err(NucleusError::IsolationNotConfigured),
            // The declared bare tier. "No namespace or seccomp confinement"
            // is its documented contract (owner decision 2), and a non-root
            // child here sets no `no_new_privs`, without which the kernel
            // would refuse the filter anyway. A root runtime still drops the
            // uid but adds no filter: the operator opted in to this tier's
            // stated meaning, and the mode attests nothing about syscalls.
            ContainmentMode::Unsandboxed => Ok(SyscallFilter::Unfiltered),
            // Self-restriction on a Linux host: the filter is the syscall
            // half of what this mode attests ("reduces syscall surface").
            ContainmentMode::HostHardened => Ok(SyscallFilter::WorkloadDenylist),
            // The guest, where the exposure was measured (#3148). Every child
            // of the root tool-proxy gets it: the workload and `/v1/run`.
            ContainmentMode::MicroVM => Ok(SyscallFilter::WorkloadDenylist),
        }
    }

    /// The confinement of a host service the runtime starts for one pod: the
    /// egress proxy (ADR 0015 §7). The child enters a fresh, empty network
    /// namespace, drops to `uid`:`gid` with no supplementary groups and no
    /// capabilities, sets `no_new_privs` and the resource limits, and installs
    /// the workload denylist (which, among the rest, refuses any further
    /// namespace). Its filesystem is the child's own to give up (the proxy
    /// applies Landlock itself, before it serves): this posture compiles no
    /// guest-layout ruleset.
    ///
    /// # Errors
    /// * [`NucleusError::ChildSeparationUnavailable`] when the runtime is not
    ///   root: neither the namespace nor the drop is possible.
    /// * [`NucleusError::ChildSharesRuntimeUid`] when `uid` or `gid` is 0.
    pub fn isolated_service(uid: u32, gid: u32) -> Result<Self> {
        Self::decide_isolated(runtime_uid(), uid, gid, LandlockSupport::probe())
    }

    pub(crate) fn decide_isolated(
        runtime_uid: u32,
        uid: u32,
        gid: u32,
        kernel: LandlockSupport,
    ) -> Result<Self> {
        if runtime_uid != 0 {
            return Err(NucleusError::ChildSeparationUnavailable {
                runtime_uid,
                child_uid: uid,
            });
        }
        if uid == 0 || gid == 0 {
            return Err(NucleusError::ChildSharesRuntimeUid { uid: 0 });
        }
        Ok(Self {
            posture: Posture::Isolated { uid, gid },
            kernel,
        })
    }

    /// The confinement of a pod workload under `mode` that asked for
    /// `requested` (`workload.uid`; `None` = the default,
    /// [`DEFAULT_CHILD_UID`]), with the operator's `opt_in` to the bare tier.
    ///
    /// This is the workload's ADMISSION, not only its spawn: the tool-proxy
    /// admits a workload by obtaining this value and spawns by applying it,
    /// so what was checked and what is enforced are one value (#3120).
    ///
    /// # Errors
    /// * [`NucleusError::IsolationNotConfigured`] for `Unconfigured`.
    /// * [`NucleusError::ChildSharesRuntimeUid`] when the uid asked for is
    ///   the runtime's own.
    /// * [`NucleusError::ChildSeparationUnavailable`] when separation is
    ///   required and the runtime cannot drop: every mode but `Unsandboxed`,
    ///   and `Unsandboxed` with an explicit `workload.uid`.
    /// * [`NucleusError::UnsandboxedNotOptedIn`] for the bare tier
    ///   (`Unsandboxed`, default uid, non-root runtime) without
    ///   [`UnsandboxedOptIn::Explicit`].
    /// * [`NucleusError::LandlockUnavailable`] under `MicroVM` on a kernel
    ///   below [`MIN_LANDLOCK_ABI`] without [`LandlockWaiver::Explicit`].
    pub fn workload(
        mode: ContainmentMode,
        requested: Option<u32>,
        opt_in: UnsandboxedOptIn,
        landlock: LandlockWaiver,
    ) -> Result<Self> {
        Self::decide_workload(
            mode,
            requested,
            runtime_uid(),
            opt_in,
            LandlockSupport::probe(),
            landlock,
        )
    }

    pub(crate) fn decide_workload(
        mode: ContainmentMode,
        requested: Option<u32>,
        runtime_uid: u32,
        opt_in: UnsandboxedOptIn,
        kernel: LandlockSupport,
        landlock: LandlockWaiver,
    ) -> Result<Self> {
        let uid = requested.unwrap_or(DEFAULT_CHILD_UID);
        let syscalls = Self::syscall_filter_for(mode)?;
        let filesystem = || Self::filesystem_for(mode, kernel, landlock);
        let posture = match mode {
            ContainmentMode::Unconfigured => Err(NucleusError::IsolationNotConfigured),
            // The bare host tier, declared. A root runtime still drops (a
            // stronger posture costs nothing); a non-root one cannot, and
            // the workload runs as a plain host process — which is what
            // `Unsandboxed` means. Only when no uid was asked for: an
            // explicit `workload.uid` the runtime cannot honour is refused
            // rather than silently replaced by the runtime's. And only on the
            // operator's explicit opt-in (owner decision 1): declaring the
            // mode is not, by itself, consent to a same-uid workload.
            ContainmentMode::Unsandboxed => match requested {
                None if runtime_uid != 0 => Self::bare(runtime_uid, opt_in),
                None | Some(_) => Self::separate(uid, runtime_uid, syscalls, filesystem),
            },
            ContainmentMode::HostHardened | ContainmentMode::MicroVM => {
                Self::separate(uid, runtime_uid, syscalls, filesystem)
            }
        }?;
        Ok(Self { posture, kernel })
    }

    /// The bare host tier -- a child at a non-root runtime's own uid -- and
    /// the ONE place it is granted, for the `/v1/run` child and the workload
    /// alike: only on the operator's explicit opt-in (owner decision,
    /// 2026-10-02). Declaring `Unsandboxed` alone is a named refusal.
    fn bare(runtime_uid: u32, opt_in: UnsandboxedOptIn) -> Result<Posture> {
        match opt_in {
            UnsandboxedOptIn::Explicit => Ok(Posture::Unsandboxed),
            UnsandboxedOptIn::Absent => Err(NucleusError::UnsandboxedNotOptedIn { runtime_uid }),
        }
    }

    /// "This child must not share the runtime's authority" — the one rule the
    /// workload and the MicroVM `/v1/run` child share. A drop, or a named
    /// refusal; there is no third outcome.
    ///
    /// The filesystem is decided only once the uid boundary holds, so a
    /// runtime that cannot drop is refused for THAT, by name, whatever its
    /// kernel offers.
    fn separate(
        uid: u32,
        runtime_uid: u32,
        syscalls: SyscallFilter,
        filesystem: impl FnOnce() -> Result<FilesystemConfinement>,
    ) -> Result<Posture> {
        if uid == runtime_uid {
            Err(NucleusError::ChildSharesRuntimeUid { uid })
        } else if runtime_uid != 0 {
            Err(NucleusError::ChildSeparationUnavailable {
                runtime_uid,
                child_uid: uid,
            })
        } else {
            Ok(Posture::DropTo(uid, syscalls, filesystem()?))
        }
    }

    /// The ONE answer to "how is this mode's children's filesystem held"
    /// (#2696 P3c, ADR 0007 G-1), for the workload and the `/v1/run` child
    /// alike. Exhaustive with no `_` arm (B-3, E).
    ///
    /// `MicroVM` enforces the guest layout's Landlock ruleset, or refuses:
    /// below [`MIN_LANDLOCK_ABI`] the child does not start unless the operator
    /// waived it, and a waiver is a named posture, not a silent skip (A-1).
    fn filesystem_for(
        mode: ContainmentMode,
        kernel: LandlockSupport,
        landlock: LandlockWaiver,
    ) -> Result<FilesystemConfinement> {
        match mode {
            ContainmentMode::Unconfigured => Err(NucleusError::IsolationNotConfigured),
            // The bare tier attests nothing about confinement; `HostHardened`
            // runs on the host, whose filesystem is not the guest layout the
            // ruleset is compiled from.
            ContainmentMode::Unsandboxed | ContainmentMode::HostHardened => {
                Ok(FilesystemConfinement::NotApplied)
            }
            ContainmentMode::MicroVM => match (kernel.enforceable(), landlock) {
                (Some(abi), LandlockWaiver::Absent | LandlockWaiver::Explicit) => {
                    Ok(FilesystemConfinement::Landlock { abi })
                }
                (None, LandlockWaiver::Explicit) => Ok(FilesystemConfinement::Waived { kernel }),
                (None, LandlockWaiver::Absent) => Err(NucleusError::LandlockUnavailable {
                    kernel: kernel.to_string(),
                    minimum: MIN_LANDLOCK_ABI,
                }),
            },
        }
    }

    /// Which namespace placements a workload under this confinement, spawned
    /// with `pids`, can be given: what the tool-proxy hands
    /// `WorkloadNamespace::admit`. Decided by the same rule
    /// [`Self::placed`] applies (ADR 0007 G-1).
    #[must_use]
    pub fn namespace_enforcement(&self, pids: PidNamespace) -> NamespaceEnforcement {
        match self.user_network_base(pids, UserNamespaces::probe()) {
            Ok(_) => NamespaceEnforcement::PrivateUserNetwork,
            Err(_) => NamespaceEnforcement::RuntimeOnly,
        }
    }

    /// Place a workload where its admission said (#3528): unchanged for
    /// runtime placement, or a private user and network namespace inside the
    /// workload's own PID namespace. The one constructor of that posture.
    ///
    /// # Errors
    /// [`NucleusError::WorkloadNamespaceUnavailable`] when this confinement
    /// cannot make the admitted placement true (module docs' table), or when
    /// the admitted outer uid is not the uid this workload drops to.
    pub fn placed(self, admitted: AdmittedNamespace, pids: PidNamespace) -> Result<Self> {
        self.place(admitted.setup(), pids, UserNamespaces::probe())
    }

    /// [`Self::placed`], with the kernel's answer as an input so every row is
    /// testable anywhere.
    pub(crate) fn place(
        self,
        setup: NamespaceSetup,
        pids: PidNamespace,
        userns: UserNamespaces,
    ) -> Result<Self> {
        match setup {
            NamespaceSetup::Runtime {} => Ok(self),
            NamespaceSetup::PrivateUserNetwork {
                outer_uid,
                inner_uid,
                loopback,
            } => {
                let (uid, filesystem) = self.user_network_base(pids, userns)?;
                if uid != outer_uid {
                    return Err(NucleusError::WorkloadNamespaceUnavailable {
                        reason: format!(
                            "the admitted outer uid {outer_uid} is not the uid this workload \
                             drops to ({uid})"
                        ),
                    });
                }
                Ok(Self {
                    posture: Posture::DropToUserNetwork {
                        uid,
                        filesystem,
                        inner_uid,
                        loopback,
                        bind: None,
                    },
                    kernel: self.kernel,
                })
            }
            NamespaceSetup::Unrecorded {} | NamespaceSetup::PrivateNetwork {} => {
                Err(NucleusError::WorkloadNamespaceUnavailable {
                    reason: format!("{setup:?} is not a workload placement"),
                })
            }
        }
    }

    /// Whether this confinement takes a workspace bind, asked before anything
    /// is compiled or read: only a workload already [`placed`](Self::placed) in
    /// a private user and network namespace does. That placement is the one
    /// whose spawn makes the workload's own PID and mount namespaces with the
    /// init still root; a bind under runtime placement is refused by name
    /// (owner decision, 2026-12-02), never made in a namespace the receipt
    /// does not describe. The one rule [`Self::bound`] applies too.
    ///
    /// # Errors
    /// [`NucleusError::WorkloadNamespaceUnavailable`] for any other posture,
    /// or when a bind is already set.
    pub fn accepts_bind(&self) -> Result<()> {
        let refused = |reason: &str| NucleusError::WorkloadNamespaceUnavailable {
            reason: reason.to_owned(),
        };
        match self.posture {
            Posture::DropToUserNetwork {
                uid: _,
                filesystem: _,
                inner_uid: _,
                loopback: _,
                bind: None,
            } => Ok(()),
            Posture::DropToUserNetwork {
                uid: _,
                filesystem: _,
                inner_uid: _,
                loopback: _,
                bind: Some(_),
            } => Err(refused("the workload already has a workspace bind")),
            Posture::Unsandboxed
            | Posture::Restricted(_)
            | Posture::DropTo(..)
            | Posture::Isolated { uid: _, gid: _ } => Err(refused(
                "a workspace bind is made only for a workload placed in a private user and \
                 network namespace (its own PID and mount namespaces, with a root init); \
                 runtime placement takes none",
            )),
        }
    }

    /// Add the read-only workspace bind the init makes before it forks the
    /// workload (`bind.rs`), where [`Self::accepts_bind`] says one is taken.
    ///
    /// # Errors
    /// What [`Self::accepts_bind`] refuses.
    pub fn bound(self, bind: WorkspaceBind) -> Result<Self> {
        self.accepts_bind()?;
        match self.posture {
            Posture::DropToUserNetwork {
                uid,
                filesystem,
                inner_uid,
                loopback,
                bind: _,
            } => Ok(Self {
                posture: Posture::DropToUserNetwork {
                    uid,
                    filesystem,
                    inner_uid,
                    loopback,
                    bind: Some(bind),
                },
                kernel: self.kernel,
            }),
            Posture::Unsandboxed
            | Posture::Restricted(_)
            | Posture::DropTo(..)
            | Posture::Isolated { uid: _, gid: _ } => {
                Err(NucleusError::WorkloadNamespaceUnavailable {
                    reason: "a workspace bind needs a private user and network placement"
                        .to_owned(),
                })
            }
        }
    }

    /// The ONE rule for "can this workload get a private user and network
    /// namespace": a dropped posture under the workload denylist, spawned in
    /// its own PID namespace, on a kernel that offers user namespaces.
    /// Exhaustive over postures, no `_` arm (ADR 0007 B-3).
    fn user_network_base(
        &self,
        pids: PidNamespace,
        userns: UserNamespaces,
    ) -> Result<(u32, FilesystemConfinement)> {
        let refused = |reason: &str| NucleusError::WorkloadNamespaceUnavailable {
            reason: reason.to_owned(),
        };
        let (uid, filesystem) = match self.posture {
            Posture::DropTo(uid, SyscallFilter::WorkloadDenylist, filesystem) => (uid, filesystem),
            Posture::DropTo(_, SyscallFilter::Unfiltered, _) | Posture::Unsandboxed => {
                return Err(refused(
                    "the bare tier installs no syscall filter, so nothing would keep the \
                     workload from making namespaces of its own",
                ));
            }
            Posture::Restricted(_) => {
                return Err(refused(
                    "a workload that keeps the runtime's uid cannot be given a user namespace \
                     of its own",
                ));
            }
            Posture::Isolated { uid: _, gid: _ } => {
                return Err(refused("a host service is not a workload"));
            }
            Posture::DropToUserNetwork {
                uid: _,
                filesystem: _,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => return Err(refused("the workload is already placed")),
        };
        match (pids, userns) {
            (PidNamespace::Own, UserNamespaces::Available) => Ok((uid, filesystem)),
            (PidNamespace::Shared, _) => Err(refused(
                "the workload does not get its own PID namespace here, and its namespace's init \
                 is what writes the map",
            )),
            (PidNamespace::Own, UserNamespaces::Unavailable { reason }) => Err(refused(reason)),
        }
    }

    /// Who the child runs as, relative to the runtime.
    #[must_use]
    pub fn child_uid(&self) -> ChildUid {
        match self.posture {
            Posture::DropTo(uid, ..)
            | Posture::Isolated { uid, gid: _ }
            | Posture::DropToUserNetwork {
                uid,
                filesystem: _,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => ChildUid::Distinct(uid),
            Posture::Unsandboxed | Posture::Restricted(_) => ChildUid::SharedWithRuntime,
        }
    }

    /// The syscall filter the child installs.
    #[must_use]
    pub fn syscall_filter(&self) -> SyscallFilter {
        match self.posture {
            Posture::Unsandboxed => SyscallFilter::Unfiltered,
            Posture::Restricted(filter) | Posture::DropTo(_, filter, _) => filter,
            Posture::Isolated { uid: _, gid: _ }
            | Posture::DropToUserNetwork {
                uid: _,
                filesystem: _,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => SyscallFilter::WorkloadDenylist,
        }
    }

    /// How the child's filesystem is held (#2696 P3c).
    #[must_use]
    pub fn filesystem(&self) -> FilesystemConfinement {
        match self.posture {
            Posture::DropTo(_, _, fs)
            | Posture::DropToUserNetwork {
                uid: _,
                filesystem: fs,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => fs,
            Posture::Unsandboxed
            | Posture::Restricted(_)
            | Posture::Isolated { uid: _, gid: _ } => FilesystemConfinement::NotApplied,
        }
    }

    /// Compile this child's Landlock ruleset NOW, in the parent, and name
    /// what stopped it (#2696 P3c). A spawn site calls this before the spawn,
    /// so an operator sees [`NucleusError::LandlockRuleset`] with the path
    /// and the reason, not the bare errno the `pre_exec` hook can carry back.
    /// The hook still refuses on its own if the compile fails there: this is
    /// the naming, not the enforcement.
    ///
    /// The write layer (#2907) is compiled here too, so a read-only
    /// workspace that cannot be held is refused by name before the spawn.
    ///
    /// # Errors
    /// * [`NucleusError::LandlockRuleset`] under
    ///   [`FilesystemConfinement::Landlock`] when the ruleset cannot be
    ///   compiled, and under a read-only workspace when the write layer
    ///   cannot (an overlap of the workspace and the scratch included).
    /// * [`NucleusError::WorkspaceReadOnlyUnenforceable`] when `writes` is
    ///   read-only and the kernel cannot enforce Landlock.
    pub fn preflight_filesystem(&self, writes: &WorkspaceWrites) -> Result<()> {
        let named = |e: landlock::CompileError| NucleusError::LandlockRuleset {
            path: e.path.display().to_string(),
            error: e.error,
        };
        match self.filesystem() {
            FilesystemConfinement::Landlock { abi } => {
                landlock::Ruleset::compile(abi).map(drop).map_err(named)?;
            }
            FilesystemConfinement::Waived { .. } | FilesystemConfinement::NotApplied => {}
        }
        match self.write_layer(writes)? {
            WriteLayer::None => Ok(()),
            WriteLayer::ReadOnly { abi, workspace } => {
                landlock::Ruleset::compile_write_scope(abi, workspace)
                    .map(drop)
                    .map_err(named)
            }
        }
    }

    /// How this child's workspace is held under the pod's `writes` (#2907):
    /// the ONE decider, which [`Self::preflight_filesystem`] and
    /// [`Self::apply`] both ask. A writable workspace needs nothing. A
    /// read-only one is held by the Landlock write layer at the kernel's ABI
    /// in every posture (the bare tier included, which gets a hook that does
    /// that and nothing else), or refused by name where the kernel has no
    /// Landlock at [`MIN_LANDLOCK_ABI`]. The operator's Landlock waiver does
    /// not reach it: a pod that says `write_files: never` either has that
    /// held or does not start.
    ///
    /// # Errors
    /// [`NucleusError::WorkspaceReadOnlyUnenforceable`], naming the
    /// workspace and what the kernel offered.
    pub fn workspace_hold(&self, writes: &WorkspaceWrites) -> Result<WorkspaceHold> {
        self.write_layer(writes).map(|layer| layer.hold())
    }

    fn write_layer<'a>(&self, writes: &'a WorkspaceWrites) -> Result<WriteLayer<'a>> {
        match writes {
            WorkspaceWrites::Writable => Ok(WriteLayer::None),
            WorkspaceWrites::ReadOnly { workspace } => match self.kernel.enforceable() {
                Some(abi) => Ok(WriteLayer::ReadOnly { abi, workspace }),
                None => Err(NucleusError::WorkspaceReadOnlyUnenforceable {
                    workspace: workspace.display().to_string(),
                    kernel: self.kernel.to_string(),
                    minimum: MIN_LANDLOCK_ABI,
                }),
            },
        }
    }

    /// The uid the child will run as, when it is not the runtime's.
    #[must_use]
    pub fn drop_uid(&self) -> Option<u32> {
        match self.child_uid() {
            ChildUid::Distinct(uid) => Some(uid),
            ChildUid::SharedWithRuntime => None,
        }
    }

    /// Whether this is the bare host tier: the declared `Unsandboxed`
    /// posture, the one in which a child reads the runtime's environment.
    /// Callers print the banner off this.
    #[must_use]
    pub fn is_unsandboxed(&self) -> bool {
        match self.posture {
            Posture::Unsandboxed => true,
            Posture::Restricted(_)
            | Posture::DropTo(..)
            | Posture::Isolated { uid: _, gid: _ }
            | Posture::DropToUserNetwork { .. } => false,
        }
    }

    /// Whether the child sets `no_new_privs` and the resource limits.
    #[must_use]
    pub fn restricts(&self) -> bool {
        match self.posture {
            Posture::Restricted(_)
            | Posture::DropTo(..)
            | Posture::Isolated { uid: _, gid: _ }
            | Posture::DropToUserNetwork { .. } => true,
            Posture::Unsandboxed => false,
        }
    }

    /// Whether inherited descriptors above stdio are closed at exec. The
    /// bare tier sweeps them too on Linux (#3461), the one step of the hook
    /// it takes; off Linux it has no hook.
    #[must_use]
    pub fn closes_inherited_fds(&self) -> bool {
        match self.posture {
            Posture::Restricted(_)
            | Posture::DropTo(..)
            | Posture::Isolated { uid: _, gid: _ }
            | Posture::DropToUserNetwork { .. } => true,
            Posture::Unsandboxed => cfg!(target_os = "linux"),
        }
    }

    /// Declare this confinement on a command about to be spawned.
    ///
    /// The uid/gid drop is DECLARED on the command rather than done in the
    /// hook, because std applies it in the right window: `do_exec` runs
    /// setgid, the supplementary-group drop (`setgroups(0, NULL)`, automatic
    /// when a uid is set, the parent is root and no groups were given) and
    /// setuid BEFORE `chdir` and BEFORE any `pre_exec` closure. A hook that
    /// tried `setgroups` itself would run as the already-dropped uid and get
    /// `EPERM` — the run-5 boot found that the hard way.
    ///
    /// Because `chdir` follows the drop, the child's working directory must be
    /// traversable by the dropped uid; [`Self::hand_over`] is the ergonomic
    /// half of that.
    ///
    /// The syscall filter, when this confinement has one, is compiled HERE,
    /// in the parent, and moved into the hook. The child only hands it to
    /// `prctl`, after the uid drop and `no_new_privs`. A filter that cannot be
    /// compiled or installed fails the spawn (`Unsupported`, or the kernel's
    /// errno); it is never skipped.
    ///
    /// The Landlock ruleset, under [`FilesystemConfinement::Landlock`], is
    /// compiled here too, and the hook calls `landlock_restrict_self` after
    /// `no_new_privs` and before the syscall filter. A ruleset that cannot be
    /// compiled or applied fails the spawn the same way.
    /// The resource limits are `rlimits`, taken by value: only a
    /// [`RlimitPolicy`] mints them, so the hook sets limits at or below the
    /// pod's policy and nothing else (#2572). They are converted to plain
    /// scalars here, before the fork.
    ///
    /// Returns what the child will get, for the launch receipt: a
    /// [`SpawnHardening::Hardened`] only this method can mint, and only when
    /// it installed the hook.
    ///
    /// The syscall classes the pod's lattice denies are `syscalls`, taken by
    /// value: only `portcullis::SeccompPolicy::derive` mints one (#2907). They
    /// are compiled into the same program as the denylist, so a posture with
    /// the denylist gets their union and the bare tier gets neither. Under a
    /// policy that denies exec the hook starts the child itself, through the
    /// one descriptor the filter allows (`hardening/exec_pin.rs`), and the
    /// command's environment becomes exactly what it declared.
    ///
    /// For a `tokio::process::Command`, pass `cmd.as_std_mut()`.
    ///
    /// The pod's `writes` decide the write layer (#2907), through
    /// [`Self::workspace_hold`]'s decider. A read-only workspace is held by a
    /// second Landlock layer, installed by the same hook after the guest
    /// layout's; on the bare tier, by a hook that installs that layer and
    /// nothing else. A read-only workspace that cannot be held makes the hook
    /// fail the spawn ([`Unhardened::Refused`]); the caller's
    /// [`Self::preflight_filesystem`] has already named why.
    pub fn apply(
        &self,
        cmd: &mut std::process::Command,
        rlimits: AppliedRlimits,
        syscalls: SeccompPolicy,
        writes: &WorkspaceWrites,
    ) -> SpawnHardening {
        self.apply_with_pids(cmd, rlimits, syscalls, writes, PidNamespace::Shared)
    }

    /// [`Self::apply`], with the child in a PID namespace of its own when
    /// `pids` asks and this posture drops (#3344, `hardening/pidns.rs`). The
    /// returned [`Hardened::pid_namespace`] is what the hook does; a posture
    /// that cannot make one says [`PidNamespace::Shared`].
    pub fn apply_with_pids(
        &self,
        cmd: &mut std::process::Command,
        rlimits: AppliedRlimits,
        syscalls: SeccompPolicy,
        writes: &WorkspaceWrites,
        pids: PidNamespace,
    ) -> SpawnHardening {
        let layer = match self.write_layer(writes) {
            Ok(layer) => layer,
            Err(error) => {
                tracing::error!(%error, "refusing the spawn: its read-only workspace cannot be held");
                refuse(cmd);
                return SpawnHardening::Unhardened(Unhardened::Refused);
            }
        };
        match self.posture {
            Posture::Unsandboxed => {
                // The bare tier's sweep (#3461), and, under a read-only
                // workspace, the write layer with it and nothing else.
                let hold = layer.hold();
                match (hold, imp::sweep_inherited(cmd, layer)) {
                    (WorkspaceHold::Writable, Hook::Installed | Hook::NoneOnThisPlatform) => {
                        SpawnHardening::Unhardened(Unhardened::DeclaredBareTier)
                    }
                    (WorkspaceHold::ReadOnly { abi }, Hook::Installed) => {
                        SpawnHardening::Unhardened(Unhardened::BareTierWorkspaceReadOnly { abi })
                    }
                    (WorkspaceHold::ReadOnly { .. }, Hook::NoneOnThisPlatform) => {
                        SpawnHardening::Unhardened(Unhardened::Refused)
                    }
                }
            }
            Posture::Restricted(filter) => Self::restrict(
                cmd,
                Isolation::None,
                filter,
                FilesystemConfinement::NotApplied,
                layer,
                rlimits,
                syscalls,
            ),
            Posture::DropTo(uid, filter, filesystem) => {
                // In its own PID namespace the drop follows the mount, in the hook.
                let isolation = match pids {
                    PidNamespace::Own => Isolation::PidnsThenDrop { uid, gid: uid },
                    PidNamespace::Shared => {
                        imp::drop_to(cmd, uid);
                        Isolation::None
                    }
                };
                Self::restrict(cmd, isolation, filter, filesystem, layer, rlimits, syscalls)
            }
            Posture::Isolated { uid, gid } => Self::restrict(
                cmd,
                Isolation::NetnsThenDrop {
                    uid,
                    gid,
                    parent: std::process::id(),
                },
                SyscallFilter::WorkloadDenylist,
                FilesystemConfinement::NotApplied,
                layer,
                rlimits,
                syscalls,
            ),
            // `placed` made this posture only for a spawn in its own PID
            // namespace, whose init writes the map: there is no shared-PID
            // form, so a caller that asks for one is refused, not degraded.
            Posture::DropToUserNetwork {
                uid,
                filesystem,
                inner_uid,
                loopback,
                bind,
            } => match pids {
                PidNamespace::Own => Self::restrict(
                    cmd,
                    Isolation::PidnsThenUserNetwork {
                        uid,
                        gid: uid,
                        inner_uid,
                        loopback,
                        bind,
                    },
                    SyscallFilter::WorkloadDenylist,
                    filesystem,
                    layer,
                    rlimits,
                    syscalls,
                ),
                PidNamespace::Shared => {
                    tracing::error!(
                        "refusing the spawn: a private user and network namespace is made only \
                         inside the workload's own PID namespace"
                    );
                    refuse(cmd);
                    SpawnHardening::Unhardened(Unhardened::Refused)
                }
            },
        }
    }

    /// Install the self-restriction hook and say what it does. The ONE place a
    /// [`Hardened`] is minted.
    fn restrict(
        cmd: &mut std::process::Command,
        isolation: Isolation,
        filter: SyscallFilter,
        filesystem: FilesystemConfinement,
        layer: WriteLayer<'_>,
        rlimits: AppliedRlimits,
        syscalls: SeccompPolicy,
    ) -> SpawnHardening {
        // What the filter the hook installs enforces, read off the same
        // `filter` the hook compiles from (ADR 0007 G-1).
        let installed = match filter {
            SyscallFilter::WorkloadDenylist => {
                InstalledFilter::WorkloadDenylist { derived: syscalls }
            }
            SyscallFilter::Unfiltered => InstalledFilter::Unfiltered,
        };
        let workspace = layer.hold();
        // Both read off the `isolation` the hook runs (ADR 0007 G-1).
        let pids = isolation.pids();
        let namespace = isolation.namespace();
        let workspace_bind = isolation.workspace_bind();
        match imp::install(cmd, isolation, filter, filesystem, layer, rlimits, syscalls) {
            Hook::Installed => SpawnHardening::Hardened(Hardened {
                rlimits,
                syscalls: installed,
                workspace,
                pids,
                namespace,
                workspace_bind,
            }),
            Hook::NoneOnThisPlatform => {
                SpawnHardening::Unhardened(Unhardened::NoHookOnThisPlatform)
            }
        }
    }

    /// Give `path` to the child's uid (non-recursive), so a dropped child can
    /// enter and write its working directory. A no-op unless this confinement
    /// drops.
    ///
    /// An ergonomic aid, not the security control — the uid drop is. Callers
    /// treat failure as non-fatal: it legitimately fails on a read-only
    /// scratch, where the child could not write regardless.
    ///
    /// # Errors
    /// The `chown` failure, for the caller to log.
    pub fn hand_over(&self, path: &Path) -> std::io::Result<()> {
        match self.drop_uid() {
            Some(uid) => imp::chown(path, uid),
            None => Ok(()),
        }
    }
}

/// What a spawn's confinement hook does to the child, as its launch receipt
/// states it (#2572).
///
/// The hardened case carries a [`Hardened`], which has a private field and is
/// minted only by [`ChildConfinement::apply`] when it installed the hook, so
/// the bare tier — or a platform with no hook — cannot claim it. Before this,
/// the receipt carried a `bool` the caller computed beside the spawn.
// Large on purpose, as `Posture`: `Hardened` carries the posture by value.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpawnHardening {
    /// Inherited fds above 2 close-on-exec, `no_new_privs`, the rlimits,
    /// and the syscall filter when the posture has one.
    Hardened(Hardened),
    /// No hook: the child is a plain process, and why.
    Unhardened(Unhardened),
}

impl SpawnHardening {
    /// Whether the hook was installed.
    #[must_use]
    pub fn is_hardened(&self) -> bool {
        match self {
            Self::Hardened(_) => true,
            Self::Unhardened(_) => false,
        }
    }

    /// How the child's workspace is held, as the receipt's preimage spells
    /// it (#2907), read off what [`ChildConfinement::apply`] installed: the
    /// one record of it. `refused` only for a spawn the hook fails, which
    /// never produces a receipt.
    #[must_use]
    pub fn workspace_canonical(&self) -> String {
        match self {
            Self::Hardened(h) => h.workspace.canonical(),
            Self::Unhardened(Unhardened::BareTierWorkspaceReadOnly { abi }) => {
                WorkspaceHold::ReadOnly { abi: *abi }.canonical()
            }
            Self::Unhardened(Unhardened::DeclaredBareTier | Unhardened::NoHookOnThisPlatform) => {
                WorkspaceHold::Writable.canonical()
            }
            Self::Unhardened(Unhardened::Refused) => "refused".to_string(),
        }
    }

    /// What the spawn does to the child's user and network namespaces, read
    /// off what [`ChildConfinement::apply`] installed (#3528). Without a hook
    /// nothing moves the child, so it keeps the runtime's; `Refused` never
    /// starts a child, so never reaches a receipt.
    #[must_use]
    pub fn namespace(&self) -> NamespaceSetup {
        match self {
            Self::Hardened(h) => h.namespace,
            Self::Unhardened(
                Unhardened::DeclaredBareTier
                | Unhardened::NoHookOnThisPlatform
                | Unhardened::BareTierWorkspaceReadOnly { abi: _ }
                | Unhardened::Refused,
            ) => NamespaceSetup::Runtime {},
        }
    }

    /// The read-only workspace bind the init made before it forked the
    /// workload (the launch receipt's `bind=`). Without a hook nothing binds.
    #[must_use]
    pub fn workspace_bind(&self) -> Option<WorkspaceBind> {
        match self {
            Self::Hardened(h) => h.workspace_bind,
            Self::Unhardened(_) => None,
        }
    }
}

/// The evidence that the confinement hook was installed, with which limits
/// and which syscall filter. Private fields: only [`ChildConfinement::apply`]
/// mints one (ADR 0007 C-1, C-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Hardened {
    rlimits: AppliedRlimits,
    syscalls: InstalledFilter,
    /// How the hook holds the workspace (#2907).
    workspace: WorkspaceHold,
    /// Whether the hook made the child a PID namespace (#3344).
    pids: PidNamespace,
    /// What the hook did to the child's user and network namespaces (#3528).
    namespace: NamespaceSetup,
    /// The read-only workspace bind the init made before the workload, if
    /// the spawn asked for one: the launch receipt's `bind=`.
    workspace_bind: Option<WorkspaceBind>,
}

impl Hardened {
    /// What the hook does to the child's user and network namespaces
    /// (#3528): the launch receipt's `ns=` and, through the supervisor's
    /// observation, the signed claim's `namespace`.
    #[must_use]
    pub fn namespace(&self) -> NamespaceSetup {
        self.namespace
    }

    /// How the hook holds the child's workspace (#2907).
    #[must_use]
    pub fn workspace(&self) -> WorkspaceHold {
        self.workspace
    }

    /// Whether the hook runs the child in its own PID namespace (#3344).
    #[must_use]
    pub fn pid_namespace(&self) -> PidNamespace {
        self.pids
    }

    /// The limits the hook sets.
    #[must_use]
    pub fn rlimits(&self) -> AppliedRlimits {
        self.rlimits
    }

    /// The syscall filter the hook installs.
    #[must_use]
    pub fn syscalls(&self) -> InstalledFilter {
        self.syscalls
    }
}

/// The syscall filter a hardened child runs under, as its launch receipt
/// states it (#2907): the ONE record of the pod's derived classes, written
/// where the hook that installs them reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum InstalledFilter {
    /// The workload denylist and, in the same program, the classes the pod's
    /// lattice denies.
    WorkloadDenylist {
        /// The derived classes, serialized as their names.
        derived: SeccompPolicy,
    },
    /// No filter: the declared bare tier's contract. The pod's derived
    /// classes are NOT applied, and this says so.
    Unfiltered,
}

impl InstalledFilter {
    /// The canonical spelling a receipt's hashed preimage carries.
    #[must_use]
    pub fn canonical(&self) -> String {
        match self {
            Self::WorkloadDenylist { derived } => format!("denylist+{}", derived.canonical()),
            Self::Unfiltered => "unfiltered".to_string(),
        }
    }
}

/// Why a spawn has no confinement hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unhardened {
    /// The declared bare host tier (`ContainmentMode::Unsandboxed` on a
    /// non-root runtime, explicitly opted in).
    DeclaredBareTier,
    /// A posture without a syscall filter on a platform that has no hook
    /// (a root runtime's `Unsandboxed` child off Linux): the uid drop
    /// happens, nothing else does.
    NoHookOnThisPlatform,
    /// The declared bare host tier, with a read-only workspace (#2907): the
    /// hook sets `no_new_privs` and installs the Landlock write layer at this
    /// ABI, and nothing else. No fd closing, no rlimits, no syscall filter.
    BareTierWorkspaceReadOnly {
        /// The kernel's Landlock ABI.
        abi: u32,
    },
    /// The hook fails the spawn before exec: the pod's read-only workspace
    /// cannot be held here (#2907). No child runs, so no receipt carries it.
    Refused,
}

/// Make the spawn fail before exec. `EOPNOTSUPP`, because std carries a
/// `pre_exec` error back by errno.
#[cfg(unix)]
fn refuse(cmd: &mut std::process::Command) {
    hook::pre_exec(cmd, || {
        Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    });
}

/// Whether `imp::install` put a hook on the command. Each platform's `imp`
/// returns one of the two, so the other is dead there.
enum Hook {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Installed,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    NoneOnThisPlatform,
}

/// What the runtime did to keep its own children out of it (#3461).
///
/// A child that shares the runtime's uid (the declared bare tier, or a
/// `Restricted` child of a non-root runtime) can open
/// `/proc/<runtime>/environ`, `mem` and `fd/*`. [`seal_runtime`] makes the
/// process non-dumpable, so the kernel refuses those files and `ptrace` to
/// every process without `CAP_SYS_PTRACE`. (Descriptors are the spawn's
/// half: every posture on Linux, the bare tier included, marks those above
/// stdio close-on-exec in the child.)
///
/// Evidence (ADR 0007 C-1): [`Self::environment`] answers
/// [`EnvironmentReach::ClosedToSameUid`] only for a value [`seal_runtime`]
/// minted after the kernel confirmed the seal. [`Self::unsealed`] claims
/// nothing, so a caller can always hold the weaker value.
#[derive(Debug)]
pub struct RuntimeSeal {
    /// True only when the kernel confirmed the process non-dumpable.
    sealed: bool,
}

/// Whether a process at the runtime's own uid can read the runtime's
/// environment and memory. A process at another non-root uid never can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentReach {
    /// The runtime is non-dumpable: `/proc/<pid>/environ` and `mem` refuse
    /// a same-uid process.
    ClosedToSameUid,
    /// Nothing keeps a same-uid process out (no seal, or a platform where
    /// the environment of a same-uid process is readable regardless).
    OpenToSameUid,
}

impl RuntimeSeal {
    /// A value that claims no seal: what a platform without one holds.
    #[must_use]
    pub fn unsealed() -> Self {
        Self { sealed: false }
    }

    /// What a same-uid child can read of this process.
    #[must_use]
    pub fn environment(&self) -> EnvironmentReach {
        if self.sealed {
            EnvironmentReach::ClosedToSameUid
        } else {
            EnvironmentReach::OpenToSameUid
        }
    }
}

/// Seal this process against its own children; see [`RuntimeSeal`]. Call it
/// first, before the process reads a secret or spawns anything.
///
/// # Errors
/// On Linux, the kernel's errno when it refused, or an
/// [`std::io::ErrorKind::Other`] error when the process still reads as
/// dumpable afterwards. Off Linux nothing is attempted and the answer is
/// [`RuntimeSeal::unsealed`].
pub fn seal_runtime() -> std::io::Result<RuntimeSeal> {
    imp::seal_self().map(|sealed| RuntimeSeal { sealed })
}

/// The runtime's own uid.
///
/// Read through `std` (the owner of `/proc/self`) so this needs neither
/// `unsafe` nor a new dependency. Where there is no procfs it falls back to
/// the owner of the working directory, and failing both, `u32::MAX`.
///
/// Both directions of a wrong answer fail closed. Reading a root runtime as
/// non-root makes every separated spawn a
/// [`NucleusError::ChildSeparationUnavailable`] refusal; reading a non-root
/// runtime as root declares a uid change the kernel then refuses (`EPERM`),
/// so the spawn fails. Neither runs a separated child at the runtime's uid.
#[must_use]
pub fn runtime_uid() -> u32 {
    imp::runtime_uid()
}

#[cfg(unix)]
mod uid {
    use std::os::unix::process::CommandExt;
    use std::path::Path;

    pub(super) fn drop_to(cmd: &mut std::process::Command, uid: u32) {
        // gid alongside uid, so the child does not keep root's primary gid.
        cmd.uid(uid);
        cmd.gid(uid);
    }

    pub(super) fn chown(path: &Path, uid: u32) -> std::io::Result<()> {
        std::os::unix::fs::chown(path, Some(uid), Some(uid))
    }

    pub(super) fn runtime_uid() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .or_else(|_| std::fs::metadata("."))
            .map(|m| m.uid())
            // Neither stat-able: say "not root", the answer that cannot drop
            // and so cannot be wrong in the dangerous direction.
            .unwrap_or(u32::MAX)
    }
}

// The crate denies `unsafe_code` globally. This module and `imp` (Linux) are
// the audited exceptions, with one `unsafe` block each: the hook install here,
// and the child-side syscall sequence there.
#[cfg(unix)]
#[allow(unsafe_code)]
mod hook {
    use std::os::unix::process::CommandExt;

    /// The ONE place this module installs a `pre_exec` hook.
    ///
    /// Contract, which every caller in this file honours: `hook` runs in the
    /// forked child before exec, so it must be async-signal-safe: raw
    /// syscalls only, no allocation, no locks. Its callers are
    /// `imp::harden_child` (Linux) and the non-Linux refusal, which returns a
    /// constant error.
    pub(super) fn pre_exec<F>(cmd: &mut std::process::Command, hook: F)
    where
        F: FnMut() -> std::io::Result<()> + Send + Sync + 'static,
    {
        // SAFETY: per the contract above, `hook` performs only
        // async-signal-safe syscalls and does not allocate.
        unsafe {
            cmd.pre_exec(hook);
        }
    }
}

#[cfg(target_os = "linux")]
// The crate denies `unsafe_code` globally; this module is an audited
// exception. Child-side hardening is intrinsically `unsafe` FFI: it calls
// `close_range`/`prctl`/`setrlimit`, which must be async-signal-safe. One
// `unsafe` block: the syscall sequence. The hook install is `hook::pre_exec`.
#[allow(unsafe_code)]
mod imp;

#[cfg(all(unix, not(target_os = "linux")))]
mod imp {
    use portcullis::SeccompPolicy;

    pub(super) use super::uid::{chown, drop_to, runtime_uid};
    use super::{
        AppliedRlimits, FilesystemConfinement, Hook, Isolation, SyscallFilter, WriteLayer,
    };

    /// No seal off Linux (#3461): there is no `PR_SET_DUMPABLE`, and a
    /// same-uid process can read another's environment regardless, so the
    /// runtime says so (`false`) rather than claiming one. `Result` for one
    /// signature with the Linux seal, which can fail.
    pub(super) fn seal_self() -> std::io::Result<bool> {
        Ok(false)
    }

    /// No sweep off Linux: there is no hook here for the bare tier, and
    /// installing the refusing one would refuse every bare spawn.
    ///
    /// A read-only workspace (#2907) cannot be held here either, so that
    /// spawn is refused rather than run with its workspace writable.
    pub(super) fn sweep_inherited(cmd: &mut std::process::Command, layer: WriteLayer<'_>) -> Hook {
        match layer {
            WriteLayer::None => {}
            WriteLayer::ReadOnly { .. } => super::refuse(cmd),
        }
        Hook::NoneOnThisPlatform
    }

    /// No `close_range`/`prctl`/seccomp off Linux. `HostHardened` is refused
    /// before any spawn there (`attest_containment`), and the guest is Linux.
    /// A posture that requires the syscall filter cannot have it here, so its
    /// spawn fails rather than running unfiltered (ADR 0007 A-1).
    ///
    /// Landlock likewise: the probe answers `Unavailable` off Linux, so a
    /// `Landlock` posture cannot be decided here, and if one were, it refuses.
    ///
    /// No limit is set here either, so nothing this returns claims a hook
    /// (`rlimits` is unused off Linux). A pod's derived classes ride on the
    /// denylist's filter, which refuses here, so they are never silently
    /// dropped either.
    pub(super) fn install(
        cmd: &mut std::process::Command,
        isolation: Isolation,
        filter: SyscallFilter,
        filesystem: FilesystemConfinement,
        layer: WriteLayer<'_>,
        _rlimits: AppliedRlimits,
        _syscalls: SeccompPolicy,
    ) -> Hook {
        let landlock_required = match (filesystem, layer) {
            (FilesystemConfinement::Landlock { .. }, _) | (_, WriteLayer::ReadOnly { .. }) => true,
            (
                FilesystemConfinement::Waived { .. } | FilesystemConfinement::NotApplied,
                WriteLayer::None,
            ) => false,
        };
        // A network namespace exists only on Linux: an isolated service is
        // refused here like a filter is.
        let isolated = match isolation {
            Isolation::None => false,
            Isolation::NetnsThenDrop {
                uid: _,
                gid: _,
                parent: _,
            }
            | Isolation::PidnsThenDrop { uid: _, gid: _ }
            | Isolation::PidnsThenUserNetwork {
                uid: _,
                gid: _,
                inner_uid: _,
                loopback: _,
                bind: _,
            } => true,
        };
        match (filter, landlock_required || isolated) {
            (SyscallFilter::Unfiltered, false) => {}
            (SyscallFilter::WorkloadDenylist, _) | (SyscallFilter::Unfiltered, true) => {
                // std transports a pre_exec error by errno; a bare ErrorKind loses
                // its identity and arrives in the parent as EINVAL.
                super::hook::pre_exec(cmd, || {
                    Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
                });
            }
        }
        Hook::NoneOnThisPlatform
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod user_network_tests;
