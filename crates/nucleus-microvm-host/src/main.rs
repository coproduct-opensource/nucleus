//! `nucleus-hostctl`: the host side of running nucleus microVMs.
//!
//! - `run-node [args...]` is the Linux container PID-1 entrypoint. It moves
//!   itself into a cgroup leaf before replacing itself with nucleus-node.
//! - `conform --envelope apple-container|metal [--kernel-release R] [--sign KEY]`
//!   probes this host against the host contract for its envelope, prints the
//!   probe record (signed when a key is given), and exits non-zero on a breach.
//! - `probe` prints a JSON report of what this host provides and exits non-zero
//!   when a microVM cannot launch here.
//! - `seed <tree> <image> --owner UID:GID --jailer-uid UID --jailer-gid GID
//!   [--free-mib N]` builds a workspace scratch image, every entry owned by the
//!   workload, hands the image file to the node's jail user, and prints its
//!   `sha-256:` digest. The jailer flags read the node's own environment
//!   variables (`NUCLEUS_JAILER_UID`/`_GID`).
//! - `harvest <image> <out>` replays the image's journal and copies its tree out.
//! - `relay --listen <addr> --to <loopback addr>` forwards TCP to a pod's proxy
//!   until the proxy is gone.
//! - `public-key <key-file>` exports an existing Ed25519 key's public half.
//! - `input-manifest --out <file>` measures the image's installed binaries,
//!   guest kernel and rootfs into a new host input manifest. The release image
//!   recipe runs it as a build step.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::unreachable,
        clippy::todo
    )
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use nucleus_microvm_host::contract;
use nucleus_microvm_host::contract::HostContract;
use nucleus_microvm_host::ext4::RootOwner;
use nucleus_microvm_host::jail_user::{self, JailUser, NonRootUid};
#[cfg(target_os = "linux")]
use nucleus_microvm_host::probe::HostRequirement;
use nucleus_microvm_host::probe::{self, kvm::Kvm};
use nucleus_microvm_host::{relay, workspace};
#[cfg(target_os = "linux")]
use serde::Serialize;

mod public_key;
#[cfg(target_os = "linux")]
mod signing_key;

#[derive(Parser, Debug)]
#[command(
    name = "nucleus-hostctl",
    about = "Host side of running nucleus microVMs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Export only the public Ed25519 key as hex for independent enrollment.
    /// Run on the trusted host; never copy its private key to a verifier.
    PublicKey {
        /// Existing unencrypted PKCS#8 DER key. Never created or rotated.
        key_file: PathBuf,
    },
    /// Container PID-1 entrypoint: prepare cgroup v2, then exec nucleus-node.
    RunNode {
        /// Arguments passed unchanged to nucleus-node.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// Probe this host against the host contract for its envelope and print the
    /// probe record; non-zero exit when the host breaches it.
    Conform {
        #[arg(long, value_enum)]
        envelope: EnvelopeArg,
        /// The kernel release a metal host's image pins. Required for `metal`;
        /// refused for `apple-container`, whose kernel is the pinned L1 kernel.
        #[arg(long)]
        kernel_release: Option<String>,
        /// An existing Ed25519 PKCS#8 key to sign the record with.
        #[arg(long)]
        sign: Option<PathBuf>,
    },
    /// Report what this host provides; non-zero exit when a microVM cannot launch.
    Probe {
        /// Also require what a pod with a `network` block needs (CAP_NET_ADMIN).
        #[arg(long)]
        network: bool,
    },
    /// Build an ext4 workspace image from a directory and print its digest.
    Seed {
        tree: PathBuf,
        image: PathBuf,
        /// The workload's `uid:gid`; every seeded entry is owned by it. No
        /// default: the node decides the workload uid, and a second copy of
        /// that number here would drift from it.
        #[arg(long, value_parser = parse_owner)]
        owner: RootOwner,
        /// The uid the node's jailed VMM drops to: the node's own
        /// `--jailer-uid`, read from the same variable. The image FILE is
        /// handed to it, because the node will not chown a disk the guest
        /// writes through (#3152). No default, for the same reason as `owner`.
        #[arg(long, env = jail_user::UID_ENV)]
        jailer_uid: NonRootUid,
        /// The gid the node's jailed VMM drops to (the node's `--jailer-gid`).
        #[arg(long, env = jail_user::GID_ENV)]
        jailer_gid: u32,
        /// Free space beyond the tree's own size, in MiB.
        #[arg(long, default_value_t = 1024)]
        free_mib: u32,
    },
    /// Replay an image's journal and copy its tree into an empty directory.
    Harvest { image: PathBuf, out: PathBuf },
    /// Measure the installed host inputs into a new manifest at `out`: every
    /// release host binary in the image's bin dir, and the guest kernel (which
    /// must be the pinned one) and rootfs. Refuses an existing file.
    InputManifest {
        #[arg(long)]
        out: PathBuf,
    },
    /// Forward TCP from `listen` to a pod proxy on loopback until it is gone.
    Relay {
        #[arg(long)]
        listen: SocketAddr,
        /// Must be a loopback address: the relay is not a general proxy.
        #[arg(long)]
        to: SocketAddr,
        /// How often, in seconds, an idle relay checks its target.
        #[arg(long, default_value_t = 2)]
        liveness_secs: u64,
        /// New readiness file, written only after this relay owns its listener
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
}

/// The envelope a host was launched in, as the operator names it.
#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum EnvelopeArg {
    AppleContainer,
    Metal,
}

/// One unmet requirement, as printed.
#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct Unmet {
    what: &'static str,
    because: &'static str,
    remedy: &'static str,
}

#[cfg(target_os = "linux")]
impl From<&HostRequirement> for Unmet {
    fn from(r: &HostRequirement) -> Self {
        Unmet {
            what: r.what,
            because: r.because,
            remedy: r.remedy,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct Report {
    kvm: Kvm,
    /// What a launch needs and this host lacks. Non-empty means refuse.
    launch_unmet: Vec<Unmet>,
    /// Hardening for cross-pod sharing that this host lacks. Informational.
    sharing_unmet: Vec<Unmet>,
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::PublicKey { key_file } => match public_key::read(&key_file) {
            Ok(key) => {
                println!("{}", hex::encode(key.as_bytes()));
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        Command::RunNode { args } => match nucleus_microvm_host::node_entrypoint::run(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&format!("preparing container node: {e}")),
        },
        Command::Conform {
            envelope,
            kernel_release,
            sign,
        } => run_conform(envelope, kernel_release.as_deref(), sign.as_deref()),
        Command::Probe { network } => run_probe(network),
        Command::Seed {
            tree,
            image,
            owner,
            jailer_uid,
            jailer_gid,
            free_mib,
        } => {
            let jail = JailUser {
                uid: jailer_uid.get(),
                gid: jailer_gid,
            };
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return fail(&format!("starting a runtime: {e}")),
            };
            match rt.block_on(workspace::seed(&tree, &image, owner, jail, free_mib)) {
                Ok(digest) => {
                    println!("{}", digest.as_str());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Command::Harvest { image, out } => match workspace::harvest(&image, &out) {
            Ok(()) => {
                eprintln!("harvested {}", out.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e.to_string()),
        },
        Command::InputManifest { out } => run_input_manifest(&out),
        Command::Relay {
            listen,
            to,
            liveness_secs,
            ready_file,
        } => run_relay(listen, to, Duration::from_secs(liveness_secs), ready_file),
    }
}

fn run_input_manifest(out: &std::path::Path) -> ExitCode {
    use nucleus_microvm_host::input_manifest;
    use nucleus_spec::{microvm_host as pins, tier2_artifacts};
    let measured = input_manifest::measure_installed(
        std::path::Path::new(pins::BIN_DIR),
        std::path::Path::new(tier2_artifacts::HOST_ARTIFACTS_DIR),
        pins::RELEASE_HOST_BINARIES,
        std::env::consts::ARCH,
    )
    .and_then(|manifest| input_manifest::write_new(&manifest, out).map(|()| manifest));
    match measured {
        Ok(manifest) => {
            eprintln!(
                "nucleus-hostctl: wrote {} ({} inputs)",
                out.display(),
                manifest.files.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

fn run_relay(
    listen: SocketAddr,
    to: SocketAddr,
    liveness: Duration,
    ready_file: Option<PathBuf>,
) -> ExitCode {
    if !to.ip().is_loopback() {
        return fail(&format!(
            "refusing to relay to {to}: not a loopback address"
        ));
    }
    let listener = match std::net::TcpListener::bind(listen) {
        Ok(l) => l,
        Err(e) => return fail(&format!("binding {listen}: {e}")),
    };
    if let Some(path) = ready_file {
        if let Err(error) = relay::announce_bound(&listener, to, &path) {
            return fail(&format!("announcing relay readiness: {error}"));
        }
    }
    match relay::serve(listener, to, liveness) {
        relay::RelayEnd::TargetGone => {
            eprintln!("nucleus-hostctl relay: {to} is gone; stopping");
            ExitCode::SUCCESS
        }
        end @ relay::RelayEnd::ListenerFailed(_) => fail(&end.to_string()),
    }
}

#[cfg(target_os = "linux")]
fn run_probe(network: bool) -> ExitCode {
    let unmet = |reqs: &[HostRequirement]| -> Vec<Unmet> {
        probe::unmet(reqs, probe::observe)
            .iter()
            .map(Unmet::from)
            .collect()
    };
    let report = Report {
        kvm: probe::kvm::probe(),
        launch_unmet: unmet(&probe::requirements(network)),
        sharing_unmet: unmet(&probe::sharing_requirements()),
    };
    let ready = report.kvm.is_usable() && report.launch_unmet.is_empty();
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(e) => return fail(&format!("serialising the report: {e}")),
    }
    if ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The requirements are observed on Linux only. Reporting them as met or unmet
/// here would be a guess, so the probe refuses to answer rather than print one.
#[cfg(not(target_os = "linux"))]
fn run_probe(_network: bool) -> ExitCode {
    fail(&format!(
        "probe observes a Linux host; this is {} ({})",
        std::env::consts::OS,
        match probe::kvm::probe() {
            Kvm::Unusable { reason } => reason,
            other => format!("{other:?}"),
        }
    ))
}

/// The contract for `envelope`. The Mac's kernel is pinned; metal's must be named.
fn contract_for(
    envelope: EnvelopeArg,
    kernel_release: Option<&str>,
) -> Result<HostContract, String> {
    match (envelope, kernel_release) {
        (EnvelopeArg::AppleContainer, None) => Ok(HostContract::apple_container()),
        (EnvelopeArg::AppleContainer, Some(_)) => {
            Err("apple-container runs the pinned L1 kernel; --kernel-release is for metal".into())
        }
        (EnvelopeArg::Metal, Some(release)) => HostContract::metal(release),
        (EnvelopeArg::Metal, None) => {
            Err("metal needs --kernel-release: the release its image pins".into())
        }
    }
}

#[cfg(target_os = "linux")]
fn run_conform(
    envelope: EnvelopeArg,
    kernel_release: Option<&str>,
    sign: Option<&std::path::Path>,
) -> ExitCode {
    let contract = match contract_for(envelope, kernel_release) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let issued_at = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(e) => return fail(&format!("the clock is before 1970: {e}")),
    };
    let body = contract::ProbeBody::new(contract, contract::observe(), issued_at);
    let conforms = body.breaches.is_empty();
    let printed = match sign {
        Some(path) => signing_key::read(path)
            .and_then(|key| contract::sign(&body, &key).map_err(|e| e.to_string()))
            .and_then(|signed| serde_json::to_string(&signed).map_err(|e| e.to_string())),
        None => serde_json::to_string_pretty(&body).map_err(|e| e.to_string()),
    };
    match printed {
        Ok(json) => println!("{json}"),
        Err(e) => return fail(&format!("recording the probe: {e}")),
    }
    for breach in &body.breaches {
        eprintln!("nucleus-hostctl: breach: {breach}");
    }
    if conforms {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The contract is observed on Linux only, as `probe` is.
#[cfg(not(target_os = "linux"))]
fn run_conform(
    envelope: EnvelopeArg,
    kernel_release: Option<&str>,
    _sign: Option<&std::path::Path>,
) -> ExitCode {
    if let Err(e) = contract_for(envelope, kernel_release) {
        return fail(&e);
    }
    fail(&format!(
        "conform observes a Linux host; this is {}",
        std::env::consts::OS
    ))
}

/// `uid:gid`, both decimal.
fn parse_owner(s: &str) -> Result<RootOwner, String> {
    let (uid, gid) = s
        .split_once(':')
        .ok_or_else(|| format!("{s:?} is not uid:gid"))?;
    let num = |n: &str| {
        n.parse::<u32>()
            .map_err(|e| format!("{n:?} in {s:?} is not a uid/gid: {e}"))
    };
    Ok(RootOwner {
        uid: num(uid)?,
        gid: num(gid)?,
    })
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("nucleus-hostctl: {msg}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_envelope_decides_whether_a_kernel_release_may_be_named() {
        assert!(contract_for(EnvelopeArg::AppleContainer, None).is_ok());
        assert!(contract_for(EnvelopeArg::AppleContainer, Some("6.18.35")).is_err());
        assert!(contract_for(EnvelopeArg::Metal, None).is_err());
        assert!(contract_for(EnvelopeArg::Metal, Some("6.12.40")).is_ok());
    }

    #[test]
    fn node_flags_are_forwarded_without_becoming_hostctl_options() {
        let cli = Cli::try_parse_from([
            "nucleus-hostctl",
            "run-node",
            "--listen",
            "127.0.0.1:8080",
            "--broker-enforcing",
        ])
        .expect("node arguments");
        match cli.command {
            Command::RunNode { args } => {
                assert_eq!(args, ["--listen", "127.0.0.1:8080", "--broker-enforcing",])
            }
            other => panic!("{other:?}"),
        }
    }

    /// The jail user's uid is the node's `NonRootUid`: seed cannot hand a disk
    /// to root as the "jail" user, which the node never drops to.
    #[test]
    fn seed_takes_the_jail_user_as_the_node_types_it() {
        let parse = |uid: &str| {
            Cli::try_parse_from([
                "nucleus-hostctl",
                "seed",
                "tree",
                "ws.ext4",
                "--owner",
                "65534:65534",
                "--jailer-uid",
                uid,
                "--jailer-gid",
                "100",
            ])
        };
        assert!(parse("0").is_err());
        match parse("123").expect("parses").command {
            Command::Seed {
                jailer_uid,
                jailer_gid,
                ..
            } => assert_eq!((jailer_uid.get(), jailer_gid), (123, 100)),
            other => panic!("{other:?}"),
        }
    }
}
