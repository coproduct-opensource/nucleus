//! Identity management integration for nucleus-node.
//!
//! This module integrates the nucleus-identity crate to provide SPIFFE-based
//! workload identity for Firecracker VMs.
//!
//! # Launch Attestation
//!
//! When a Firecracker VM is launched, the identity manager can compute
//! launch attestation based on the kernel, rootfs, and config hashes.
//! This attestation is embedded in the SPIFFE certificate as an X.509
//! extension, enabling verifiers to ensure the workload is running in
//! an attested environment.

use nucleus_identity::{
    CaClient, Identity, LaunchAttestation, SecretManager, SelfSignedCa, VmRegistry,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, info};
use uuid::Uuid;

/// Identity manager for the node daemon.
///
/// Wraps the SecretManager to provide SPIFFE identities to Firecracker VMs, served
/// over each pod's own vsock bridge.
#[derive(Clone)]
pub struct IdentityManager {
    /// The secret manager for certificate operations.
    secret_manager: Arc<SecretManager<Arc<dyn CaClient>>>,
    /// The CA client (needed for trust bundle access). Held as `dyn` so the node is
    /// not monomorphized to one CA type — a future hardware-rooted or SPIRE-issued
    /// root can be injected via [`IdentityManager::with_ca`].
    ca: Arc<dyn CaClient>,
    /// Registry mapping pod IDs to their SPIFFE identities.
    vm_registry: Arc<VmRegistry>,
    /// Trust domain for this node.
    trust_domain: String,
    /// Registry mapping pod IDs to their launch attestations.
    attestation_registry: Arc<RwLock<HashMap<String, LaunchAttestation>>>,
    /// Launch attestations already computed, by the identity of the files they attest.
    ///
    /// The attestation hashes the kernel and the rootfs, and the rootfs is the prepared gate
    /// image: 8 GiB. Every pod recomputed it. Measured on the builder 2026-09-19 across 74 real
    /// pods, the gap from `attestation.hash` to `cert.issue` was a median 4.6 s and a maximum of
    /// 16.0 s, which for an eleven-step gate is about 51 s spent re-deriving the digest of an
    /// immutable, content-addressed file that had not changed between one pod and the next.
    ///
    /// The key is the file's identity as the kernel reports it -- device, inode, size and mtime,
    /// for both files, with the config bytes -- so a replaced or rewritten image is a different
    /// key and is hashed again. The cache lives only as long as this process: a node restart
    /// re-hashes everything, which is the same "verify once per boot" scope the gatehouse
    /// controller uses for the same file, and it means there is no on-disk artifact for anyone
    /// to forge.
    /// Default certificate TTL.
    // Reached only from the Firecracker spawn path, which is `cfg(target_os = "linux")`.
    // On other hosts it is genuinely dead, and CI builds release binaries with
    // `RUSTFLAGS=-D warnings` (setup-rust-toolchain's default), so the warning is an
    // error that fails the macOS release job.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    cert_ttl: Duration,
    /// Base directory holding each pod's node-side state (`<dir>/<pod_id>/…`),
    /// where the node records `mediator-pubkey.hex` when it mints the pod's
    /// mediation key. When set, an attested SVID also carries a mediator-key
    /// binding extension (OID .1.4) bound to that key, so a relying party can
    /// require the pod's forensic receipts to be signed by exactly it. `None`
    /// leaves SVIDs unbound (attestation only) — a graceful default, not a
    /// failure.
    mediation_binding_dir: Option<std::path::PathBuf>,
    /// What roots each measured launch this node issues: the CA alone, or also
    /// the node's TPM, which quotes each issue's key and measurement (ADR 0016
    /// D2). Set from the node's platform evidence source at start-up.
    launch_rooting: nucleus_identity::LaunchRooting,
}

impl IdentityManager {
    /// Creates a new identity manager with a self-signed CA.
    ///
    /// **The CA root this mints is EPHEMERAL** — a fresh key generated in
    /// memory, gone on process exit. Every SVID this CA issues stops
    /// verifying the moment the process restarts, because a new root is not
    /// the same trust anchor as the old one. Fine for a short-lived process
    /// (a test, a one-shot CLI invocation); wrong for a node daemon, which is
    /// why [`Self::new_with_persistent_ca`] exists. For production, this
    /// should eventually be replaced with a SPIRE CA client.
    ///
    /// The node binary itself now calls only `new_with_persistent_ca`, so
    /// this is unreachable outside `#[cfg(test)]` — where the ~20 call sites
    /// in this file and `workload_api_vsock.rs` are. Kept as the ergonomic
    /// constructor for test setup that does not want a tempdir per case.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(trust_domain: impl Into<String>, cert_ttl: Duration) -> Result<Self, String> {
        let trust_domain = trust_domain.into();
        let ca: Arc<dyn CaClient> = Arc::new(
            SelfSignedCa::new(&trust_domain)
                .map_err(|e| format!("failed to create self-signed CA: {e}"))?,
        );
        Ok(Self::with_ca(trust_domain, cert_ttl, ca))
    }

    /// Creates an identity manager whose CA root survives a process restart.
    ///
    /// Loads the root from `ca_dir` (`ca-cert.pem` + `ca-key.pem`), or mints
    /// and persists a fresh one on first run — see
    /// [`SelfSignedCa::load_or_create`] for the persistence contract,
    /// including why a corrupt or partial pair is a hard error rather than a
    /// silent regeneration.
    ///
    /// This is the constructor the node daemon uses. [`Self::new`] remains
    /// for short-lived callers (tests, one-shot CLI invocations) that do not
    /// need the root to outlive the process.
    pub fn new_with_persistent_ca(
        trust_domain: impl Into<String>,
        cert_ttl: Duration,
        ca_dir: &std::path::Path,
    ) -> Result<Self, String> {
        let trust_domain = trust_domain.into();
        let ca: Arc<dyn CaClient> = Arc::new(
            SelfSignedCa::load_or_create(&trust_domain, ca_dir)
                .map_err(|e| format!("failed to load or create persistent CA: {e}"))?,
        );
        Ok(Self::with_ca(trust_domain, cert_ttl, ca))
    }

    /// Creates an identity manager backed by an arbitrary attestation root.
    ///
    /// [`Self::new`] uses a self-signed CA; this constructor lets a host inject any
    /// [`CaClient`] — a future hardware-rooted backend (TPM DevID, cloud KMS), a
    /// SPIRE-issued root, etc. — without the node being monomorphized to one CA type.
    /// The injected CA must override `sign_attested_csr` for attested SVIDs to carry
    /// a measurement; a CA that only signs plainly yields plain SVIDs (which an
    /// attesting relying party then refuses, fail-closed).
    pub fn with_ca(
        trust_domain: impl Into<String>,
        cert_ttl: Duration,
        ca: Arc<dyn CaClient>,
    ) -> Self {
        let trust_domain = trust_domain.into();
        let secret_manager = SecretManager::new(Arc::new(ca.clone()), cert_ttl);
        let vm_registry = Arc::new(RwLock::new(HashMap::new()));

        Self {
            secret_manager,
            ca,
            vm_registry,
            trust_domain,
            attestation_registry: Arc::new(RwLock::new(HashMap::new())),
            cert_ttl,
            mediation_binding_dir: None,
            launch_rooting: nucleus_identity::LaunchRooting::NodeCa,
        }
    }

    /// Roots every measured launch issued from here on as `rooting` says
    /// (ADR 0016 D2). Chainable, like [`Self::with_mediation_binding_dir`].
    #[must_use]
    pub fn with_launch_rooting(mut self, rooting: nucleus_identity::LaunchRooting) -> Self {
        self.launch_rooting = rooting;
        self
    }

    /// Sets the base directory (`<dir>/<pod_id>/mediator-pubkey.hex`) from which an
    /// attested SVID's mediator-key binding is read at issuance. Chainable so the
    /// node can wire it at construction; absent, SVIDs are attestation-only.
    #[must_use]
    pub fn with_mediation_binding_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.mediation_binding_dir = Some(dir);
        self
    }

    /// The mediator-key binding for a pod: `SHA-256` of the Ed25519 public key the
    /// node minted for it, read from `mediator-pubkey.hex`. `None` when no binding
    /// dir is configured or the file is absent/malformed — issuance then falls back
    /// to an attestation-only SVID rather than failing.
    // Reached only from the Firecracker spawn path, which is `cfg(target_os = "linux")`.
    // On other hosts it is genuinely dead, and CI builds release binaries with
    // `RUSTFLAGS=-D warnings` (setup-rust-toolchain's default), so the warning is an
    // error that fails the macOS release job. Same pattern as `boot_trace`/`cgroup`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn mediation_binding_for(&self, pod_id: &str) -> Option<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let dir = self.mediation_binding_dir.as_ref()?;
        let hex = std::fs::read_to_string(dir.join(pod_id).join("mediator-pubkey.hex")).ok()?;
        let pubkey = hex::decode(hex.trim()).ok()?;
        if pubkey.len() != 32 {
            return None;
        }
        Some(Sha256::digest(&pubkey).into())
    }

    /// Returns the trust domain.
    #[allow(dead_code)]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Returns a reference to the CA client.
    pub fn ca(&self) -> &dyn CaClient {
        self.ca.as_ref()
    }

    /// Creates a SPIFFE identity for a pod.
    #[allow(dead_code)]
    pub fn identity_for_pod(
        &self,
        pod_id: Uuid,
        namespace: &str,
        service_account: &str,
    ) -> Identity {
        // Use the service account if provided, otherwise use pod ID
        let sa = if service_account.is_empty() {
            pod_id.to_string()
        } else {
            service_account.to_string()
        };
        Identity::new(&self.trust_domain, namespace, sa)
    }

    /// The node-assigned SPIFFE identity of a pod:
    /// `spiffe://<trust_domain>/ns/pods/sa/<pod_id>`.
    ///
    /// A pure function of the pod id — NOT of `spec.metadata`. A sub-pod
    /// spec is agent-authored, and deriving the identity from its
    /// namespace/name let a pod name itself into the orchestrator prefix
    /// `AuthorizationPolicy` grants full access to. `AuthorizationPolicy`'s
    /// pod class recognises exactly this shape, and
    /// `pod_authority::pod_spiffe_id` mints the same string for the
    /// certificate's leaf identity, so the SVID and the certificate agree.
    pub fn pod_identity(&self, pod_id: Uuid) -> Identity {
        Identity::new(&self.trust_domain, "pods", pod_id.to_string())
    }

    /// The node's own SPIFFE identity: `spiffe://<trust_domain>/ns/system/sa/node`.
    ///
    /// Stable across restarts by construction (it is a pure function of
    /// `trust_domain`, not of any generated material), so a certificate
    /// minted under it is reusable across a restart as long as the CA root
    /// is also persisted — see [`Self::new_with_persistent_ca`]. Namespace
    /// `system` / service account `node` deliberately does not collide with
    /// any pod identity (`identity_for_pod` uses the pod's own namespace) or
    /// with `AuthorizationPolicy`'s orchestrator/CI-CD prefixes in `auth.rs`,
    /// which describe CLIENTS this node accepts, not the node's own identity.
    pub fn node_identity(&self) -> Identity {
        Identity::node(&self.trust_domain).expect("the manager's trust domain is valid")
    }

    /// Fetches (minting and caching on first call) the node's own workload
    /// certificate, signed by this manager's CA. Reuses `SecretManager`'s
    /// existing cache and refresh machinery — same path pod certificates
    /// take, just for [`Self::node_identity`] instead of a pod's.
    ///
    /// This is what makes the node's own SVID as durable as the CA root
    /// itself: the identity is fixed, the CA persists (see
    /// [`Self::new_with_persistent_ca`]), so a certificate minted under it
    /// verifies across a restart for any peer that cached the CA's trust
    /// bundle — not just for the process that happened to mint it.
    pub async fn node_certificate(
        &self,
    ) -> Result<std::sync::Arc<nucleus_identity::WorkloadCertificate>, String> {
        self.fetch_certificate(&self.node_identity()).await
    }

    /// Builds a self-issued mTLS config for the node's HTTP API: the node's
    /// own certificate as server identity, and this CA's trust bundle as the
    /// root a client certificate must chain to.
    ///
    /// Unlike [`crate::grpc_tls::GrpcTlsConfig::from_node_identity`]
    /// (server-only), this is full mTLS: `nucleus_identity::mtls::MtlsListener`
    /// always requires a client certificate (`TlsServerConfig::build_acceptor`
    /// builds its verifier without `allow_unauthenticated`) — so a caller with
    /// no SVID cannot connect at all. This was gated behind an opt-in
    /// `--http-mtls-self-issued` flag until the CLI had an SVID of its own // hmac-allow: historical, flag removed by Move B
    /// to present (Move A step 5); Move B made it the unconditional default
    /// once that precondition held and deleted the flag along with the
    /// HMAC fallback it used to leave in place. Using THIS manager's own CA
    /// as the trust root (rather than requiring separately-provisioned
    /// trust-bundle files, as the tool-proxy's `--trust-bundle` does) is
    /// deliberate: the CLI's SVID is issued by this same CA, so no further
    /// wiring is needed here for the trust relationship to already be correct.
    pub async fn self_issued_http_mtls_config(
        &self,
    ) -> Result<nucleus_identity::mtls::MtlsConfig, String> {
        let cert = self.node_certificate().await?;
        let trust_bundle = self.ca().trust_bundle().clone();
        Ok(nucleus_identity::mtls::MtlsConfig::new(
            (*cert).clone(),
            trust_bundle,
        ))
    }

    /// Wraps `tcp_listener` in a self-issued mTLS listener built from
    /// [`Self::self_issued_http_mtls_config`]. What `http_serve::serve` uses
    /// to build the transport before `axum::serve` runs (unconditionally,
    /// since Move B — see this fn's own doc comment) — kept here rather
    /// than inline in `main.rs`'s already-large boot sequence, since "how
    /// do I present myself over TLS" is this type's own responsibility, the
    /// same reasoning as [`Self::node_certificate`].
    pub async fn self_issued_http_mtls_listener(
        &self,
        tcp_listener: tokio::net::TcpListener,
    ) -> Result<
        (
            nucleus_identity::mtls::MtlsListener,
            std::sync::Arc<nucleus_identity::tls::RotatingServerCert>,
        ),
        String,
    > {
        let mtls_config = self.self_issued_http_mtls_config().await?;
        nucleus_identity::mtls::MtlsListener::new_rotating(tcp_listener, &mtls_config)
            .map_err(|e| format!("failed to create HTTP mTLS listener: {e}"))
    }

    /// The TTL this manager mints certificates with.
    ///
    /// Read by the HTTPS listener's rotation task to decide how often to rotate:
    /// the period has to be derived from the TTL, or a shorter
    /// `--identity-cert-ttl-secs` silently outruns a hardcoded interval.
    pub fn cert_ttl(&self) -> Duration {
        self.cert_ttl
    }

    /// Re-mints the node's own certificate and installs it on a live listener.
    ///
    /// The node's HTTPS listener used to hold the certificate it was built with
    /// for the life of the process, so the API became unreachable exactly
    /// `--identity-cert-ttl-secs` after start while the unit still reported
    /// healthy (#2722). `fetch_certificate` reads the same `SecretManager` cache
    /// `start_refresh_loop` keeps fresh, so this returns a rotated certificate
    /// without minting a second issuance path.
    pub async fn rotate_http_server_certificate(
        &self,
        resolver: &nucleus_identity::tls::RotatingServerCert,
    ) -> Result<(), String> {
        let cert = self.node_certificate().await?;
        resolver
            .replace(&cert)
            .map_err(|e| format!("failed to install rotated node certificate: {e}"))
    }

    /// Rebuild the VM registry from the pods already on disk.
    ///
    /// # Why derive instead of journalling
    ///
    /// A node restart used to orphan every running pod from the identity
    /// registry: `VmRegistry` is an in-memory `HashMap` and nothing repopulated
    /// it (#1641). The issue proposed appending each registration to a JSONL and
    /// replaying it, with deriving from pod state as the alternative.
    ///
    /// Derivation wins here, and not only for having fewer moving parts. A
    /// journal is a SECOND record of which pods exist, next to `state_dir/pods/`,
    /// which is already the first. Two records that must agree is the shape that
    /// drifts: a pod that dies leaves a stale line, a pod created between the
    /// append and the crash leaves none, and the journal is then confidently
    /// wrong in both directions. Deriving cannot disagree with the directory it
    /// reads. It is also what kubelet does — re-discover running pods from the
    /// runtime on restart rather than replay a log.
    ///
    /// Nothing new is written: `pod.yaml` is already persisted per pod, and the
    /// identity is a pure function of it plus the node's trust domain.
    ///
    /// # It restores identity RESOLUTION, not liveness
    ///
    /// A pod directory can outlive its microVM, so this may register an identity
    /// for a pod that is gone. That is deliberate, and the asymmetry is the
    /// argument: a stale entry is inert, because the key is the pod's UUID and
    /// nothing will ever present it again. A MISSING entry for a live pod is the
    /// actual defect — the pod cannot resolve its own identity. Erring toward
    /// registering is the fail-safe direction.
    ///
    /// Returns how many pods were restored.
    pub async fn rebuild_registry_from_disk(&self, state_dir: &std::path::Path) -> usize {
        let pods_dir = state_dir.join("pods");
        let Ok(mut entries) = tokio::fs::read_dir(&pods_dir).await else {
            return 0;
        };

        let mut restored = 0usize;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let dir = entry.path();
            let Some(pod_id) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                continue;
            };
            // A directory with no spec is not a pod this node launched.
            if tokio::fs::metadata(dir.join("pod.yaml")).await.is_err() {
                continue;
            }
            // A pod directory is named by the pod's UUID, and the identity is
            // a pure function of it (`pod_identity`) — the launch path and the
            // restore path cannot disagree because they call the same function
            // with the same input. A directory not named by a UUID is not a
            // pod this node launched.
            let Ok(uuid) = Uuid::parse_str(&pod_id) else {
                continue;
            };
            self.register_pod(pod_id, self.pod_identity(uuid)).await;
            restored += 1;
        }
        restored
    }

    /// Registers a pod's identity in the VM registry.
    #[allow(dead_code)]
    pub async fn register_pod(&self, connection_id: impl Into<String>, identity: Identity) {
        let mut registry = self.vm_registry.write().await;
        registry.insert(connection_id.into(), identity);
    }

    /// Unregisters a pod from the VM registry.
    ///
    /// Returns whether an entry was actually removed. `HashMap::remove` reports
    /// this and the result used to be discarded, which is precisely how the
    /// registry came to never drain: teardown removed by the pod's SPIFFE URI
    /// while registration inserted under the pod's UUID, the two never matched,
    /// and the no-op was invisible at every call site.
    ///
    /// `#[must_use]` so a caller cannot reintroduce that silence without saying
    /// so in the code. A wrong key is a bug either way; the difference is whether
    /// anyone finds out.
    #[must_use = "a false return means NOTHING was removed -- usually a wrong key"]
    #[allow(dead_code)]
    pub async fn unregister_pod(&self, connection_id: &str) -> bool {
        let mut registry = self.vm_registry.write().await;
        registry.remove(connection_id).is_some()
    }

    /// Keep the key available for retry if teardown times out waiting for the
    /// registry lock. Once removal returns, consume the key before any further
    /// await so a repeated teardown cannot remove a later registration.
    pub async fn release_registration(&self, registry_key: &mut Option<String>) -> Option<String> {
        if let Some(key) = registry_key.as_deref()
            && !self.unregister_pod(key).await
        {
            // Reachable only if the key drifted again. Worth a warning
            // rather than a silent no-op: a registry that does not drain is
            // what makes the Workload API's "exactly one identity is
            // registered" precondition permanently false.
            tracing::warn!(
                registry_key = %key,
                "pod teardown removed no identity registry entry -- the \
                 registration and removal keys have drifted apart"
            );
        }
        registry_key.take()
    }

    // `start_workload_api_server` was removed here, not merely left uncalled.
    //
    // It was the only thing that invoked `WorkloadApiServer::serve`, the
    // deprecated registry-lookup path that handed an arbitrary pod's SVID to any
    // local connector (#2197). Deleting it means the node cannot open that socket
    // by anyone re-adding a call site, which a commented-out invocation or an
    // unused function would still allow.

    /// Starts the certificate refresh loop in the background.
    #[allow(dead_code)]
    pub fn start_refresh_loop(&self) {
        let manager = self.secret_manager.clone();
        tokio::spawn(async move {
            manager.run_refresh_loop().await;
        });
    }

    /// Pre-fetches a certificate for the given identity.
    ///
    /// This is useful to warm the cache before the VM starts requesting certificates.
    #[allow(dead_code)]
    pub async fn prefetch_certificate(&self, identity: &Identity) -> Result<(), String> {
        self.secret_manager
            .fetch_certificate(identity)
            .await
            .map(|_| ())
            .map_err(|e| format!("failed to prefetch certificate: {e}"))
    }

    /// Fetches a certificate for the given identity, returning the certificate.
    ///
    /// Uses the cache if available, otherwise generates a new certificate.
    /// Live path: gRPC TLS setup (`main.rs`, unconditional since Move B)
    /// reaches this via [`Self::node_certificate`].
    pub async fn fetch_certificate(
        &self,
        identity: &Identity,
    ) -> Result<std::sync::Arc<nucleus_identity::WorkloadCertificate>, String> {
        self.secret_manager
            .fetch_certificate(identity)
            .await
            .map_err(|e| format!("failed to fetch certificate: {e}"))
    }

    /// The certificate of a launched pod, refused when no launch is registered
    /// for `identity`: the path that serves a pod its SVID never mints a plain
    /// one (ADR 0016 D5).
    pub async fn fetch_launch_certificate(
        &self,
        identity: &Identity,
    ) -> Result<std::sync::Arc<nucleus_identity::WorkloadCertificate>, String> {
        self.secret_manager
            .fetch_launch_certificate(identity)
            .await
            .map_err(|e| format!("failed to fetch certificate: {e}"))
    }

    /// Forgets a certificate for the given identity.
    ///
    /// Called when a pod is terminated to clean up cached certificates.
    #[allow(dead_code)]
    pub async fn forget_certificate(&self, identity: &Identity) {
        self.secret_manager.forget_certificate(identity).await;
    }

    /// Returns the trust bundle (root CA certificates).
    #[allow(dead_code)]
    /// The underlying certificate manager.
    ///
    /// Exposed so the SPIFFE Workload API service can source SVIDs from the
    /// SAME issuance and cache path as the JSON protocol, rather than opening a
    /// second one. Two issuance paths would be two things to keep conformant.
    pub fn secret_manager(&self) -> Arc<SecretManager<Arc<dyn CaClient>>> {
        self.secret_manager.clone()
    }

    pub fn trust_bundle(&self) -> &nucleus_identity::TrustBundle {
        self.ca.trust_bundle()
    }

    /// Computes and stores launch attestation for a pod.
    ///
    /// This should be called before launching a Firecracker VM to capture
    /// the integrity measurements of the kernel, rootfs, and configuration.
    ///
    /// `measured` carries the digests `image_identity::verify` ALREADY read, in the jail, after
    /// placement, and held to the pin. Passing them is not a cache: it is the same read, used
    /// once instead of thrown away and repeated. An artifact the spec did not pin is `None`
    /// there -- nothing read it -- so it is hashed here, because `None` means NOT MEASURED and
    /// never "assume it is fine".
    ///
    /// # Why there is no cache keyed on file identity
    ///
    /// There was one, added by #2972 and keyed on `dev:ino:size:mtime.nsec` of both files. Its
    /// commit message stated the property it rested on: "a replaced or rewritten image is a
    /// different key and is hashed again, which is the property that makes caching an
    /// attestation safe rather than convenient."
    ///
    /// That property does not hold. On 2026-09-21 a file in gatehouse's CI workspace was read
    /// back as 8 KiB of NUL bytes with its device, inode, size AND mtime all unchanged: ext4's
    /// delayed allocation had committed the inode when the VM was force-stopped and lost the
    /// data blocks. `git status` called the tree clean for the same reason -- git's index is a
    /// stat cache too (gatehouse F-161). Nanosecond mtime does not help, because the file was
    /// never rewritten after the inode was committed.
    ///
    /// So stat is not a content proxy, and this is the worst place to assume it is: the
    /// attestation goes into the pod's certificate and is what a relying party reads to learn
    /// which kernel and rootfs ran. For a PINNED artifact `verify` would have caught the
    /// corruption first; for an unpinned one -- every digest in `ImageSpec` is an `Option` --
    /// nothing reads the bytes at all, and a stale hit would put a digest for bytes that did
    /// not boot into a signed certificate.
    ///
    /// The speed the cache was buying is bought instead by not hashing twice: the pinned
    /// artifacts are read once by `verify` and reported here.
    #[allow(dead_code)]
    #[tracing::instrument(skip_all, fields(boot.stage = "attestation.hash"))]
    pub async fn compute_attestation(
        &self,
        pod_id: &str,
        kernel_path: &Path,
        rootfs_path: &Path,
        config: &[u8],
        measured: crate::image_identity::Measured,
    ) -> Result<LaunchAttestation, String> {
        info!(
            "computing launch attestation for pod {} (kernel={}, rootfs={})",
            pod_id,
            kernel_path.display(),
            rootfs_path.display()
        );

        let kernel_hash = match measured.kernel {
            Some(h) => h,
            None => nucleus_identity::attestation::measure_artifact(kernel_path)
                .await
                .map_err(|e| format!("failed to measure kernel for attestation: {e}"))?,
        };
        let rootfs_hash = match measured.rootfs {
            Some(h) => h,
            None => nucleus_identity::attestation::measure_artifact(rootfs_path)
                .await
                .map_err(|e| format!("failed to measure rootfs for attestation: {e}"))?,
        };
        let attestation = LaunchAttestation::from_hashes(
            kernel_hash,
            rootfs_hash,
            nucleus_identity::attestation::hash_bytes(config),
        );

        debug!(
            "attestation computed for pod {}: {}",
            pod_id,
            attestation.to_hex_summary()
        );

        // Store in registry
        let mut registry = self.attestation_registry.write().await;
        registry.insert(pod_id.to_string(), attestation.clone());

        Ok(attestation)
    }

    /// Retrieves stored attestation for a pod.
    #[allow(dead_code)]
    pub async fn get_attestation(&self, pod_id: &str) -> Option<LaunchAttestation> {
        let registry = self.attestation_registry.read().await;
        registry.get(pod_id).cloned()
    }

    /// Removes stored attestation for a pod.
    #[allow(dead_code)]
    pub async fn forget_attestation(&self, pod_id: &str) {
        let mut registry = self.attestation_registry.write().await;
        if registry.remove(pod_id).is_some() {
            debug!("forgot attestation for pod {}", pod_id);
        }
    }

    /// Issues the attested certificate for the given identity and pod, and
    /// registers its launch so every later issue states the same measurement.
    ///
    /// # Errors
    ///
    /// No measurement is registered for the pod, or the CA cannot embed it. Each
    /// used to fall back to a plain certificate, an SVID that read like one
    /// nobody asked to check. Nothing is issued in its place (ADR 0016 D5).
    #[tracing::instrument(skip_all, fields(boot.stage = "cert.issue"))]
    // Reached only from the Firecracker spawn path, which is `cfg(target_os = "linux")`.
    // On other hosts it is genuinely dead, and CI builds release binaries with
    // `RUSTFLAGS=-D warnings` (setup-rust-toolchain's default), so the warning is an
    // error that fails the macOS release job.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub async fn fetch_attested_certificate(
        &self,
        identity: &Identity,
        pod_id: &str,
        profile: nucleus_identity::SvidProfile,
    ) -> Result<std::sync::Arc<nucleus_identity::WorkloadCertificate>, String> {
        let attestation = {
            let registry = self.attestation_registry.read().await;
            registry.get(pod_id).cloned()
        };
        let Some(attestation) = attestation else {
            return Err(format!(
                "no launch measurement is registered for pod {pod_id}; a plain certificate is \
                 never issued in its place"
            ));
        };
        info!("issuing attested certificate for {identity} (pod {pod_id})");
        // When the pod has a minted mediation key, ALSO bind it into the SVID (OID
        // .1.4) so a relying party can require the pod's receipts to be signed by
        // that exact key.
        let mediator_key_sha256 = self.mediation_binding_for(pod_id);
        if mediator_key_sha256.is_some() {
            info!("binding mediation key into attested SVID for pod {pod_id}");
        }
        // Registered, not merely cached: the refresh loop and every expiry re-issue
        // the same launch, where they used to re-sign a plain certificate.
        self.secret_manager
            .issue_for_launch(
                identity,
                nucleus_identity::Launch::Measured {
                    attestation,
                    mediator_key_sha256,
                    rooting: self.launch_rooting.clone(),
                    // Stated in the leaf (`.1.8`), so every relying party holds an
                    // eval cell's handshake to a verified launch (ADR 0016 D4).
                    profile,
                },
            )
            .await
            .map_err(|e| format!("attested signing failed: {e}"))
    }

    /// Issues a pod on a tier that cannot measure its launch a certificate that
    /// says so, naming `tier`, and registers that launch for every later issue
    /// (ADR 0016 D5). It replaces a plain certificate that looked like the
    /// absence of a check.
    ///
    /// # Errors
    ///
    /// The CA cannot state an unmeasured launch, or signing fails.
    pub async fn issue_unmeasured_certificate(
        &self,
        identity: &Identity,
        tier: nucleus_identity::UnmeasuredTier,
    ) -> Result<std::sync::Arc<nucleus_identity::WorkloadCertificate>, String> {
        self.secret_manager
            .issue_for_launch(identity, nucleus_identity::Launch::Unmeasured(tier))
            .await
            .map_err(|e| format!("unmeasured-launch signing failed: {e}"))
    }
}

impl std::fmt::Debug for IdentityManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityManager")
            .field("trust_domain", &self.trust_domain)
            .field("launch_rooting", &self.launch_rooting)
            .finish()
    }
}

#[cfg(test)]
mod tests {

    // ── registry survives a node restart (#1641) ─────────────────────────────

    fn write_pod(state_dir: &std::path::Path, pod_id: &str, yaml: &str) {
        let d = state_dir.join("pods").join(pod_id);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("pod.yaml"), yaml).unwrap();
    }

    /// The property that matters: a restored identity must be the SAME one the
    /// launch path minted. If they differed, a pod would come back after a
    /// restart under a different SPIFFE ID than it had before — worse than not
    /// coming back at all, because the mismatch is silent.
    #[tokio::test]
    async fn a_restored_identity_equals_the_one_the_launch_path_mints() {
        let tmp = tempfile::tempdir().unwrap();
        let pod_id = uuid::Uuid::new_v4();
        write_pod(
            tmp.path(),
            &pod_id.to_string(),
            "apiVersion: nucleus/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\n",
        );

        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        let live = m.pod_identity(pod_id);
        // Node-assigned: the spec's own namespace/name do not enter the SVID.
        assert_eq!(
            live.to_spiffe_uri(),
            format!("spiffe://nucleus.local/ns/pods/sa/{pod_id}")
        );

        assert_eq!(m.rebuild_registry_from_disk(tmp.path()).await, 1);
        let restored = m
            .vm_registry
            .read()
            .await
            .get(&pod_id.to_string())
            .cloned()
            .expect("pod must be in the registry after a rebuild");

        assert_eq!(
            restored, live,
            "a restored identity must match what the launch path mints for the same spec"
        );
    }

    /// A spec with no metadata at all restores to the same node-assigned
    /// identity — there is nothing in the spec for either path to read.
    #[tokio::test]
    async fn a_spec_with_no_name_falls_back_to_the_pod_id_on_both_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let pod_id = uuid::Uuid::new_v4();
        write_pod(
            tmp.path(),
            &pod_id.to_string(),
            "apiVersion: nucleus/v1\nkind: Pod\n",
        );

        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        assert_eq!(m.rebuild_registry_from_disk(tmp.path()).await, 1);

        let restored = m
            .vm_registry
            .read()
            .await
            .get(&pod_id.to_string())
            .cloned()
            .unwrap();
        assert_eq!(restored, m.pod_identity(pod_id));
    }

    /// The identity the spawn path registers (and caches the ATTESTED
    /// certificate under) must be the identity `FETCH_SVID` serves, or the
    /// cache misses and the guest gets a plain SVID. Both call `pod_identity`
    /// now; this pins the shape so a spec-derived spelling cannot creep back.
    #[test]
    fn the_served_svid_identity_is_the_registered_pod_identity() {
        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        let id = uuid::Uuid::new_v4();
        assert_eq!(
            m.pod_identity(id),
            Identity::new("nucleus.local", "pods", id.to_string())
        );
        assert_eq!(
            m.pod_identity(id).to_spiffe_uri(),
            format!("spiffe://nucleus.local/ns/pods/sa/{id}")
        );
    }

    /// A pod directory not named by a UUID is not a pod this node launched,
    /// even if someone dropped a `pod.yaml` in it.
    #[tokio::test]
    async fn a_directory_not_named_by_a_uuid_is_not_restored() {
        let tmp = tempfile::tempdir().unwrap();
        write_pod(
            tmp.path(),
            "orchestrator-x",
            "apiVersion: nucleus/v1\nkind: Pod\n",
        );
        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        assert_eq!(m.rebuild_registry_from_disk(tmp.path()).await, 0);
    }

    /// Non-vacuity. Without these, `rebuild` returning 0 on everything would
    /// satisfy the tests above only by accident of them writing a pod first.
    #[tokio::test]
    async fn a_directory_with_no_pods_restores_nothing_and_does_not_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        // No pods/ dir at all — a fresh node.
        assert_eq!(m.rebuild_registry_from_disk(tmp.path()).await, 0);

        // A directory that is not a pod: present, but no spec to derive from.
        std::fs::create_dir_all(tmp.path().join("pods").join("not-a-pod")).unwrap();
        assert_eq!(
            m.rebuild_registry_from_disk(tmp.path()).await,
            0,
            "a directory with no pod.yaml is not a pod this node launched"
        );
    }

    /// Several pods, so the count is not passing on a single-entry special case.
    #[tokio::test]
    async fn every_pod_on_disk_comes_back() {
        let tmp = tempfile::tempdir().unwrap();
        let ids: Vec<uuid::Uuid> = (0..3).map(|_| uuid::Uuid::new_v4()).collect();
        for (n, id) in ids.iter().enumerate() {
            write_pod(
                tmp.path(),
                &id.to_string(),
                &format!("metadata:\n  name: pod{n}\n  namespace: ns{n}\n"),
            );
        }

        let m = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();
        assert_eq!(m.rebuild_registry_from_disk(tmp.path()).await, 3);

        let reg = m.vm_registry.read().await;
        for (n, id) in ids.iter().enumerate() {
            let got = reg.get(&id.to_string()).expect("every pod must come back");
            // `ns{n}` / `pod{n}` in the spec are deliberately NOT what comes
            // back: the identity is node-assigned from the pod id.
            let _ = n;
            assert_eq!(got, &m.pod_identity(*id));
        }
    }

    use super::*;

    #[tokio::test]
    async fn test_identity_manager_creation() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        assert_eq!(manager.trust_domain(), "test.local");
    }

    /// `new_with_persistent_ca` is what the node binary actually calls now.
    /// The property that matters: a second manager built against the SAME
    /// directory issues SVIDs a client trusting the FIRST manager's root
    /// still accepts -- i.e. it is the same trust anchor, not merely a
    /// second CA that happens to look similar. Covers the wiring in
    /// `main.rs`; `SelfSignedCa`'s own persistence contract is covered in
    /// `nucleus-identity`'s `ca::self_signed::tests::persistence`.
    #[tokio::test]
    async fn a_node_restart_keeps_issuing_under_the_same_root() {
        use nucleus_identity::certificate::Certificate;
        use nucleus_identity::{TrustBundle, verify_svid_chain};

        let dir = tempfile::tempdir().unwrap();
        let ca_dir = dir.path().join("ca");

        let first = IdentityManager::new_with_persistent_ca(
            "nucleus.local",
            Duration::from_secs(3600),
            &ca_dir,
        )
        .unwrap();
        let first_root_pem = first.ca.trust_bundle().roots()[0].to_pem().to_string();
        let first_bundle = TrustBundle::new(vec![Certificate::from_pem(&first_root_pem).unwrap()]);

        // Simulates a restart: a fresh `IdentityManager` built from scratch
        // against the same directory, as `main.rs` does on every boot.
        let second = IdentityManager::new_with_persistent_ca(
            "nucleus.local",
            Duration::from_secs(3600),
            &ca_dir,
        )
        .unwrap();

        let identity = second.identity_for_pod(Uuid::new_v4(), "default", "post-restart-service");
        let cert = second.fetch_certificate(&identity).await.unwrap();

        verify_svid_chain(cert.leaf(), &first_bundle).expect(
            "an SVID issued after a simulated restart must verify against the pre-restart root",
        );
    }

    /// The node's own identity is stable (a pure function of trust domain,
    /// not of generated material) and `node_certificate` mints under it.
    /// This is what gRPC's self-issued mTLS setup relies on in `main.rs`.
    #[tokio::test]
    async fn node_certificate_is_minted_under_the_stable_node_identity() {
        let manager = IdentityManager::new("nucleus.local", Duration::from_secs(3600)).unwrap();

        let identity = manager.node_identity();
        assert_eq!(
            identity.to_spiffe_uri(),
            "spiffe://nucleus.local/ns/system/sa/node"
        );

        let cert = manager.node_certificate().await.unwrap();
        assert_eq!(cert.identity(), &identity);
    }

    /// Combines the node-identity and CA-persistence properties: a
    /// self-issued cert minted AFTER a simulated restart verifies against a
    /// trust bundle built from the PRE-restart root, because both the
    /// identity (pure function of trust domain) and the CA root (persisted,
    /// see `a_node_restart_keeps_issuing_under_the_same_root`) survive it.
    #[tokio::test]
    async fn a_self_issued_node_certificate_survives_a_restart() {
        use nucleus_identity::certificate::Certificate;
        use nucleus_identity::{TrustBundle, verify_svid_chain};

        let dir = tempfile::tempdir().unwrap();
        let ca_dir = dir.path().join("ca");

        let first = IdentityManager::new_with_persistent_ca(
            "nucleus.local",
            Duration::from_secs(3600),
            &ca_dir,
        )
        .unwrap();
        let first_root_pem = first.ca().trust_bundle().roots()[0].to_pem().to_string();
        let first_bundle = TrustBundle::new(vec![Certificate::from_pem(&first_root_pem).unwrap()]);

        let second = IdentityManager::new_with_persistent_ca(
            "nucleus.local",
            Duration::from_secs(3600),
            &ca_dir,
        )
        .unwrap();
        let cert = second.node_certificate().await.unwrap();

        verify_svid_chain(cert.leaf(), &first_bundle).expect(
            "a self-issued node cert minted after a simulated restart must verify against \
             the pre-restart root",
        );
    }

    /// The property `http_serve::serve`'s self-issued mTLS depends on, proven with a REAL
    /// TLS handshake rather than inspecting the config's fields: a peer whose
    /// certificate was minted by this SAME CA (a pod, say) completes a full
    /// mTLS handshake against the config `self_issued_http_mtls_config`
    /// builds; a peer from an unrelated CA is refused. Satisfy-before-refute:
    /// the positive case is checked first, so a config that accepts nothing
    /// could not pass this by accident.
    #[tokio::test]
    async fn self_issued_http_mtls_config_accepts_same_ca_and_refuses_a_stranger() {
        use nucleus_identity::{
            CaClient, CsrOptions, SelfSignedCa, TlsClientConfig, TlsServerConfig,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempfile::tempdir().unwrap();
        let manager = IdentityManager::new_with_persistent_ca(
            "nucleus.local",
            Duration::from_secs(3600),
            &dir.path().join("ca"),
        )
        .unwrap();
        let mtls_config = manager.self_issued_http_mtls_config().await.unwrap();

        // A peer minted by the SAME CA -- the shape a real pod SVID has.
        let same_ca_identity = manager.identity_for_pod(Uuid::new_v4(), "default", "same-ca-peer");
        let same_ca_cert = manager.fetch_certificate(&same_ca_identity).await.unwrap();

        // --- positive: same-CA peer completes a real handshake ---
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_cert = mtls_config.server_cert.clone();
            let server_trust_bundle = mtls_config.trust_bundle.clone();
            let server_handle = tokio::spawn(async move {
                let (stream, _peer) = listener.accept().await.unwrap();
                let acceptor = TlsServerConfig::new(server_cert, server_trust_bundle)
                    .build_acceptor()
                    .unwrap();
                let mut tls = acceptor.accept(stream).await.unwrap();
                let mut buf = [0u8; 5];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
                tls.write_all(b"ok").await.unwrap();
            });

            let client_trust_bundle = mtls_config.trust_bundle.clone();
            let stream = TcpStream::connect(addr).await.unwrap();
            let connector = TlsClientConfig::new((*same_ca_cert).clone(), client_trust_bundle)
                .with_spiffe_trust_domain("nucleus.local")
                .build_connector()
                .unwrap();
            let server_name =
                rustls::pki_types::ServerName::try_from("nucleus.local".to_string()).unwrap();
            let mut tls = connector
                .connect(server_name, stream)
                .await
                .expect("a peer certified by the SAME CA must complete the handshake");
            tls.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");

            server_handle.await.unwrap();
        }

        // --- negative: a stranger from an unrelated CA is refused ---
        {
            let stranger_ca = SelfSignedCa::new("nucleus.local").unwrap();
            let stranger_identity = Identity::new("nucleus.local", "default", "stranger");
            let stranger_csr = CsrOptions::new(stranger_identity.to_spiffe_uri())
                .generate()
                .unwrap();
            let stranger_cert = stranger_ca
                .sign_csr(
                    stranger_csr.csr(),
                    stranger_csr.private_key(),
                    &stranger_identity,
                    Duration::from_secs(3600),
                )
                .await
                .unwrap();
            let stranger_trust_bundle = stranger_ca.trust_bundle().clone();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_cert = mtls_config.server_cert.clone();
            let server_trust_bundle = mtls_config.trust_bundle.clone();
            let server_handle = tokio::spawn(async move {
                let (stream, _peer) = listener.accept().await.unwrap();
                let acceptor = TlsServerConfig::new(server_cert, server_trust_bundle)
                    .build_acceptor()
                    .unwrap();
                let result = acceptor.accept(stream).await;
                assert!(result.is_err(), "a stranger's certificate must be refused");
            });

            let stream = TcpStream::connect(addr).await.unwrap();
            let connector = TlsClientConfig::new(stranger_cert, stranger_trust_bundle)
                .with_spiffe_trust_domain("nucleus.local")
                .build_connector()
                .unwrap();
            let server_name =
                rustls::pki_types::ServerName::try_from("nucleus.local".to_string()).unwrap();
            // Either side may be the one that observes the failure first
            // (the stranger's trust bundle doesn't contain the real server's
            // CA either) -- both outcomes are the property under test.
            let _ = connector.connect(server_name, stream).await;

            server_handle.await.unwrap();
        }
    }

    /// C9 Phase 0: a CA injected via `with_ca` (as `Arc<dyn CaClient>`) flows through
    /// the `dyn` seam AND still embeds launch attestation — proving the blanket
    /// `impl CaClient for Arc<dyn CaClient>` forwards `sign_attested_csr` to the
    /// concrete override rather than the extension-dropping trait default.
    #[tokio::test]
    async fn with_ca_injects_a_root_that_still_attests_through_the_dyn_seam() {
        use nucleus_identity::{AttestationRequirements, SelfSignedCa, verify_attested_svid};
        use std::io::Write;

        let injected: Arc<dyn CaClient> = Arc::new(SelfSignedCa::new("injected.local").unwrap());
        let manager =
            IdentityManager::with_ca("injected.local", Duration::from_secs(3600), injected);
        assert_eq!(manager.trust_domain(), "injected.local");

        let mut kernel = tempfile::NamedTempFile::new().unwrap();
        kernel.write_all(b"k").unwrap();
        let mut rootfs = tempfile::NamedTempFile::new().unwrap();
        rootfs.write_all(b"r").unwrap();

        let pod = Uuid::new_v4();
        let id = manager.identity_for_pod(pod, "default", "svc");
        let att = manager
            .compute_attestation(
                &pod.to_string(),
                kernel.path(),
                rootfs.path(),
                b"cfg",
                crate::image_identity::Measured::default(),
            )
            .await
            .expect("attest");
        manager
            .fetch_attested_certificate(
                &id,
                &pod.to_string(),
                nucleus_identity::SvidProfile::Standard,
            )
            .await
            .expect("issue attested cert via injected dyn CA");

        // The served cert (from the cache the injected CA wrote through) must carry
        // the measurement — i.e. the dyn seam did NOT drop the attestation.
        let chain = manager
            .fetch_certificate(&id)
            .await
            .expect("served")
            .chain_pem();
        let req = AttestationRequirements::exact(
            *att.kernel_hash(),
            *att.rootfs_hash(),
            *att.config_hash(),
        );
        assert!(
            verify_attested_svid(&chain, manager.trust_bundle(), &req, true)
                .expect("verify ok")
                .is_some(),
            "injected dyn CA must still embed the launch attestation"
        );
    }

    /// North Star C9 (Inc 1): an attested SVID is served over the real cache path a
    /// pod's `FETCH_SVID` reads, and a shipped relying-party verifier reds on
    /// measurement drift and on an absent extension (fail-closed) — while passing
    /// the correct measurement (non-vacuous). KVM-free: exercises the same
    /// `fetch_certificate` fast-path the workload API serves, minus the UDS
    /// transport and a real Firecracker rootfs (named gaps in the ledger).
    #[tokio::test]
    async fn attested_svid_is_served_and_verifier_reds_on_drift_and_absent() {
        use nucleus_identity::{AttestationRequirements, verify_attested_svid};
        use std::io::Write;

        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();

        // Two temp "images" the node measures, plus a config blob.
        let mut kernel = tempfile::NamedTempFile::new().unwrap();
        kernel.write_all(b"kernel-image-bytes").unwrap();
        let mut rootfs = tempfile::NamedTempFile::new().unwrap();
        rootfs.write_all(b"rootfs-image-bytes").unwrap();
        let config = b"pod-config-blob";

        // Attested pod: measure, then issue+cache the attested cert.
        let attested_pod = Uuid::new_v4();
        let attested_id = manager.identity_for_pod(attested_pod, "default", "attested");
        let att = manager
            .compute_attestation(
                &attested_pod.to_string(),
                kernel.path(),
                rootfs.path(),
                config,
                crate::image_identity::Measured::default(),
            )
            .await
            .expect("attestation computes");
        manager
            .fetch_attested_certificate(
                &attested_id,
                &attested_pod.to_string(),
                nucleus_identity::SvidProfile::Standard,
            )
            .await
            .expect("attested cert issues");

        // The SERVED path: fetch_certificate is exactly what FETCH_SVID calls. After
        // caching it must return the ATTESTED cert (carrying the measurement).
        let chain = manager
            .fetch_certificate(&attested_id)
            .await
            .expect("served cert")
            .chain_pem();

        let expected = AttestationRequirements::exact(
            *att.kernel_hash(),
            *att.rootfs_hash(),
            *att.config_hash(),
        );

        // (i) POSITIVE CONTROL — correct expectation verifies (proves it is not
        //     always-red: teeth (ii)/(iii) below then mean something).
        assert!(
            verify_attested_svid(&chain, manager.trust_bundle(), &expected, true)
                .expect("correct measurement verifies")
                .is_some(),
            "served SVID must carry the launch attestation"
        );

        // (ii) TEETH — one byte of drift in the expected artifact reds the verifier.
        let mut wrong_kernel = *att.kernel_hash();
        wrong_kernel[0] ^= 0x01;
        let drifted =
            AttestationRequirements::exact(wrong_kernel, *att.rootfs_hash(), *att.config_hash());
        assert!(
            verify_attested_svid(&chain, manager.trust_bundle(), &drifted, true).is_err(),
            "one byte of measurement drift must red the verifier"
        );

        // (iii) TEETH — a plain (unattested) pod's SVID fails closed when required,
        //       and yields no attestation (not a spurious one) when not required.
        let plain_pod = Uuid::new_v4();
        let plain_id = manager.identity_for_pod(plain_pod, "default", "plain");
        let plain_chain = manager
            .fetch_certificate(&plain_id)
            .await
            .expect("plain cert")
            .chain_pem();
        assert!(
            verify_attested_svid(
                &plain_chain,
                manager.trust_bundle(),
                &AttestationRequirements::any(),
                true
            )
            .is_err(),
            "absent extension + require_attestation must fail closed"
        );
        assert!(
            verify_attested_svid(
                &plain_chain,
                manager.trust_bundle(),
                &AttestationRequirements::any(),
                false
            )
            .expect("absent-not-required is ok")
            .is_none(),
            "absent extension without requirement yields no attestation"
        );
    }

    #[tokio::test]
    async fn test_identity_for_pod() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let pod_id = Uuid::new_v4();

        let identity = manager.identity_for_pod(pod_id, "default", "my-service");
        assert_eq!(identity.trust_domain(), "test.local");
        assert_eq!(identity.namespace(), "default");
        assert_eq!(identity.service_account(), "my-service");
    }

    #[tokio::test]
    async fn test_identity_for_pod_no_service_account() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let pod_id = Uuid::new_v4();

        let identity = manager.identity_for_pod(pod_id, "default", "");
        assert_eq!(identity.service_account(), pod_id.to_string());
    }

    #[tokio::test]
    async fn test_pod_registration() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let pod_id = Uuid::new_v4();
        let identity = manager.identity_for_pod(pod_id, "default", "my-service");

        manager
            .register_pod(pod_id.to_string(), identity.clone())
            .await;

        // Verify registration
        let registry = manager.vm_registry.read().await;
        assert!(registry.contains_key(&pod_id.to_string()));
        assert_eq!(registry.get(&pod_id.to_string()), Some(&identity));
        drop(registry);

        // Unregister
        assert!(
            manager.unregister_pod(&pod_id.to_string()).await,
            "the pod was registered under this key, so removal must report a hit"
        );
        let registry = manager.vm_registry.read().await;
        assert!(!registry.contains_key(&pod_id.to_string()));
    }

    #[tokio::test]
    async fn test_prefetch_certificate() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let identity = Identity::new("test.local", "default", "my-service");

        // Should succeed - CA will sign the certificate
        manager.prefetch_certificate(&identity).await.unwrap();
    }

    #[tokio::test]
    async fn test_compute_attestation() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();

        // Create temp files for kernel and rootfs
        let mut kernel = NamedTempFile::new().unwrap();
        kernel.write_all(b"fake kernel image").unwrap();

        let mut rootfs = NamedTempFile::new().unwrap();
        rootfs.write_all(b"fake rootfs image").unwrap();

        let config = b"pod spec yaml content";
        let pod_id = "test-pod-123";

        // Compute attestation
        let attestation = manager
            .compute_attestation(
                pod_id,
                kernel.path(),
                rootfs.path(),
                config,
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();

        // Verify attestation is non-trivial
        assert_ne!(attestation.kernel_hash(), &[0u8; 32]);
        assert_ne!(attestation.rootfs_hash(), &[0u8; 32]);
        assert_ne!(attestation.config_hash(), &[0u8; 32]);

        // Verify it's stored in registry
        let stored = manager.get_attestation(pod_id).await;
        assert!(stored.is_some());
        assert_eq!(stored.unwrap().kernel_hash(), attestation.kernel_hash());
    }

    #[tokio::test]
    async fn test_forget_attestation() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();

        let mut kernel = NamedTempFile::new().unwrap();
        kernel.write_all(b"kernel").unwrap();

        let mut rootfs = NamedTempFile::new().unwrap();
        rootfs.write_all(b"rootfs").unwrap();

        let pod_id = "pod-to-forget";

        // Compute and store
        manager
            .compute_attestation(
                pod_id,
                kernel.path(),
                rootfs.path(),
                b"config",
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();
        assert!(manager.get_attestation(pod_id).await.is_some());

        // Forget
        manager.forget_attestation(pod_id).await;
        assert!(manager.get_attestation(pod_id).await.is_none());
    }

    #[tokio::test]
    async fn test_fetch_attested_certificate() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();

        let mut kernel = NamedTempFile::new().unwrap();
        kernel.write_all(b"kernel").unwrap();

        let mut rootfs = NamedTempFile::new().unwrap();
        rootfs.write_all(b"rootfs").unwrap();

        let pod_id = "attested-pod";
        let identity = Identity::new("test.local", "default", "attested-service");

        // Compute attestation first
        manager
            .compute_attestation(
                pod_id,
                kernel.path(),
                rootfs.path(),
                b"config",
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();

        // Fetch attested certificate
        let cert = manager
            .fetch_attested_certificate(&identity, pod_id, nucleus_identity::SvidProfile::Standard)
            .await
            .unwrap();

        assert_eq!(cert.identity(), &identity);
        assert!(!cert.is_expired());
    }

    #[tokio::test]
    async fn test_fetch_attested_certificate_no_attestation() {
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let identity = Identity::new("test.local", "default", "non-attested-service");
        let pod_id = "no-attestation-pod";

        // ADR 0016 D5: a pod with no registered measurement is refused, by name.
        // This used to return a PLAIN certificate, an SVID that read like one
        // nobody asked to check.
        let err = manager
            .fetch_attested_certificate(&identity, pod_id, nucleus_identity::SvidProfile::Standard)
            .await
            .expect_err("no measurement, no certificate");
        assert!(err.contains("no launch measurement is registered"), "{err}");
        assert!(err.contains("never issued in its place"), "{err}");
        // And nothing was cached that a later FETCH_SVID could serve.
        assert!(manager.fetch_launch_certificate(&identity).await.is_err());
    }

    /// ADR 0016 D5: the launch is registered, not merely cached, so a refresh
    /// (expiry, the refresh loop) re-issues the SAME launch. Before, the attested
    /// certificate was cached once and every re-issue was a plain `sign_csr`.
    #[tokio::test]
    async fn a_refreshed_attested_svid_still_carries_its_launch() {
        use std::io::Write;
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600)).unwrap();
        let mut kernel = tempfile::NamedTempFile::new().unwrap();
        kernel.write_all(b"k").unwrap();
        let mut rootfs = tempfile::NamedTempFile::new().unwrap();
        rootfs.write_all(b"r").unwrap();
        let pod = Uuid::new_v4();
        let identity = manager.pod_identity(pod);
        let att = manager
            .compute_attestation(
                &pod.to_string(),
                kernel.path(),
                rootfs.path(),
                b"{}",
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();
        manager
            .fetch_attested_certificate(
                &identity,
                &pod.to_string(),
                nucleus_identity::SvidProfile::Standard,
            )
            .await
            .unwrap();
        let refreshed = manager
            .secret_manager()
            .refresh_certificate(&identity)
            .await
            .unwrap();
        let carried = nucleus_identity::extract_launch_attestation(refreshed.leaf().der())
            .expect("a refreshed attested SVID still carries its launch");
        nucleus_identity::AttestationRequirements::exact(
            *att.kernel_hash(),
            *att.rootfs_hash(),
            *att.config_hash(),
        )
        .verify(&carried)
        .unwrap();
    }

    /// **Track-1 live-embed.** When the pod has a minted mediation key (recorded
    /// as `mediator-pubkey.hex`), its attested SVID carries the mediator-key
    /// binding (OID .1.4) = SHA-256 of that pubkey — the value a relying party
    /// then requires the pod's forensic receipts to be signed under.
    #[tokio::test]
    async fn an_attested_svid_binds_the_pods_minted_mediation_key() {
        use nucleus_identity::attestation::extract_mediation_key_binding;
        use sha2::{Digest, Sha256};
        use std::io::Write;
        use tempfile::NamedTempFile;

        let dir = tempfile::tempdir().unwrap();
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600))
            .unwrap()
            .with_mediation_binding_dir(dir.path().to_path_buf());

        let pod_id = "bound-pod";
        // The node's minted mediator key: record its pubkey where the mint would.
        let sk = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        std::fs::create_dir_all(dir.path().join(pod_id)).unwrap();
        std::fs::write(
            dir.path().join(pod_id).join("mediator-pubkey.hex"),
            format!("{}\n", hex::encode(pubkey)),
        )
        .unwrap();

        let mut kernel = NamedTempFile::new().unwrap();
        kernel.write_all(b"kernel").unwrap();
        let mut rootfs = NamedTempFile::new().unwrap();
        rootfs.write_all(b"rootfs").unwrap();
        manager
            .compute_attestation(
                pod_id,
                kernel.path(),
                rootfs.path(),
                b"config",
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();

        let identity = Identity::new("test.local", "default", "bound-service");
        let cert = manager
            .fetch_attested_certificate(&identity, pod_id, nucleus_identity::SvidProfile::Standard)
            .await
            .unwrap();

        let expect: [u8; 32] = Sha256::digest(pubkey).into();
        assert_eq!(
            extract_mediation_key_binding(cert.leaf().der()),
            Some(expect),
            "the attested SVID must bind the pod's minted mediation key"
        );
    }

    /// The control: with a binding dir configured but no `mediator-pubkey.hex` for
    /// the pod, the attested SVID carries NO binding (attestation only) — a missing
    /// key degrades gracefully, it does not fail issuance or fabricate a binding.
    #[tokio::test]
    async fn an_attested_svid_without_a_minted_key_carries_no_binding() {
        use nucleus_identity::attestation::extract_mediation_key_binding;
        use std::io::Write;
        use tempfile::NamedTempFile;

        let dir = tempfile::tempdir().unwrap();
        let manager = IdentityManager::new("test.local", Duration::from_secs(3600))
            .unwrap()
            .with_mediation_binding_dir(dir.path().to_path_buf());

        let pod_id = "unbound-pod";
        let mut kernel = NamedTempFile::new().unwrap();
        kernel.write_all(b"kernel").unwrap();
        let mut rootfs = NamedTempFile::new().unwrap();
        rootfs.write_all(b"rootfs").unwrap();
        manager
            .compute_attestation(
                pod_id,
                kernel.path(),
                rootfs.path(),
                b"config",
                crate::image_identity::Measured::default(),
            )
            .await
            .unwrap();

        let identity = Identity::new("test.local", "default", "unbound-service");
        let cert = manager
            .fetch_attested_certificate(&identity, pod_id, nucleus_identity::SvidProfile::Standard)
            .await
            .unwrap();
        assert_eq!(extract_mediation_key_binding(cert.leaf().der()), None);
    }
}

#[cfg(test)]
mod registry_key_tests {
    use super::*;

    fn manager() -> IdentityManager {
        IdentityManager::new("example.org", std::time::Duration::from_secs(3600))
            .expect("identity manager should construct")
    }

    #[tokio::test]
    async fn interrupted_release_retries_once_and_leaves_a_reused_key_alone() {
        let m = manager();
        let id = uuid::Uuid::new_v4();
        let identity = m.identity_for_pod(id, "default", "agent");
        let mut key = Some(id.to_string());
        m.register_pod(id.to_string(), identity.clone()).await;

        let held = m.vm_registry.read().await;
        tokio::select! {
            biased;
            _ = m.release_registration(&mut key) => panic!("registry is locked"),
            _ = std::future::ready(()) => {}
        }
        drop(held);
        assert_eq!(m.release_registration(&mut key).await, Some(id.to_string()));
        assert!(m.vm_registry.read().await.is_empty());

        m.register_pod(id.to_string(), identity).await;
        assert_eq!(m.release_registration(&mut key).await, None);
        assert!(m.unregister_pod(&id.to_string()).await);
    }

    /// The regression. A pod registered under its UUID is NOT removed by its
    /// SPIFFE URI: the two key spaces are disjoint, so the mismatched teardown
    /// silently removed nothing and the registry grew without bound.
    ///
    /// This matters beyond the leak. The Workload API's registry-lookup path
    /// serves `registry.values().next()` -- an arbitrary entry -- and warns that
    /// this is only safe while exactly one identity is registered. A registry
    /// that never drains guarantees that precondition is false forever after the
    /// second pod.
    #[tokio::test]
    async fn a_spiffe_uri_does_not_remove_a_uuid_keyed_entry() {
        let m = manager();
        let pod_id = uuid::Uuid::new_v4();
        let identity = m.identity_for_pod(pod_id, "default", "agent");

        m.register_pod(pod_id.to_string(), identity.clone()).await;

        // The old teardown key.
        assert!(
            !m.unregister_pod(&identity.to_spiffe_uri()).await,
            "a SPIFFE URI must not match a UUID-keyed entry -- if this ever \
             passes, the two key spaces have merged and this test is no longer \
             pinning anything"
        );
        assert_eq!(
            m.vm_registry.read().await.len(),
            1,
            "the entry must still be there: that is the defect being pinned"
        );

        // The key registration actually used.
        assert!(
            m.unregister_pod(&pod_id.to_string()).await,
            "removing by the registered key must actually remove"
        );
        assert!(
            m.vm_registry.read().await.is_empty(),
            "the registry must drain"
        );
    }
}

#[cfg(test)]
mod retired_surface_tests {
    /// **The retirement is structural, and this keeps it that way.**
    ///
    /// `WorkloadApiServer::serve` returns an arbitrary registry entry — including
    /// the private key — to any local connector (#2197). The node no longer calls
    /// it, and this reads the source to make sure a future change does not
    /// quietly restore the call. A comment saying "do not call this" is not a
    /// gate; a test that fails when someone does is.
    ///
    /// Deliberately a source check rather than a behavioural one: the defect is
    /// the *existence* of a call site, and there is no runtime observation that
    /// distinguishes "never opened the socket" from "opened it and nobody
    /// connected".
    #[test]
    fn the_node_does_not_start_the_unix_workload_api_server() {
        // Match CODE forms -- a definition or a call -- not any mention. The
        // first draft of this test matched the bare name and went red on the
        // comment above explaining the removal, which is a gate failing for the
        // wrong reason: prose about a retired function is exactly what should
        // survive, and only a live call site is the defect.
        let src = include_str!("identity.rs");
        let body = src.split("mod retired_surface_tests").next().unwrap();
        assert!(
            !body.contains("fn start_workload_api_server")
                && !body.contains(".start_workload_api_server("),
            "identity.rs defines or calls start_workload_api_server again -- that \
             function was the only route to WorkloadApiServer::serve, the \
             deprecated registry-lookup path that hands an arbitrary pod's SVID \
             to any local connector (#2197)"
        );
        let main_src = include_str!("main.rs");
        assert!(
            !main_src.contains(".start_workload_api_server("),
            "main.rs calls start_workload_api_server again -- see #2197"
        );
    }
}

/// The attestation reports the bytes something CHECKED, and a stat-stable rewrite cannot
/// change that.
///
/// These replace `attestation_is_computed_once_per_image`, which tested a cache keyed on
/// `dev:ino:size:mtime.nsec` (#2972). Its own case for safety --
/// `a_rewritten_rootfs_is_a_different_key` -- removed the file and created a new one, so the
/// size AND the inode differed. The case that decides the question is the one it did not try:
/// same device, same inode, same size, same mtime, different bytes. gatehouse F-161 is that
/// case, observed: ext4 committed an inode when a VM was force-stopped and lost the data
/// blocks, and `git status` called the tree clean because git's index is a stat cache too.
#[cfg(test)]
mod the_attestation_reports_what_was_measured {
    use super::*;
    use crate::image_identity::Measured;
    use std::io::Write;

    fn file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
        p
    }

    /// Rewrite a file in place, preserving length and mtime, so every field the deleted cache
    /// keyed on is unchanged. This is F-161 in ten lines.
    fn rewrite_preserving_stat(p: &std::path::Path, bytes: &[u8]) {
        use std::os::unix::fs::MetadataExt;
        let before = std::fs::metadata(p).unwrap();
        assert_eq!(
            before.len() as usize,
            bytes.len(),
            "the replacement must be the same length or the test is not testing the hard case"
        );
        let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
        drop(f);
        // std, not a new dependency: `File::set_times` restores the timestamps the rewrite
        // moved, which is exactly what leaves the old cache key unchanged.
        let restore = std::fs::File::options().write(true).open(p).unwrap();
        let times = std::fs::FileTimes::new()
            .set_accessed(before.accessed().unwrap())
            .set_modified(before.modified().unwrap());
        restore.set_times(times).unwrap();
        drop(restore);
        let after = std::fs::metadata(p).unwrap();
        assert_eq!(before.ino(), after.ino(), "inode must not change");
        assert_eq!(before.len(), after.len(), "size must not change");
        assert_eq!(before.mtime(), after.mtime(), "mtime must not change");
    }

    /// THE FALSIFIER. Two pods, the same paths, the same stat in every field the old cache
    /// keyed on -- and different bytes. The second attestation must describe the second bytes.
    ///
    /// Against #2972's cache this FAILS: the key is identical, so the first attestation is
    /// served for the second image and the pod's certificate carries a digest for bytes that
    /// did not boot.
    #[tokio::test]
    async fn a_stat_preserving_rewrite_does_not_reuse_the_old_attestation() {
        let tmp = tempfile::tempdir().unwrap();
        let k = file(tmp.path(), "vmlinux", b"kernel");
        let r = file(tmp.path(), "rootfs.ext4", b"rootfs-aaaa");
        let ca: Arc<dyn CaClient> = Arc::new(SelfSignedCa::new("test.local").unwrap());
        let m = IdentityManager::with_ca("test.local", Duration::from_secs(3600), ca);

        let first = m
            .compute_attestation("pod-1", &k, &r, b"cfg", Measured::default())
            .await
            .expect("first attestation");

        rewrite_preserving_stat(&r, b"rootfs-bbbb");

        let second = m
            .compute_attestation("pod-2", &k, &r, b"cfg", Measured::default())
            .await
            .expect("second attestation");

        assert_ne!(
            first.rootfs_hash(),
            second.rootfs_hash(),
            "an attestation must describe the bytes that are there, not the bytes that were \
             there when something with the same stat was hashed"
        );
    }

    /// A digest `verify` already read is REPORTED, not re-derived. This is where the 8 GiB
    /// second pass went: the pinned artifacts are read once, in the jail, after placement.
    #[tokio::test]
    async fn a_measured_digest_is_reported_rather_than_read_again() {
        let tmp = tempfile::tempdir().unwrap();
        let k = file(tmp.path(), "vmlinux", b"kernel");
        let r = file(tmp.path(), "rootfs.ext4", b"rootfs");
        let ca: Arc<dyn CaClient> = Arc::new(SelfSignedCa::new("test.local").unwrap());
        let m = IdentityManager::with_ca("test.local", Duration::from_secs(3600), ca);

        // A digest the file on disk does NOT have, so reporting it can only come from here.
        let sentinel = [0x5a_u8; 32];
        let att = m
            .compute_attestation(
                "pod",
                &k,
                &r,
                b"cfg",
                Measured {
                    kernel: None,
                    rootfs: Some(sentinel),
                },
            )
            .await
            .expect("attestation");

        assert_eq!(
            att.rootfs_hash(),
            &sentinel,
            "a measured rootfs must be reported as measured"
        );
        assert_eq!(
            att.kernel_hash(),
            &nucleus_identity::attestation::measure_artifact(&k)
                .await
                .unwrap(),
            "an UNMEASURED artifact must be hashed here -- None means not measured, never \
             \"assume it is fine\""
        );
    }
}
