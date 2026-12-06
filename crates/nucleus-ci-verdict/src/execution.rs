//! Host-observed execution in the existing signed receipt envelope.
//!
//! This versioned CI body is deliberately distinct from a complete build
//! verdict: source materialization, resolved environment and output artifacts
//! still need their own bindings before a publisher can report a build green.

use nucleus_receipt::{Projection, RECEIPT_VERSION, Receipt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod namespace;
pub use namespace::NamespaceSetup;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionSchema {
    #[serde(rename = "nucleus.execution.v1")]
    V1,
    #[serde(rename = "nucleus.execution.v2")]
    V2,
}

/// Taken from the host's spawned driver, never from pod labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Local,
    Container,
    Firecracker,
}

/// What the protected supervisor actually observed. There is no caller-supplied
/// conclusion: normal exit zero is distinct from nonzero, signals and no result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionClaim {
    pub schema: ExecutionSchema,
    pub pod_id: String,
    pub source_commit: String,
    pub source_tree: String,
    pub gate: String,
    /// Declared program identity, matched between host and supervisor.
    pub program_digest: String,
    pub architecture: String,
    pub backend: Backend,
    pub uid_isolated: bool,
    /// Namespace setup the runtime recorded for the launch (v2). A v1 body has
    /// no such key and reads as `unrecorded`, never as `runtime`.
    #[serde(default = "NamespaceSetup::not_recorded")]
    pub namespace: NamespaceSetup,
    pub exit_code: Option<i32>,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    /// Authority inventory, not a command or environment digest.
    pub launch_hash: String,
    /// Every resolved env input except the two mediator-injected bindings.
    pub environment_inputs_sha256: String,
    /// Complete per-attempt env, including mediator URL and authentication.
    pub environment_complete_sha256: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ArtifactIdentity>,
    /// What the signing node's platform evidence is (#2706, ADR 0011). A
    /// receipt from before this field reads as `Unattested`, never as more.
    #[serde(default = "NodePlatform::not_recorded")]
    pub node_platform: NodePlatform,
    /// What the signing node declares about the isolation between this
    /// workload and the node itself (Program C, C0). Absent on the wire for
    /// [`SandboxTier::Driver`], so every receipt issued before the field
    /// existed, and every receipt from a separating driver, is byte-identical
    /// to before. Present only for [`SandboxTier::InsecureSharedUid`], which a
    /// verifier predating the field refuses as an unknown field.
    #[serde(
        default = "SandboxTier::driver",
        skip_serializing_if = "SandboxTier::is_driver"
    )]
    pub sandbox_tier: SandboxTier,
}

/// The issuer-kid prefix of every key a node in declared insecure mode signs
/// with (Program C, C0). One definition: the node mints its kid from it and
/// every verifier here refuses by it.
///
/// A bare-tier node's workloads run at the node's own uid and can read every
/// file the node can, its signing keys included, so nothing such a node signs
/// distinguishes the node from its workload. Its key is therefore one no
/// verifier here accepts, whatever the claim it signed says.
pub const INSECURE_SHARED_UID_KID_PREFIX: &str = "nucleus-insecure-shared-uid/";

/// Whether `kid` names a declared-insecure node key.
#[must_use]
pub fn is_insecure_kid(kid: &str) -> bool {
    kid.starts_with(INSECURE_SHARED_UID_KID_PREFIX)
}

/// The node's own declaration of the isolation between a workload and the
/// node. Not a grant: [`SandboxTier::Driver`] says only that the node declared
/// nothing weaker, and `backend` / `uid_isolated` still decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxTier {
    /// No declaration beyond the driver's: `backend` and `uid_isolated` state
    /// the isolation.
    #[serde(rename = "driver")]
    Driver,
    /// The node ran on the bare tier (local driver, `--allow-local-driver`):
    /// the workload shared the node's uid and could read its signing keys.
    #[serde(rename = "insecure-shared-uid")]
    InsecureSharedUid,
    /// The node ran on the bare tier separated (Program C, C2): the workload
    /// ran at a subordinate host uid, in its own user namespace, and could not
    /// read the node's keys. A host process, not a microVM: a verifier that
    /// requires one refuses it by this name, whatever `backend` says.
    #[serde(rename = "separated-local")]
    SeparatedLocal,
}

impl SandboxTier {
    /// What a receipt that carries no declaration reads as.
    pub fn driver() -> Self {
        Self::Driver
    }

    /// For `skip_serializing_if`: only the insecure declaration is written.
    pub fn is_driver(&self) -> bool {
        match self {
            Self::Driver => true,
            Self::InsecureSharedUid | Self::SeparatedLocal => false,
        }
    }
}

/// The node's platform evidence as a receipt records it. The digest names an
/// evidence document; *appraising* it (what booted, how fresh, which anchor)
/// is `nucleus-node-evidence`'s job, and a relying party's choice to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NodePlatform {
    /// The node holds no platform evidence, and says why. An honest tier.
    Unattested {
        /// Why (e.g. no TPM configured).
        reason: String,
    },
    /// The node's epoch evidence in force when it signed.
    Evidence {
        /// SHA-256 of the evidence document's bytes, hex.
        evidence_sha256: String,
        /// The epoch counter that document carries.
        epoch: u64,
    },
}

impl NodePlatform {
    /// What a receipt that predates node evidence records.
    pub fn not_recorded() -> Self {
        Self::Unattested {
            reason: "receipt predates node platform evidence".into(),
        }
    }
}

impl ExecutionClaim {
    pub fn to_projection(&self) -> Result<Projection, serde_json::Error> {
        serde_json::to_value(self).map(Projection::Ci)
    }
}

/// Controller inputs, shared by the borrowed verifier view and durable record.
/// Deserialization does not establish trust: these come from the controller's
/// attempt store and pinned signer, never from the receipt supplier.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionExpectation<S, A, K> {
    /// The setup the relying party requires, from its own record of what it
    /// asked for. Omitted reads as `unrecorded`: no namespace requirement,
    /// which only a v1 receipt satisfies (see `verify_execution`).
    #[serde(default = "NamespaceSetup::not_recorded")]
    pub namespace: NamespaceSetup,
    pub pod_id: S,
    pub source_commit: S,
    pub source_tree: S,
    pub gate: S,
    pub program_digest: S,
    pub architecture: S,
    pub environment_inputs_sha256: S,
    pub artifacts: A,
    pub session_id: S,
    pub issuer_kid: S,
    pub verifying_key: K,
    pub issued_not_before_micros: u64,
    pub issued_not_after_micros: u64,
}

pub type ExpectedExecution<'a> =
    ExecutionExpectation<&'a str, &'a BTreeMap<String, String>, &'a [u8; 32]>;

pub type RecordedExecution = ExecutionExpectation<String, BTreeMap<String, String>, [u8; 32]>;

impl RecordedExecution {
    pub fn as_expected(&self) -> ExpectedExecution<'_> {
        let Self {
            namespace,
            pod_id,
            source_commit,
            source_tree,
            gate,
            program_digest,
            architecture,
            environment_inputs_sha256,
            artifacts,
            session_id,
            issuer_kid,
            verifying_key,
            issued_not_before_micros,
            issued_not_after_micros,
        } = self;
        ExpectedExecution {
            namespace: *namespace,
            pod_id,
            source_commit,
            source_tree,
            gate,
            program_digest,
            architecture,
            environment_inputs_sha256,
            artifacts,
            session_id,
            issuer_kid,
            verifying_key,
            issued_not_before_micros: *issued_not_before_micros,
            issued_not_after_micros: *issued_not_after_micros,
        }
    }
}

/// Authenticated microVM execution, not yet a verified build or cache hit.
///
/// ```compile_fail
/// use nucleus_ci_verdict::execution::{ExecutionClaim, VerifiedExecution};
/// fn forge(claim: ExecutionClaim) -> VerifiedExecution {
///     VerifiedExecution { claim }
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct VerifiedExecution {
    claim: ExecutionClaim,
    valid_until: u64,
}

impl VerifiedExecution {
    /// Authenticate raw output against the already verified supervisor claim.
    /// Checking bytes grants no publication authority or extension of freshness.
    pub fn verify_logs(
        &self,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    ) -> Result<VerifiedLogs, ExecutionError> {
        use sha2::{Digest, Sha256};
        for (bytes, digest, stream) in [
            (&stdout, &self.claim.stdout_sha256, "stdout"),
            (&stderr, &self.claim.stderr_sha256, "stderr"),
        ] {
            if hex::encode(Sha256::digest(bytes)) != *digest {
                return Err(ExecutionError::Log(stream));
            }
        }
        Ok(VerifiedLogs {
            stdout,
            stderr,
            valid_until: self.valid_until,
        })
    }

    pub fn claim(&self) -> &ExecutionClaim {
        &self.claim
    }

    /// Recheck the controller's deadline when consuming the evidence. A value
    /// verified before a queue delay cannot authorize publication indefinitely.
    pub fn into_claim(self, now_micros: u64) -> Result<ExecutionClaim, ExecutionError> {
        if now_micros > self.valid_until {
            return Err(ExecutionError::OutsideWindow);
        }
        Ok(self.claim)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExecutionError {
    Authentication(String),
    Binding(&'static str),
    Body(String),
    InvalidWindow,
    OutsideWindow,
    NotProtectedMicroVm,
    /// Evidence from a node in declared insecure mode (the bare tier), named
    /// by its key or by its own declaration. Refused before anything else is
    /// considered: that key is readable by the workload it describes.
    InsecureSharedUid,
    InvalidDigest(&'static str),
    Artifact(&'static str),
    Log(&'static str),
}

/// Exact raw bytes authenticated against a verified execution. No public
/// constructor or deserialization; retained bytes never need a mutable re-read.
#[must_use]
pub struct VerifiedLogs {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    valid_until: u64,
}
impl VerifiedLogs {
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }
    /// Recheck the execution deadline before consuming logs as fresh evidence.
    /// Borrowed bytes are available for archival inspection; they grant no
    /// publication authority and cannot extend this deadline.
    pub fn into_parts(self, now_micros: u64) -> Result<(Vec<u8>, Vec<u8>), ExecutionError> {
        if now_micros > self.valid_until {
            return Err(ExecutionError::OutsideWindow);
        }
        Ok((self.stdout, self.stderr))
    }
}

impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "execution receipt refused: {self:?}")
    }
}

impl std::error::Error for ExecutionError {}

/// What a signed body says about namespace setup, against what the relying
/// party independently expects. One decider, exhaustive over both, no `_` arm.
///
/// - `nucleus.execution.v2` must carry a recorded setup equal to a recorded
///   expectation. `unrecorded` on either side refuses.
/// - `nucleus.execution.v1` predates the field. It verifies, as it did before
///   v2 existed, only for a relying party that states no namespace expectation
///   (`unrecorded`, the value an expectation without the field reads as), and
///   the verified claim then reports `unrecorded`: it says nothing about where
///   the workload ran. Against any recorded expectation, `runtime` included,
///   it is refused by schema, so absence is never read as runtime placement.
fn namespace_binding(
    schema: ExecutionSchema,
    signed: NamespaceSetup,
    expected: NamespaceSetup,
) -> Result<(), ExecutionError> {
    // A subordinate host process cannot attest a protected microVM placement.
    if matches!(signed, NamespaceSetup::PrivateUser { .. })
        || matches!(expected, NamespaceSetup::PrivateUser { .. })
    {
        return Err(ExecutionError::Binding("namespace"));
    }
    let recorded = |setup: NamespaceSetup| match setup {
        NamespaceSetup::Unrecorded {} | NamespaceSetup::PrivateUser { .. } => false,
        NamespaceSetup::Runtime {}
        | NamespaceSetup::PrivateNetwork {}
        | NamespaceSetup::PrivateUserNetwork {
            outer_uid: _,
            inner_uid: _,
            loopback: _,
        } => true,
    };
    match (schema, recorded(expected)) {
        (ExecutionSchema::V1, false) if !recorded(signed) => Ok(()),
        (ExecutionSchema::V1, false) => Err(ExecutionError::Binding("namespace")),
        (ExecutionSchema::V1, true) => Err(ExecutionError::Binding("schema")),
        (ExecutionSchema::V2, false) => Err(ExecutionError::Binding("namespace")),
        (ExecutionSchema::V2, true) if signed == expected => Ok(()),
        (ExecutionSchema::V2, true) => Err(ExecutionError::Binding("namespace")),
    }
}

/// Authenticate first, then require exact run and actual protected microVM
/// execution. This does not turn an observed exit into a complete build verdict.
///
/// Order after authentication: the sandbox tier, then the schema and namespace
/// binding (`namespace_binding`), then the remaining field bindings.
pub fn verify_execution(
    receipt: &Receipt,
    expected: &ExpectedExecution<'_>,
) -> Result<VerifiedExecution, ExecutionError> {
    let ExpectedExecution {
        namespace: expected_namespace,
        pod_id,
        source_commit,
        source_tree,
        gate,
        program_digest,
        architecture,
        environment_inputs_sha256,
        artifacts: expected_artifacts,
        session_id,
        issuer_kid,
        verifying_key,
        issued_not_before_micros,
        issued_not_after_micros,
    } = expected;
    if issued_not_before_micros > issued_not_after_micros {
        return Err(ExecutionError::InvalidWindow);
    }
    // By name, first: a pinned insecure key verifies whatever its holder (any
    // workload on that node) signed, so no later check could mean anything.
    if is_insecure_kid(issuer_kid) || is_insecure_kid(&receipt.session.issuer_kid) {
        return Err(ExecutionError::InsecureSharedUid);
    }
    if receipt.version != RECEIPT_VERSION {
        return Err(ExecutionError::Authentication("envelope version".into()));
    }
    receipt
        .verify_strict(verifying_key)
        .map_err(|e| ExecutionError::Authentication(e.to_string()))?;
    for (field, actual, wanted) in [
        (
            "session_id",
            receipt.session.session_id.as_str(),
            *session_id,
        ),
        (
            "issuer_kid",
            receipt.session.issuer_kid.as_str(),
            *issuer_kid,
        ),
    ] {
        if actual != wanted {
            return Err(ExecutionError::Binding(field));
        }
    }
    if !(*issued_not_before_micros..=*issued_not_after_micros)
        .contains(&receipt.session.issued_at_micros)
    {
        return Err(ExecutionError::OutsideWindow);
    }
    let mut bodies = receipt.projections.iter().filter_map(|p| match p {
        Projection::Ci(body) => Some(body),
        _ => None,
    });
    let body = bodies
        .next()
        .ok_or_else(|| ExecutionError::Body("missing CI body".into()))?;
    if bodies.next().is_some() {
        return Err(ExecutionError::Body("multiple CI bodies".into()));
    }
    let claim: ExecutionClaim =
        serde_json::from_value(body.clone()).map_err(|e| ExecutionError::Body(e.to_string()))?;
    // Every field must be considered here when the wire body grows. Exit is
    // observed data, deliberately not a condition for authenticating a failure.
    let ExecutionClaim {
        schema,
        pod_id: actual_pod,
        source_commit: actual_source_commit,
        source_tree: actual_source_tree,
        gate: actual_gate,
        program_digest: actual_program,
        architecture: actual_arch,
        backend,
        uid_isolated,
        namespace,
        exit_code: _,
        stdout_sha256,
        stderr_sha256,
        launch_hash,
        environment_inputs_sha256: actual_environment,
        environment_complete_sha256,
        artifacts,
        node_platform,
        sandbox_tier,
    } = &claim;
    // The tier is checked first: a shared-UID run is refused for what it is,
    // whatever schema or namespace it claims.
    match sandbox_tier {
        SandboxTier::Driver => {}
        SandboxTier::InsecureSharedUid => return Err(ExecutionError::InsecureSharedUid),
        // Separated, but a host process: never a protected microVM, even if
        // a claim paired it with `backend = firecracker`.
        SandboxTier::SeparatedLocal => return Err(ExecutionError::NotProtectedMicroVm),
    }
    namespace_binding(*schema, *namespace, *expected_namespace)?;
    for (field, actual, wanted) in [
        ("pod_id", actual_pod.as_str(), *pod_id),
        ("program_digest", actual_program.as_str(), *program_digest),
        ("architecture", actual_arch.as_str(), *architecture),
        (
            "source_commit",
            actual_source_commit.as_str(),
            *source_commit,
        ),
        ("source_tree", actual_source_tree.as_str(), *source_tree),
        ("gate", actual_gate.as_str(), *gate),
        (
            "environment_inputs_sha256",
            actual_environment.as_str(),
            *environment_inputs_sha256,
        ),
    ] {
        if actual != wanted {
            return Err(ExecutionError::Binding(field));
        }
    }
    if *backend != Backend::Firecracker || !uid_isolated {
        return Err(ExecutionError::NotProtectedMicroVm);
    }
    if artifacts.len() != expected_artifacts.len()
        || !expected_artifacts.iter().all(|(name, path)| {
            artifacts
                .get(name)
                .is_some_and(|artifact| artifact.path == *path)
        })
    {
        return Err(ExecutionError::Artifact(
            "manifest differs from controller request",
        ));
    }
    // The platform evidence is reported, not required: appraising it is a
    // separate verdict (nucleus-audit's composite). Its digest must be well
    // formed so the composite can name it.
    let evidence_digest = match node_platform {
        NodePlatform::Unattested { .. } => None,
        NodePlatform::Evidence {
            evidence_sha256, ..
        } => Some(evidence_sha256),
    };
    for (field, digest) in evidence_digest
        .map(|d| ("node_platform.evidence_sha256", d))
        .into_iter()
        .chain([
            ("program_digest", actual_program),
            ("stdout_sha256", stdout_sha256),
            ("stderr_sha256", stderr_sha256),
            ("launch_hash", launch_hash),
            ("environment_inputs_sha256", actual_environment),
            ("environment_complete_sha256", environment_complete_sha256),
        ])
    {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ExecutionError::InvalidDigest(field));
        }
    }
    Ok(VerifiedExecution {
        claim,
        valid_until: *issued_not_after_micros,
    })
}

/// Verified execution plus the exact output bytes. Private construction keeps
/// checking only a receipt from being mistaken for checking its artifacts.
///
/// ```compile_fail
/// use nucleus_ci_verdict::execution::{ExecutionClaim, VerifiedArtifacts};
/// fn forge(claim: ExecutionClaim) -> VerifiedArtifacts {
///     VerifiedArtifacts { claim, bytes: Default::default(), valid_until: u64::MAX }
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct VerifiedArtifacts {
    claim: ExecutionClaim,
    bytes: BTreeMap<String, Vec<u8>>,
    valid_until: u64,
}

impl VerifiedArtifacts {
    pub fn into_parts(
        self,
        now_micros: u64,
    ) -> Result<(ExecutionClaim, BTreeMap<String, Vec<u8>>), ExecutionError> {
        if now_micros > self.valid_until {
            return Err(ExecutionError::OutsideWindow);
        }
        Ok((self.claim, self.bytes))
    }
}

pub fn verify_artifacts(
    receipt: &Receipt,
    expected: &ExpectedExecution<'_>,
    bytes: BTreeMap<String, Vec<u8>>,
) -> Result<VerifiedArtifacts, ExecutionError> {
    use sha2::{Digest, Sha256};
    let verified = verify_execution(receipt, expected)?;
    if expected.artifacts.is_empty() || bytes.len() != verified.claim.artifacts.len() {
        return Err(ExecutionError::Artifact("missing artifact bytes"));
    }
    for (name, artifact) in &verified.claim.artifacts {
        let ArtifactIdentity {
            path: _,
            sha256,
            size,
        } = artifact;
        let data = bytes
            .get(name)
            .ok_or(ExecutionError::Artifact("missing artifact bytes"))?;
        if data.len() as u64 != *size || hex::encode(Sha256::digest(data)) != *sha256 {
            return Err(ExecutionError::Artifact(
                "artifact bytes differ from signed identity",
            ));
        }
    }
    Ok(VerifiedArtifacts {
        claim: verified.claim,
        bytes,
        valid_until: verified.valid_until,
    })
}
