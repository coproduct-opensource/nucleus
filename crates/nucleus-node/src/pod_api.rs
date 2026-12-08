//! The pod-management HTTP surface: list, logs, cancel.
//!
//! Extracted from `main.rs` because the line ratchet on that file requires
//! anything added to be paid for by something taken out, and these four
//! functions are the most cohesive block available: they are the entire
//! read/cancel API over `NodeState.pods`, and they are what the ownership work
//! extends next. Extracting them here means that change edits a 60-line module
//! rather than growing a 4000-line one further.
//!
//! Nothing about the behaviour changes in this move.

pub(crate) mod effect_approvals;
pub(crate) mod ended;

use crate::auth::CallerScope;
use crate::{ApiError, NodeState, PodHandle, PodInfo};
use axum::Json;
use axum::extract::{Extension, Path as AxumPath, State};
use std::sync::Arc;
use uuid::Uuid;

/// The per-pod routes mounted beside `main.rs`'s own: effect approvals, and
/// whether a pod has ended (`ended`).
pub(crate) fn routes() -> axum::Router<NodeState> {
    effect_approvals::routes().route("/v1/pods/{id}/ended", axum::routing::get(ended::ended))
}

/// The node's live pod registry: pod id → handle, behind an async lock. A
/// read-only clone of this `Arc` is what a [`PodListView`] holds to serve the
/// guest→host `PodList` command, so `NodeState.pods` and that seam name one type.
pub(crate) type PodRegistry =
    Arc<tokio::sync::Mutex<std::collections::HashMap<Uuid, Arc<PodHandle>>>>;

/// May `caller` manage `pod`?
///
/// # Why this is node-side
///
/// The equivalent check used to live in the tool-proxy, which is where
/// `check_manage_pods` already sat. That placement had a stated residual: every
/// proxy holds the node-wide auth secret, so a compromised proxy could simply
/// not perform the check. Enforcement here does not depend on the caller
/// behaving, because the caller's identity is established by the node from a
/// token it minted and the lineage is recorded by the node at creation.
///
/// # The unidentified case is deliberately permitted
///
/// `None` means no pod identity was proved -- an operator, or a client holding
/// the node auth secret directly. That secret is *already* full node authority,
/// so refusing here would break existing operators while granting no security:
/// anyone who can reach this code path without a pod identity could equally
/// create a pod and act through it. The check narrows authority for pods, which
/// is where the excess authority actually was.
///
/// # Why `ManagePods` was not enough
///
/// `check_manage_pods` asks whether the caller holds the capability. It never
/// asked WHICH pods that authorises, so any pod holding it could list, read the
/// logs of, and cancel every pod on the node -- including other tenants'. The
/// node had recorded lineage all along and consulted it only for cascade-cancel.
///
/// # A CI/CD identity
///
/// Reaches exactly the pods it created: those the node stamped
/// `auth::CI_PRINCIPAL_LABEL` = its SPIFFE ID (`ci_principal`). It used to fall
/// into the operator's arm, because "not a pod" was spelled like "every pod".
pub(crate) fn caller_may_manage(
    caller: &CallerScope,
    pod_id: Uuid,
    parent_pod_id: Option<Uuid>,
    ci_principal: Option<&str>,
) -> bool {
    let caller = match caller {
        CallerScope::NodeWide => return true,
        CallerScope::CiPrincipal(id) => return ci_principal == Some(id.as_str()),
        // A tenant is scoped by the trust domain of the pod's recorded root, a
        // fact this predicate is not given: `in_scope` decides it before ever
        // calling here. Reaching this arm is a caller that skipped that, and it
        // gets nothing rather than lineage it does not have.
        CallerScope::Tenant(_) => return false,
        CallerScope::Pod(caller) => *caller,
    };
    // DIRECT children, and itself -- not the transitive descendant closure.
    //
    // A grandparent cannot manage a grandchild through this API. That is
    // deliberate: the transitive version would have to walk the pod map per
    // check, which is a cycle risk on a field that is only as acyclic as the
    // code maintaining it, and it would widen authority on the strength of a
    // graph traversal rather than a single recorded fact. Cascade-cancel already
    // walks lineage recursively where recursion is actually wanted.
    //
    // If a grandparent needs reach, the honest way to get it is for the
    // intermediate pod to expose it, not for this predicate to grow a search.
    parent_pod_id == Some(caller) || pod_id == caller
}

/// A create named, as its parent, a pod the caller may not manage (#3126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParentOutOfScope(Uuid);

/// The parent to record for a pod being created, decided per scope. The pure
/// half of [`parent_for_create`]: `registry` holds the pod the header names,
/// if any, and only a CI identity's arm reads it.
///
/// * `Pod` — the proved pod, outright, whatever the header says.
/// * `Tenant` — NO parent from the header. It is unauthenticated, so honouring
///   it let a tenant make any pod on the node the parent of a pod it controls:
///   its pod then appeared in the victim's `/v1/pods` listing and
///   `PodListView`, and in the victim's cascade-cancel. A tenant's pods are
///   roots of its own lineage (#3022).
/// * `NodeWide` — the header, as named: the operator or an orchestrator holds
///   every pod already, so lineage it records grants it nothing new.
/// * `CiPrincipal` — the header only when it names a pod this identity may
///   manage: one stamped with its own ID (#3088's label rule, the same
///   `scoped_lookup` every read and cancel uses). Naming any other pod plants
///   the CI's pod in that pod's lineage exactly as a tenant could, so it is
///   refused rather than recorded or silently dropped (#3126).
///
/// An unparseable header is no parent, for every scope that reads one.
fn resolve_parent_pod_id<T: Lineage + Clone>(
    caller: &CallerScope,
    header: Option<&str>,
    registry: &[T],
) -> Result<Option<Uuid>, ParentOutOfScope> {
    let named = header.and_then(|s| Uuid::parse_str(s).ok());
    match caller {
        CallerScope::Pod(pod_id) => Ok(Some(*pod_id)),
        CallerScope::Tenant(_) => Ok(None),
        CallerScope::NodeWide => Ok(named),
        CallerScope::CiPrincipal(_) => match named {
            None => Ok(None),
            Some(id) => scoped_lookup(registry, id, caller)
                .map(|_| Some(id))
                .ok_or(ParentOutOfScope(id)),
        },
    }
}

/// The parent a create records, for HTTP and gRPC alike: the one decider
/// ([`resolve_parent_pod_id`]) over the pod the header names in the live
/// registry. An out-of-scope parent is `NotFound`, the answer for a pod that
/// does not exist, so a refused create does not tell a CI identity which pod
/// ids are present (the oracle argument on [`get_pod_for_caller`]).
pub(crate) async fn parent_for_create(
    state: &NodeState,
    caller: &CallerScope,
    header: Option<&str>,
) -> Result<Option<Uuid>, ApiError> {
    let named = match header.and_then(|s| Uuid::parse_str(s).ok()) {
        Some(id) => state.pods.lock().await.get(&id).cloned(),
        None => None,
    };
    resolve_parent_pod_id(caller, header, named.as_slice()).map_err(|ParentOutOfScope(id)| {
        tracing::warn!(
            parent = %id,
            caller = ?caller,
            "a create named a parent the caller may not manage"
        );
        ApiError::NotFound
    })
}

pub(crate) async fn list_pods(
    State(state): State<NodeState>,
    Extension(caller): Extension<CallerScope>,
) -> Result<Json<Vec<PodInfo>>, ApiError> {
    let infos = collect_pod_infos(&state, &caller).await;
    Ok(Json(infos))
}

/// The lineage facts the cross-pod scoping predicate reads.
///
/// Abstracting the two fields the filter consults lets the SAME selection run
/// over the live registry (`Arc<PodHandle>`) and over a lightweight test
/// registry, so the shipped set operation cannot diverge from what the test
/// checks — the pointwise `caller_may_manage` tests never exercised the actual
/// `.filter` as a SET (a sibling being *excluded* vs never present).
pub(crate) trait Lineage {
    fn lineage_id(&self) -> Uuid;
    fn lineage_parent(&self) -> Option<Uuid>;
    /// The CI/CD identity the node recorded as this pod's creator, if any.
    fn lineage_ci_principal(&self) -> Option<&str>;
    /// The trust domain of the certificate root this pod was created under —
    /// its tenant. `None` (the default) matches no tenant: fail-closed for
    /// anything that does not record one.
    fn lineage_tenant(&self) -> Option<&str> {
        None
    }
}

impl Lineage for Arc<PodHandle> {
    fn lineage_id(&self) -> Uuid {
        self.id
    }
    fn lineage_parent(&self) -> Option<Uuid> {
        self.parent_pod_id
    }
    fn lineage_ci_principal(&self) -> Option<&str> {
        self.spec
            .metadata
            .labels
            .get(crate::auth::CI_PRINCIPAL_LABEL)
            .map(String::as_str)
    }
    fn lineage_tenant(&self) -> Option<&str> {
        self.owner
            .as_deref()
            .and_then(crate::federation_ingress::trust_domain_of)
    }
}

pub(crate) fn in_scope<T: Lineage>(it: &T, caller: &CallerScope) -> bool {
    // A federated tenant (ADR 0001): exactly the pods whose certificate root is
    // in its trust domain. Not lineage -- a tenant is not a pod.
    if let CallerScope::Tenant(td) = caller {
        return it.lineage_tenant() == Some(td.as_str());
    }
    caller_may_manage(
        caller,
        it.lineage_id(),
        it.lineage_parent(),
        it.lineage_ci_principal(),
    )
}

/// Select the items an identified pod `caller` may manage, by the same
/// `caller_may_manage` predicate the HTTP listing and the management gate use.
///
/// This is the SET operation the cross-pod listing performs. `caller` is a
/// concrete pod id — never the operator `None` — because a pod view is always
/// identified; the operator (all-pods) case stays in `collect_pod_infos` where
/// the absence of an identity is what it means. It is factored out precisely so
/// C2 G3's guest→host `PodList` command can apply the identical filter with a
/// socket-bound caller, over this one tested function rather than a copy.
fn scope_to_caller<T: Lineage + Clone>(items: &[T], caller: &CallerScope) -> Vec<T> {
    items
        .iter()
        .filter(|it| in_scope(*it, caller))
        .cloned()
        .collect()
}

/// A read-only, scope-frozen window on the pod registry for ONE pod.
///
/// This is the authority the guest→host `PodList` command (`workload_api_vsock`)
/// is given, and it is deliberately the least it can be: a clone of the registry
/// `Arc` and a `caller` bound at construction with no setter, so no dispatch path
/// can widen the scope by supplying a different pod id. The caller is the pod
/// that owns the vsock socket the request arrived on — the socket authenticates
/// it, so nothing the guest says is trusted.
///
/// It carries NONE of the node's secrets (`caller_secret` and
/// the signing keys live on `NodeState`, not here), and exposes only
/// `scoped_infos`. A pod reaching it learns exactly the `PodInfo`s its own
/// lineage already entitles it to over `/v1/pods` — its own row and its direct
/// children — and nothing about a sibling.
pub(crate) struct PodListView {
    pods: PodRegistry,
    caller: Uuid,
}

impl PodListView {
    /// Bind the view to `caller` — the pod that owns the socket the request
    /// arrived on. Frozen here; there is no setter and no other constructor.
    pub(crate) fn for_pod(pods: PodRegistry, caller: Uuid) -> Self {
        Self { pods, caller }
    }

    /// The pod summaries this pod is entitled to — its own lineage only, by the
    /// SAME `scope_to_caller` filter the `/v1/pods` listing runs, so a sibling
    /// is excluded. Identical composition to `collect_pod_infos(_, Some(caller))`.
    pub(crate) async fn scoped_infos(&self) -> Vec<PodInfo> {
        let pods: Vec<Arc<PodHandle>> = {
            let guard = self.pods.lock().await;
            scope_to_caller(
                &guard.values().cloned().collect::<Vec<_>>(),
                &CallerScope::Pod(self.caller),
            )
        };
        let mut infos = Vec::with_capacity(pods.len());
        for pod in pods {
            infos.push(pod.info().await);
        }
        infos
    }
}

/// Pod summaries the caller is entitled to see.
///
/// Filtering here rather than at the handler is deliberate: the listing is how a
/// caller LEARNS the pod UUIDs it would then pass to `pod_logs` or `cancel_pod`.
/// Returning the full list and refusing individually would hand out the
/// identifiers first and refuse afterwards.
pub(crate) async fn collect_pod_infos(state: &NodeState, caller: &CallerScope) -> Vec<PodInfo> {
    let pods: Vec<Arc<PodHandle>> = {
        let guard = state.pods.lock().await;
        let all: Vec<Arc<PodHandle>> = guard.values().cloned().collect();
        // One filter for every kind of caller; the node-wide arm of
        // `caller_may_manage` is what lets the operator see every pod.
        scope_to_caller(&all, caller)
    };

    let mut infos = Vec::with_capacity(pods.len());
    for pod in pods {
        infos.push(pod.info().await);
    }

    infos
}

pub(crate) async fn pod_logs(
    State(state): State<NodeState>,
    Extension(caller): Extension<CallerScope>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<String, ApiError> {
    let pod = get_pod_for_caller(&state, id, &caller).await?;
    let logs = tokio::fs::read_to_string(&pod.log_path)
        .await
        .unwrap_or_default();
    Ok(logs)
}

pub(crate) async fn cancel_pod(
    State(state): State<NodeState>,
    Extension(caller): Extension<CallerScope>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let pod = get_pod_for_caller(&state, id, &caller).await?;
    crate::pod_links::cancel_unlinked(&state, &pod).await?;
    Ok(Json(serde_json::json!({"status": "cancelled"})))
}

pub(crate) async fn get_pod(state: &NodeState, id: Uuid) -> Result<Arc<PodHandle>, ApiError> {
    let guard = state.pods.lock().await;
    guard.get(&id).cloned().ok_or(ApiError::NotFound)
}

/// Resolve a pod, but only if this caller may manage it.
///
/// Returns `NotFound` -- not a distinct "forbidden" -- when the pod exists and
/// the caller may not touch it. Distinguishing the two would answer "does pod
/// <uuid> exist on this node?" for any caller willing to probe, which is exactly
/// the fact that filtering the listing withholds. The refusal must not restore
/// by oracle what the filter removed.
pub(crate) async fn get_pod_for_caller(
    state: &NodeState,
    id: Uuid,
    caller: &CallerScope,
) -> Result<Arc<PodHandle>, ApiError> {
    let pod = get_pod(state, id).await?;
    scoped_lookup(std::slice::from_ref(&pod), id, caller).ok_or_else(|| {
        tracing::warn!(
            %id,
            caller = ?caller,
            "a pod tried to manage a pod it does not own"
        );
        ApiError::NotFound
    })
}

/// The single-item form of the scoping filter: `id` resolves for `caller` iff
/// it is present AND `caller_may_manage` admits it. The same predicate as
/// `scope_to_caller`, so a pod that is filtered OUT of the listing cannot be
/// reached by id either — over HTTP or gRPC, which both call this.
fn scoped_lookup<T: Lineage + Clone>(items: &[T], id: Uuid, caller: &CallerScope) -> Option<T> {
    items
        .iter()
        .find(|it| it.lineage_id() == id && in_scope(*it, caller))
        .cloned()
}

/// WHICH pod a gRPC request acts as: the caller token from the same two
/// metadata entries the HTTP middleware reads, AND the interceptor-verified
/// peer, through `AuthorizationPolicy::caller_scope` — the resolver
/// `auth_middleware` uses — so the two transports cannot disagree (#2475).
///
/// The peer is required, not optional: a request with no verified peer is
/// `UNAUTHENTICATED`, and an identity the policy does not grant node-wide reach
/// is `PERMISSION_DENIED`. Neither is ever answered with the unscoped `None`.
pub(crate) fn grpc_caller(
    state: &NodeState,
    md: &tonic::metadata::MetadataMap,
    extensions: &tonic::Extensions,
) -> Result<CallerScope, tonic::Status> {
    let ctx = extensions
        .get::<crate::auth::AuthContext>()
        .ok_or_else(|| tonic::Status::unauthenticated("no authenticated peer"))?;
    let token_pod =
        crate::pod_caller_identity::identify_from_metadata(state.caller_secret.as_ref(), md)
            .map_err(|refused| tonic::Status::unauthenticated(refused.to_string()))?;
    state
        .authz_policy
        .caller_scope(token_pod, &ctx.spiffe_id)
        .map_err(|e| tonic::Status::permission_denied(e.to_string()))
}

/// Resolve a pod named on the wire for a gRPC caller: parse the id, identify
/// the caller, and look the pod up through the SAME ownership-scoped path the
/// HTTP handlers use. A pod the caller may not manage is `NOT_FOUND`, never a
/// distinguishable refusal (#2475; the oracle argument on `get_pod_for_caller`).
pub(crate) async fn grpc_scoped_pod(
    state: &NodeState,
    md: &tonic::metadata::MetadataMap,
    extensions: &tonic::Extensions,
    raw_id: &str,
) -> Result<Arc<PodHandle>, tonic::Status> {
    let id =
        Uuid::parse_str(raw_id).map_err(|_| tonic::Status::invalid_argument("invalid pod id"))?;
    let caller = grpc_caller(state, md, extensions)?;
    get_pod_for_caller(state, id, &caller)
        .await
        .map_err(|_| tonic::Status::not_found("pod not found"))
}

/// Take a base snapshot of a running pod.
///
/// # Why this is an explicit request and not automatic
///
/// Create costs ~480 ms because it writes the whole guest memory to disk, against ~10 ms to
/// restore. Snapshotting every pod at its barrier would pay that on every launch to build bases
/// that mostly go unused. So the decision belongs to whoever knows this program is worth basing —
/// an orchestrator asks, and the node answers with a verdict rather than a courtesy.
///
/// # What it refuses, and why the refusal is the interesting part
///
/// The safety verdict is computed from the HOST's record of what it served this guest, never from
/// anything the guest says: `at_snapshot_barrier` and `personalized` are set as a side effect of
/// answering vsock commands. A pod that has already been handed its broker secret is refused,
/// because that secret is served exactly once and a clone would share it — the failure this
/// barrier exists to prevent, and one that is otherwise completely silent.
pub(crate) async fn snapshot_pod(
    State(state): State<NodeState>,
    Extension(caller): Extension<CallerScope>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let pod = get_pod_for_caller(&state, id, &caller).await?;
    snapshot_running_pod(&state, &pod).await
}

#[cfg(not(target_os = "linux"))]
async fn snapshot_running_pod(
    _state: &NodeState,
    _pod: &Arc<PodHandle>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Err(ApiError::Driver(
        "snapshots require the Firecracker driver, which is Linux-only".to_string(),
    ))
}

#[cfg(target_os = "linux")]
async fn snapshot_running_pod(
    state: &NodeState,
    pod: &Arc<PodHandle>,
) -> Result<Json<serde_json::Value>, ApiError> {
    use crate::snapshot_store::{HostIdentity, Lookup, PublishError, SnapshotStore};

    let crate::DriverState::Firecracker(fc) = &pod.driver_state else {
        return Err(ApiError::Driver(
            "only a Firecracker pod can be snapshotted".to_string(),
        ));
    };
    // Absent only when the VMM's `--version` was unreadable at launch. That is already refused
    // upstream, so reaching here means something changed underneath — which is exactly when
    // naming a snapshot after an assumed version would be worst.
    let Some(inputs) = fc.snapshot.as_ref() else {
        return Err(ApiError::Driver(
            "this pod's VMM version was never established, so a base cannot be named".to_string(),
        ));
    };

    // The two host-recorded facts. A pod whose bridge is gone cannot be shown to be at its
    // barrier, and "cannot be shown" must read as "not", or the gate is decorative.
    let (at_barrier, personalized) = {
        let bridge = fc.workload_api_bridge.lock().await;
        bridge.as_ref().map_or((false, false), |b| {
            let m = b.material();
            (
                m.at_snapshot_barrier
                    .load(std::sync::atomic::Ordering::SeqCst),
                m.personalized.load(std::sync::atomic::Ordering::SeqCst),
            )
        })
    };
    let safety = crate::snapshot::clone_safety(
        &inputs.boot_args,
        at_barrier,
        personalized,
        // No scratch at all is `NeverMounted`: nothing to carry stale metadata.
        &inputs
            .scratch_path
            .as_deref()
            .map_or(crate::snapshot::MountState::NeverMounted, |p| {
                crate::snapshot::mount_state(p)
            }),
    );

    let program = nucleus_spec::identity::program_digest(&pod.spec)
        .map_err(|e| ApiError::Driver(format!("this pod has no program identity: {e}")))?;
    let derivation = inputs.derivation(program);
    let name = derivation.name();

    let store = SnapshotStore::new(state.state_dir.join("snapshots"), HostIdentity::detect());
    match store.lookup(&derivation) {
        // Idempotent: asking twice for a base that exists is not an error, and re-taking it would
        // spend 480 ms to produce a byte-different snapshot of the same program.
        Lookup::Present(m) => {
            return Ok(Json(serde_json::json!({
                "status": "already-present", "derivation": name,
                "created_unix": m.created_unix, "mem_bytes": m.mem_bytes
            })));
        }
        Lookup::ForeignHost {
            taken_on,
            running_on,
        } => {
            // Both machines, deliberately. The whole reason this is a refusal rather than a miss
            // is so somebody can read it and see WHICH two hosts disagree.
            return Err(ApiError::Driver(format!(
                "a base for this derivation exists but was taken on {}/{}, and this node is \
                 {}/{} — restoring across hosts is refused",
                taken_on.arch, taken_on.cpu_model, running_on.arch, running_on.cpu_model
            )));
        }
        Lookup::Damaged(why) => {
            return Err(ApiError::Driver(format!(
                "the existing base for this derivation is unreadable ({why}); remove it first"
            )));
        }
        Lookup::Absent => {}
    }

    let pod_dir = pod
        .log_path
        .parent()
        .ok_or_else(|| ApiError::Driver("this pod has no directory".to_string()))?;
    let sock = {
        let jail = fc.jail.lock().await;
        crate::firecracker_api::api_socket_path(jail.as_ref(), pod_dir)
    };

    // Reclaim what previous attempts stranded before adding another memory image to the disk.
    // A failure here is logged, not fatal: not reclaiming space is a worse reason to refuse a
    // snapshot than running out of it would be to fail one.
    match store.sweep_staging() {
        Ok(swept) if !swept.is_empty() => {
            tracing::info!(count = swept.len(), "reclaimed stranded snapshot staging")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "could not sweep snapshot staging"),
    }

    let incoming = store
        .begin()
        .map_err(|e| ApiError::Driver(format!("could not stage a snapshot: {e}")))?;
    let created = crate::snapshot_vmm::create(&sock, &safety, &incoming.artifacts).await;

    // Resume BEFORE publishing, and regardless of whether the snapshot succeeded. `create` leaves
    // the microVM Paused, so any early return between here and there strands a running pod frozen
    // — a snapshot request must not be able to kill the workload it snapshotted.
    //
    // Resuming the origin is safe by the barrier's own argument: nothing per-pod has been served
    // yet, so the origin and any future clone are not yet distinguishable in a way that matters.
    let resumed = crate::snapshot_vmm::resume(&sock).await;
    created.map_err(ApiError::Driver)?;
    resumed
        .map_err(|e| ApiError::Driver(format!("snapshot taken, but the pod stayed paused: {e}")))?;

    // What the host was NOT providing when this base was taken. Recorded on the artifact rather
    // than checked here: nothing shares memory across pods yet, so refusing an unhardened host
    // would block the only thing that works for a risk that does not exist. But it is a fact about
    // THIS base and cannot be recovered later — harden the host tomorrow and the base would look
    // safer than it was.
    let unmet_hardening: Vec<String> = crate::host_requirements::unmet(
        &crate::host_requirements::sharing_requirements(),
        crate::host_requirements::observe,
    )
    .iter()
    .map(|r| r.what.to_string())
    .collect();
    if !unmet_hardening.is_empty() {
        tracing::info!(
            unmet = ?unmet_hardening,
            "taking a base on a host that is not hardened for cross-pod sharing; recorded on the \
             base so a later sharing decision reads evidence rather than assuming"
        );
    }

    match store.publish(incoming, &derivation, unmet_hardening.clone()) {
        Ok(_) => Ok(Json(serde_json::json!({
            "status": "published", "derivation": name,
            "unmet_hardening": unmet_hardening
        }))),
        // Another launch published the same base while this one was writing. The base the caller
        // wanted exists, which is the outcome they asked for.
        Err(PublishError::AlreadyPresent) => Ok(Json(serde_json::json!({
            "status": "already-present", "derivation": name
        }))),
        Err(e) => Err(ApiError::Driver(format!("could not publish the base: {e}"))),
    }
}

/// Serve the node-signed guest exit report and host metadata.
///
/// The route the SDKs have been calling all along. `Operation::GetReceipt` has existed in the
/// authorization enum since receipts did, and the gRPC surface has served them — but over HTTP
/// this was a 404, so `sdks/python/nucleus_sdk/client.py`'s `get_receipt` could never have worked.
///
/// Read-only, unlike its gRPC twin, which also fires an outward report to the trust API. That
/// asymmetry is deliberate and `pod_receipt`'s module docs carry the argument: a GET should not
/// have an external side effect, and the existing one is contained rather than propagated.
pub(crate) async fn get_receipt(
    State(state): State<NodeState>,
    Extension(caller): Extension<CallerScope>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<Json<crate::pod_receipt::Receipt>, ApiError> {
    use crate::pod_receipt::ReceiptError;
    let pod = get_pod_for_caller(&state, id, &caller).await?;
    match crate::pod_receipt::build(&pod, crate::pod_receipt::ReceiptSigner::of(&state)).await {
        Ok(built) => Ok(Json(built.receipt)),
        // A present pod may have no available exit report. Keep that distinct
        // from lookup's NotFound; neither is the same as a still-running pod.
        Err(e @ ReceiptError::NotExited) => Err(ApiError::Driver(e.to_string())),
        Err(ReceiptError::NoExitReport(_)) => Err(ApiError::ExitReportUnavailable),
        Err(e @ ReceiptError::Malformed(_)) => Err(ApiError::Driver(e.to_string())),
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::{ParentOutOfScope, caller_may_manage, resolve_parent_pod_id};
    use crate::auth::CallerScope;
    use uuid::Uuid;

    /// A registry entry for the parent resolver: a root pod, stamped with the
    /// CI identity that created it, or with none.
    #[derive(Clone)]
    struct Named {
        id: Uuid,
        ci: Option<&'static str>,
    }
    impl super::Lineage for Named {
        fn lineage_id(&self) -> Uuid {
            self.id
        }
        fn lineage_parent(&self) -> Option<Uuid> {
            None
        }
        fn lineage_ci_principal(&self) -> Option<&str> {
            self.ci
        }
    }
    /// The header names no pod the registry holds.
    const NONE: [Named; 0] = [];
    const CI: &str = "spiffe://nucleus.local/ns/github/sa/org-repo";
    const OTHER_CI: &str = "spiffe://nucleus.local/ns/github/sa/org-other";

    fn ci() -> CallerScope {
        CallerScope::CiPrincipal(CI.to_string())
    }

    fn a() -> Uuid {
        Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap()
    }
    fn b() -> Uuid {
        Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
    }
    fn child_of_a() -> Uuid {
        Uuid::parse_str("cccccccc-cccc-4ccc-8ccc-cccccccccccc").unwrap()
    }

    /// **The property this whole arc exists for.** Pod B cannot touch pod A's
    /// child. Before this, any pod holding `ManagePods` could list, read the
    /// logs of, and cancel every pod on the node -- including other tenants'.
    #[test]
    fn a_pod_cannot_manage_another_pods_child() {
        assert!(!caller_may_manage(
            &CallerScope::Pod(b()),
            child_of_a(),
            Some(a()),
            None
        ));
    }

    /// ...and the same for a pod with no recorded parent, which is the state
    /// every pod created by an external orchestrator is in. "Unowned" must not
    /// read as "owned by whoever asks".
    #[test]
    fn an_unparented_pod_is_not_managed_by_an_identified_pod() {
        assert!(!caller_may_manage(
            &CallerScope::Pod(b()),
            child_of_a(),
            None,
            None
        ));
    }

    /// The positive leg: a pod manages its own children.
    #[test]
    fn a_pod_manages_its_own_child() {
        assert!(caller_may_manage(
            &CallerScope::Pod(a()),
            child_of_a(),
            Some(a()),
            None
        ));
    }

    /// And itself, so a pod can read its own logs and cancel itself.
    #[test]
    fn a_pod_manages_itself() {
        assert!(caller_may_manage(&CallerScope::Pod(a()), a(), None, None));
    }

    /// **C2 model↔runtime parity.** The abstract cross-pod noninterference theorem
    /// (`crates/portcullis-core/lean/PodCrossView.lean`, `cross_pod_noninterference`)
    /// proves a pod's view is independent of any other pod's secrets over the view
    /// relation whose lineage filter is `ownedBy p q := q.parent == p || q.id == p`.
    /// That theorem is only *about the code that ships* if the SHIPPED filter is
    /// that same predicate. This pins it: exhaustively over a domain of pod ids,
    /// `caller_may_manage(&CallerScope::Pod(caller), pod, parent, None)` — the predicate the live
    /// listing (`.filter` above, #2199) and the management gate both use — equals
    /// the abstract `ownedBy` formula. Change the shipped predicate and this reds,
    /// so the Lean theorem cannot quietly describe a filter the node does not run.
    ///
    /// Scope: `Some(caller)` only — a pod is always an identified caller. The
    /// `caller = None` branch is the node/operator (sees all), which is outside the
    /// pod-vs-pod subject the theorem is about.
    #[test]
    fn caller_may_manage_matches_the_podview_lineage_filter() {
        let ids = [a(), b(), child_of_a()];
        let parents = [Some(a()), Some(b()), Some(child_of_a()), None];
        let mut saw_true = false;
        let mut saw_false = false;
        for &caller in &ids {
            for &pod in &ids {
                for &parent in &parents {
                    // PodCrossView `ownedBy caller {id = pod, parent}`:
                    //   q.parent == p || q.id == p
                    let abstract_owned = parent == Some(caller) || pod == caller;
                    let shipped = caller_may_manage(&CallerScope::Pod(caller), pod, parent, None);
                    assert_eq!(
                        shipped, abstract_owned,
                        "shipped caller_may_manage diverged from PodCrossView::ownedBy \
                         at caller={caller}, pod={pod}, parent={parent:?}"
                    );
                    if abstract_owned {
                        saw_true = true;
                    } else {
                        saw_false = true;
                    }
                }
            }
        }
        // Non-vacuity: the domain must exercise BOTH verdicts, or the equivalence
        // could hold trivially (a constant predicate would pass a one-sided sweep).
        assert!(
            saw_true && saw_false,
            "parity domain did not exercise both owned and not-owned cases"
        );
    }

    /// **C2 cross-pod set exclusion — the SET the listing actually computes.** The
    /// parity test above pins `caller_may_manage` pointwise; this pins the `.filter`
    /// in `collect_pod_infos` as a set operation: over a registry holding A, A's
    /// child, and a non-lineage sibling B, the scope minted for A yields exactly
    /// {A, child} and *excludes* B. This is the exact function C2 G3's guest→host
    /// `PodList` command will run with a socket-bound caller, so proving it here
    /// proves it for that path too — no second implementation to drift.
    #[test]
    fn scope_to_caller_excludes_a_non_lineage_sibling() {
        #[derive(Clone)]
        struct P {
            id: Uuid,
            parent: Option<Uuid>,
        }
        impl super::Lineage for P {
            fn lineage_id(&self) -> Uuid {
                self.id
            }
            fn lineage_parent(&self) -> Option<Uuid> {
                self.parent
            }
            fn lineage_ci_principal(&self) -> Option<&str> {
                None
            }
        }
        let (a, b, child) = (a(), b(), child_of_a());
        let registry = [
            P {
                id: a,
                parent: None,
            }, // A: an operator-created orchestrator
            P {
                id: child,
                parent: Some(a),
            }, // A's direct child
            P {
                id: b,
                parent: None,
            }, // sibling B — NOT A's child
        ];
        let seen: std::collections::BTreeSet<Uuid> =
            super::scope_to_caller(&registry, &CallerScope::Pod(a))
                .iter()
                .map(|p| p.id)
                .collect();
        // A sees itself and its child...
        assert!(seen.contains(&a), "A's scoped listing must contain A");
        assert!(seen.contains(&child), "A must see its own child");
        // ...and NOT the sibling — cross-pod non-interference at the shared filter.
        assert!(
            !seen.contains(&b),
            "sibling B leaked into A's scoped listing"
        );
        // Non-vacuity: B was genuinely in the input, so this is exclusion, not
        // "B was never there"; and scoping strictly removed something (2 of 3).
        assert!(
            registry.iter().any(|p| p.id == b),
            "test bug: B not in the input registry"
        );
        assert_eq!(seen.len(), 2, "expected exactly {{A, child}}");
    }

    /// **C2 cross-pod isolation, exercised over the live request path.** A pod's
    /// listing is filtered by lineage — but only if the two functions a request
    /// actually traverses agree: the node must (1) identify the caller from the
    /// token it minted, then (2) filter by that identity. The `caller_may_manage`
    /// tests above cover (2) in isolation; the `pod_caller_identity` tests cover
    /// (1). This drives BOTH together through the pod-B-cannot-observe-pod-A
    /// scenario, INCLUDING the forgery `identify_caller` exists to stop — a pod
    /// that could claim another's identity would bypass the filter entirely.
    ///
    /// It is the request-path integration of the same relation `PodCrossView.lean`
    /// proves and increment 2 pinned to the shipped predicate: auth binds the
    /// caller, the filter isolates by lineage, and forgery is rejected. (VM-level
    /// guest isolation and a fully-booted-node HTTP e2e are separate.)
    #[test]
    fn pod_b_cannot_observe_pod_a_across_the_auth_and_filter_path() {
        use crate::pod_caller_identity::{derive_token, identify_caller};
        const SECRET: &[u8] = b"node-wide-management-secret";
        // A and B are node-created siblings — neither is the other's parent.
        let (a, b, a_child) = (a(), b(), child_of_a());

        // (1) Auth: B presents its OWN token and is identified as B.
        let b_token = derive_token(SECRET, b);
        assert_eq!(
            identify_caller(SECRET, Some(&b.to_string()), Some(&b_token)),
            Ok(b),
            "B's own token must identify it as B"
        );

        // The attack the whole mechanism exists to stop: B, holding only its own
        // token, cannot CLAIM to be A — else the lineage filter below is bypassed.
        assert!(
            identify_caller(SECRET, Some(&a.to_string()), Some(&b_token)).is_err(),
            "B's token must NOT authenticate as A"
        );

        // (2) Filter: identified as B, the listing excludes sibling A and A's
        // child, and keeps B itself.
        assert!(
            !caller_may_manage(&CallerScope::Pod(b), a, None, None),
            "B must not see sibling A"
        );
        assert!(
            !caller_may_manage(&CallerScope::Pod(b), a_child, Some(a), None),
            "B must not see A's child"
        );
        assert!(
            caller_may_manage(&CallerScope::Pod(b), b, None, None),
            "B still sees itself"
        );

        // Symmetric non-vacuity: A, correctly identified from its own token, DOES
        // see A and A's child — so the isolation is not the vacuous "nobody sees
        // anything" — but still not sibling B.
        let a_token = derive_token(SECRET, a);
        assert_eq!(
            identify_caller(SECRET, Some(&a.to_string()), Some(&a_token)),
            Ok(a)
        );
        assert!(caller_may_manage(&CallerScope::Pod(a), a, None, None));
        assert!(caller_may_manage(
            &CallerScope::Pod(a),
            a_child,
            Some(a),
            None
        ));
        assert!(
            !caller_may_manage(&CallerScope::Pod(a), b, None, None),
            "A must not see sibling B"
        );
    }

    /// A CI/CD identity reaches the pods stamped with its own ID, and nothing
    /// else: not another CI identity's, not an unstamped pod, not by lineage.
    #[test]
    fn a_ci_identity_manages_exactly_the_pods_stamped_with_it() {
        let ci = "spiffe://nucleus.local/ns/github/sa/org-repo";
        let scope = CallerScope::CiPrincipal(ci.to_string());
        assert!(caller_may_manage(&scope, a(), None, Some(ci)));
        assert!(!caller_may_manage(
            &scope,
            a(),
            None,
            Some("spiffe://nucleus.local/ns/github/sa/org-other")
        ));
        assert!(!caller_may_manage(&scope, a(), None, None));
        assert!(!caller_may_manage(&scope, child_of_a(), Some(a()), None));
    }

    /// A grandchild is NOT reachable: the rule is direct children, not the
    /// descendant closure. Pinned so the narrower scope is a decision on record
    /// rather than something a later reader assumes is a bug.
    #[test]
    fn a_grandchild_is_not_directly_manageable() {
        let grandchild = Uuid::parse_str("dddddddd-dddd-4ddd-8ddd-dddddddddddd").unwrap();
        // grandchild's parent is child_of_a; a() is its grandparent.
        assert!(!caller_may_manage(
            &CallerScope::Pod(a()),
            grandchild,
            Some(child_of_a()),
            None
        ));
    }

    /// An unidentified caller is unchanged. This is what keeps the change from
    /// altering a verdict for operators, who hold the node auth secret and
    /// already have full node authority.
    #[test]
    fn an_unidentified_caller_is_unrestricted() {
        assert!(caller_may_manage(
            &CallerScope::NodeWide,
            child_of_a(),
            Some(a()),
            None
        ));
        assert!(caller_may_manage(
            &CallerScope::NodeWide,
            child_of_a(),
            None,
            None
        ));
    }

    /// Lineage comes from the proof, not the claim. A pod that proves it is B
    /// but names A as parent is recorded as B's child -- otherwise it could
    /// plant a pod under a victim, or disown its own.
    #[test]
    fn a_proved_caller_overrides_the_claimed_parent() {
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::Pod(b()), Some(&a().to_string()), &NONE),
            Ok(Some(b()))
        );
    }

    /// The header still applies when nothing was proved, so external
    /// orchestrators keep working exactly as before.
    #[test]
    fn the_header_still_applies_to_unidentified_callers() {
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, Some(&a().to_string()), &NONE),
            Ok(Some(a()))
        );
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, None, &NONE),
            Ok(None)
        );
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, Some("not-a-uuid"), &NONE),
            Ok(None)
        );
    }

    /// The two legs together: what a forged header buys an identified caller is
    /// nothing. Stated as its own test because this is the sentence the design
    /// rests on, and it should fail by name if the precedence is ever flipped.
    #[test]
    fn forging_the_parent_header_gains_an_identified_pod_nothing() {
        // B claims to be A's child, hoping to be handed A's children.
        let recorded = resolve_parent_pod_id(&CallerScope::Pod(b()), Some(&a().to_string()), &NONE);
        assert_eq!(recorded, Ok(Some(b())), "the proof must win");
        // And it still cannot reach A's child.
        assert!(!caller_may_manage(
            &CallerScope::Pod(b()),
            child_of_a(),
            Some(a()),
            None
        ));
    }

    // ── #3126: a CI identity names only its own pods as parent ────────────

    /// A CI identity that names, as parent, a pod another CI identity created,
    /// an unstamped pod, or a pod that does not exist is refused, naming the
    /// pod. Each would plant its pod in a lineage it does not own: the named
    /// pod's scope, listing, cascade and lockdown would all reach it.
    #[test]
    fn a_ci_identity_cannot_name_a_pod_outside_its_scope_as_parent() {
        let theirs = Named {
            id: a(),
            ci: Some(OTHER_CI),
        };
        let unstamped = Named { id: b(), ci: None };
        for (what, registry) in [("another CI's", [theirs]), ("an unstamped", [unstamped])] {
            let id = registry[0].id;
            assert_eq!(
                resolve_parent_pod_id(&ci(), Some(&id.to_string()), &registry),
                Err(ParentOutOfScope(id)),
                "{what} pod"
            );
        }
        assert_eq!(
            resolve_parent_pod_id(&ci(), Some(&child_of_a().to_string()), &NONE),
            Err(ParentOutOfScope(child_of_a())),
            "a pod that does not exist: refused alike, so no existence oracle"
        );
    }

    /// The control: its own pod -- stamped with its ID by the node -- it may
    /// name; and no header, or one that is not a pod id, is no parent.
    #[test]
    fn a_ci_identity_names_its_own_pod_as_parent() {
        let mine = [Named {
            id: a(),
            ci: Some(CI),
        }];
        assert_eq!(
            resolve_parent_pod_id(&ci(), Some(&a().to_string()), &mine),
            Ok(Some(a()))
        );
        assert_eq!(resolve_parent_pod_id(&ci(), None, &mine), Ok(None));
        assert_eq!(
            resolve_parent_pod_id(&ci(), Some("not-a-uuid"), &mine),
            Ok(None)
        );
    }

    /// The operator's header is unchanged: it names any pod, in the registry
    /// or not, stamped by any CI identity or by none.
    #[test]
    fn the_operator_still_names_any_parent() {
        let theirs = [Named {
            id: a(),
            ci: Some(OTHER_CI),
        }];
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, Some(&a().to_string()), &theirs),
            Ok(Some(a()))
        );
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, Some(&b().to_string()), &NONE),
            Ok(Some(b()))
        );
    }

    // ── #2475: the gRPC surface uses the same ownership predicate ─────────

    /// The HTTP-side property, run against the lookup the gRPC handlers now
    /// call: pod B cannot resolve A's child by id; A can; the operator can.
    #[test]
    fn scoped_lookup_refuses_another_pods_child_by_id() {
        #[derive(Clone)]
        struct P {
            id: Uuid,
            parent: Option<Uuid>,
        }
        impl super::Lineage for P {
            fn lineage_id(&self) -> Uuid {
                self.id
            }
            fn lineage_parent(&self) -> Option<Uuid> {
                self.parent
            }
            fn lineage_ci_principal(&self) -> Option<&str> {
                None
            }
        }
        let (a, b, child) = (a(), b(), child_of_a());
        let registry = [
            P {
                id: a,
                parent: None,
            },
            P {
                id: child,
                parent: Some(a),
            },
            P {
                id: b,
                parent: None,
            },
        ];
        assert!(
            super::scoped_lookup(&registry, child, &CallerScope::Pod(b)).is_none(),
            "B cannot reach A's child"
        );
        assert!(
            super::scoped_lookup(&registry, child, &CallerScope::Pod(a)).is_some(),
            "A manages its child"
        );
        assert!(
            super::scoped_lookup(&registry, child, &CallerScope::NodeWide).is_some(),
            "the operator sees everything"
        );
        assert!(
            super::scoped_lookup(&registry, a, &CallerScope::Pod(b)).is_none(),
            "a sibling is out of reach"
        );
        assert!(
            super::scoped_lookup(&registry, Uuid::new_v4(), &CallerScope::NodeWide).is_none(),
            "absent is absent"
        );
    }

    /// Structural: no gRPC pod-management handler reaches the registry through
    /// the unscoped lookup any more, and the listing is scoped.
    #[test]
    fn every_grpc_pod_handler_goes_through_the_scoped_lookup() {
        let main = include_str!("main.rs");
        let start = main
            .find("impl NodeService for GrpcService")
            .expect("the gRPC service impl");
        let grpc = &main[start..];
        assert!(
            !grpc.contains("pod_api::get_pod("),
            "an unscoped lookup survived in the gRPC impl"
        );
        assert!(
            !grpc.contains("CallerScope::NodeWide"),
            "the gRPC listing is unscoped"
        );
        assert!(
            grpc.matches("grpc_scoped_pod(").count() >= 6,
            "every id-taking handler is scoped"
        );
    }
}

// ── The handlers, against a real `NodeState` ────────────────────────────────
//
// Everything in `ownership_tests` is about the pure predicates. The handlers
// themselves — the things a request actually reaches — were covered by nothing,
// because each takes a `NodeState`, and nothing outside `main()` built one.
//
// It turns out `NodeState` is built almost entirely from parsed `Args`, so a
// test can parse the same defaults an operator would get and assemble the rest.
// The command walk over this surface, on the same fixture below.
#[cfg(all(test, feature = "local-driver"))]
mod walk;
// gRPC handlers scope their caller as HTTP does, on the same fixture.
#[cfg(all(test, feature = "local-driver"))]
mod grpc_scope_tests;
// Delegation chains through real admission, spawn, reaper and lockdown.
#[cfg(all(test, feature = "local-driver"))]
mod chain_walk;
// #2702's host-side properties, measured against a compromised-guest double.
#[cfg(all(test, feature = "local-driver"))]
mod trust_boundary;

// No subsystem is faked: this is the real `PodAuthority`, the real
// `NetworkAllocator`, the real signing key loaded off disk.
//
// `local-driver` is not a default feature; CI's coverage job runs
// `--all-features`, which compiles this.
#[cfg(all(test, feature = "local-driver"))]
pub(crate) mod handler_tests {
    mod boot_identity {
        use super::*;
        include!("pod_boot_identity_tests.rs");
    }
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    /// The arguments an operator running the local driver would get.
    fn args(state_dir: &std::path::Path) -> crate::Args {
        <crate::Args as clap::Parser>::parse_from([
            "nucleus-node",
            "--state-dir",
            state_dir.to_str().expect("utf-8 tempdir"),
            "--driver",
            "local",
            "--allow-local-driver",
        ])
    }

    /// One HTTP client for every fixture in the test process, cloned into each.
    ///
    /// Building a client loads and parses the platform's root certificates, and in a
    /// test build that is ~20 ms of CPU: measured 2026-10-02, it was about 70% of the
    /// pod census, which builds a `NodeState` for each of its 1056 runs and never
    /// sends a request. A clone shares the client, so it is built once.
    ///
    /// No connection is kept between requests. Every `#[tokio::test]` has its own
    /// runtime, and a pooled connection belongs to the runtime that opened it; with
    /// no idle pool, none can outlive its test or be handed to another one.
    fn http_client() -> reqwest::Client {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        CLIENT
            .get_or_init(|| {
                reqwest::Client::builder()
                    .pool_max_idle_per_host(0)
                    .build()
                    .expect("a test HTTP client")
            })
            .clone()
    }

    /// Mirrors `main()`'s construction. A field added to `NodeState` breaks this
    /// at compile time, which is the right failure: the fixture should not drift
    /// silently away from what the node actually runs with.
    pub(crate) fn state(dir: &tempfile::TempDir) -> NodeState {
        // `main()` installs this before building any client; this crate takes
        // reqwest with `rustls-no-provider`, so `Client::new()` PANICS without
        // it. Idempotent, so every test may call it.
        let _ = nucleus_tls_provider::ring_provider().install_default();
        let a = args(dir.path());
        let authority =
            Arc::new(crate::pod_authority::PodAuthority::from_args(&a).expect("authority"));
        NodeState {
            request_proofs: None,
            pods: Arc::new(Mutex::new(HashMap::new())),
            intake: crate::node_drain::Intake::open(),
            state_dir: a.state_dir.clone(),
            host_roots: a.host_paths.ensure(&a.state_dir).expect("host roots"),
            guest_report: Arc::new(crate::guest_report::GuestReport::measure(
                &a.host_paths.artifacts_root,
            )),
            pod_ceilings: a.pod_ceilings.ceilings(),
            node_capacity: crate::node_capacity::Capacity::new(65536, 128),
            driver: a.driver.clone(),
            tool_proxy_path: a.tool_proxy_path.clone(),
            local_children: match crate::local_driver_opt_in(&a.driver, a.allow_local_driver) {
                nucleus::UnsandboxedOptIn::Absent => {
                    crate::bare_tier_separation::LocalChildren::NotOptedIn
                }
                nucleus::UnsandboxedOptIn::Explicit | nucleus::UnsandboxedOptIn::Subordinate(_) => {
                    crate::bare_tier_separation::LocalChildren::SharedUid
                }
            },
            firecracker_path: a.firecracker_path.clone(),
            firecracker_pool: None,
            firecracker_api_boot: a.firecracker_api_boot,
            firecracker_netns: a.firecracker_netns,
            firecracker_netns_drift_check: a.firecracker_netns_drift_check,
            firecracker_netns_drift_interval: std::time::Duration::from_secs(
                a.firecracker_netns_drift_interval_secs,
            ),
            firecracker_seccomp_verify: a.firecracker_seccomp_verify,
            firecracker_jailer: a.firecracker_jailer,
            jailer_path: a.jailer_path.clone(),
            jailer_chroot_base: a.jailer_chroot_base.clone(),
            jailer_uid: a.jailer_uid,
            jailer_gid: a.jailer_gid,
            egress_proxy: crate::egress_proxy::ProxyConfig::from_flags(
                a.egress_proxy_bin.clone(),
                a.egress_proxy_uid.get(),
                a.egress_proxy_gid,
            ),
            jailer_limits: a.jailer_limits.limits(),
            sealed_rootfs: None,
            network_allocator: Arc::new(crate::net::NetworkAllocator::new()),
            listen_addr: a.listen.clone(),
            caller_secret: Arc::new([7u8; 32]),
            approval_signer: Arc::new(
                crate::keys::load_or_create_approval_signing_key(
                    &a.state_dir,
                    &crate::pod_authority::NO_TPM.node_keys,
                )
                .expect("approval key"),
            ),
            proxy_actor: None,
            trusted_postures: crate::posture::PostureRegistry::from_operator_str(""),
            audit_sinks: Arc::new(a.audit_sinks.load().expect("audit sinks")),
            memory: Arc::new(
                a.memory
                    .load(
                        &a.host_paths.ensure(&a.state_dir).unwrap(),
                        &a.state_dir,
                        &authority,
                    )
                    .unwrap(),
            ),
            decisions: None,
            audit_minter: None,
            drand_config: None,
            identity_manager: None,
            broker_listen: a.broker_listen,
            broker_enforcing: crate::broker_rollout::resolve_host_spec_enforcement(
                &a.driver,
                a.broker_enforcing,
            )
            .expect("the fixture's driver resolves"),
            workload_landlock: nucleus::LandlockWaiver::Absent,
            staging_budget: crate::broker_stream::staging_budget::Budget::new(
                crate::broker_stream::staging_budget::DEFAULT_BYTES,
            )
            .unwrap(),
            egress_stream_limits: crate::broker_stream::StreamLimits::new(
                a.egress_stream_max_request_bytes,
                a.egress_stream_max_response_bytes,
            )
            .expect("the default stream bounds are non-zero"),
            authz_policy: crate::auth::AuthorizationPolicy::new(&a.identity_trust_domain),
            container_image: a.container_image.clone(),
            container_mediation: a.container_mediation,
            container_network: a.container_network.clone(),
            container_pool: None,
            docker: None,
            trust_gate: crate::trust_gate::TrustGateConfig::from_env(
                &a.state_dir,
                &crate::pod_authority::NO_TPM.node_keys,
                crate::insecure_mode::EvidenceTier::of(crate::local_driver_opt_in(
                    &a.driver,
                    a.allow_local_driver,
                )),
            )
            .expect("trust gate"),
            node_platform: std::sync::Arc::new(
                crate::node_evidence::NodePlatformSource::Unattested("test node".into()),
            ),
            authority,
            #[cfg(target_os = "linux")]
            decision_epochs: Arc::new(crate::host_decide::EpochSource::seeded()),
            http_client: http_client(),
            lockdown_tx: tokio::sync::broadcast::channel::<crate::proto::LockdownCommand>(16).0,
            lockdowns: Arc::default(),
            eval_cells: crate::eval_cell::Admitted::none(),
            links: crate::pod_links::shared(),
        }
    }

    /// #3032, end to end: a create whose future is dropped mid-boot (its client
    /// went away) hands its budget reservation back. The "tool proxy" here never
    /// announces, so the spawn is still pending when the future is dropped and
    /// neither arm of the spawn's `match` runs: the path that used to leak.
    #[tokio::test]
    async fn a_create_dropped_mid_boot_hands_its_budget_back() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut st = state(&dir);
        st.node_capacity = crate::node_capacity::Capacity::new(640, 1);
        // The script must be EXECUTABLE where it lives, and a temp dir need not
        // be: a hardened host mounts /tmp noexec (the guest does, see
        // nucleus-guest-init's GUEST_MOUNTS), the exec fails at once, the spawn's
        // Err arm releases the reservation, and the create never reaches the
        // await this test exists to drop. The test binary's own directory is
        // executable wherever the test runs at all.
        let exe = std::env::current_exe().expect("the test binary's path");
        let bin = tempfile::Builder::new()
            .prefix("never-announces")
            .tempdir_in(exe.parent().expect("the test binary's directory"))
            .expect("a temp dir beside the test binary");
        let proxy = bin.path().join("never-announces.sh");
        std::fs::write(&proxy, "#!/bin/sh\nexec sleep 10\n").expect("script");
        std::fs::set_permissions(&proxy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        st.tool_proxy_path = proxy;
        let spec = || {
            let work = st.state_dir.join("w");
            std::fs::create_dir_all(&work).expect("work dir");
            let mut spec: nucleus_spec::PodSpec =
                serde_json::from_str(r#"{"apiVersion":"nucleus/v1","kind":"Pod","spec":{"policy":{"type":"profile","name":"default"}}}"#)
                    .expect("minimal spec");
            spec.spec.work_dir = work;
            spec
        };
        let parent = uuid::Uuid::new_v4();
        let root = crate::pod_authority::Admission {
            caller_spiffe_id: st.authority.root_minter().to_string(),
            caller_pod: None,
            header_cert: None,
        };
        st.authority
            .admit_kept(&root, &spec(), parent)
            .await
            .expect("the parent is admitted");
        let from_parent = crate::pod_authority::Admission {
            caller_spiffe_id: format!("spiffe://nucleus.local/ns/pods/sa/{parent}"),
            caller_pod: Some(parent),
            header_cert: None,
        };

        let create = crate::create_pod_internal(&st, spec(), Some(parent), None, from_parent);
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(1), create).await;
        if let Ok(early) = outcome {
            panic!("the create must still be booting when it is dropped; it returned {early:?}");
        }

        drop(
            st.node_capacity
                .reserve(&spec())
                .expect("dropped create returns node capacity"),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while st.authority.live_children(parent).await != Some(0) {
            assert!(
                std::time::Instant::now() < deadline,
                "the dropped create kept its reservation against the parent"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn completed_teardown_returns_node_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = state(&dir);
        st.node_capacity = crate::node_capacity::Capacity::new(640, 1);
        let id = register(&st, None).await;
        let pod = st.pods.lock().await.get(&id).unwrap().clone();
        *pod.capacity.lock().await = Some(st.node_capacity.reserve(&pod.spec).unwrap());
        assert!(st.node_capacity.reserve(&pod.spec).is_err());
        pod.cancel().await.unwrap();
        drop(st.node_capacity.reserve(&pod.spec).unwrap());
    }

    /// A cancel whose client gives up still finishes teardown. Stage node,
    /// 2026-10-13: a cancel request timed out at the client, its handler future was
    /// dropped mid-teardown, and the pod's capacity stayed held. Teardown is made to
    /// wait here by holding the capacity lock it takes last.
    #[tokio::test]
    async fn a_dropped_cancel_request_still_returns_node_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = state(&dir);
        st.node_capacity = crate::node_capacity::Capacity::new(640, 1);
        let id = register(&st, None).await;
        let pod = st.pods.lock().await.get(&id).unwrap().clone();
        *pod.capacity.lock().await = Some(st.node_capacity.reserve(&pod.spec).unwrap());
        let held = pod.capacity.lock().await;
        let request = crate::pod_links::cancel_unlinked(&st, &pod);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), request)
                .await
                .is_err(),
            "teardown must still be waiting when the request is dropped"
        );
        drop(held);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while st.node_capacity.reserve(&pod.spec).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the dropped cancel abandoned teardown and kept the pod's capacity"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// A registered pod, running, optionally owned by `parent`.
    pub(crate) async fn register(st: &NodeState, parent: Option<uuid::Uuid>) -> uuid::Uuid {
        register_full(st, parent, &[], None).await
    }

    /// `register`, with `labels` on the spec — as the node would have stamped them.
    pub(crate) async fn register_labelled(
        st: &NodeState,
        parent: Option<uuid::Uuid>,
        labels: &[(&str, &str)],
    ) -> uuid::Uuid {
        register_full(st, parent, labels, None).await
    }

    /// [`register`], with the certificate root identity the node recorded.
    pub(crate) async fn register_as(
        st: &NodeState,
        parent: Option<uuid::Uuid>,
        owner: Option<&str>,
    ) -> uuid::Uuid {
        register_full(st, parent, &[], owner).await
    }

    async fn register_full(
        st: &NodeState,
        parent: Option<uuid::Uuid>,
        labels: &[(&str, &str)],
        owner: Option<&str>,
    ) -> uuid::Uuid {
        let dir = st.state_dir.join("w");
        std::fs::create_dir_all(&dir).expect("work dir");
        let mut spec: nucleus_spec::PodSpec =
            serde_json::from_str(r#"{"apiVersion":"nucleus/v1","kind":"Pod","spec":{"policy":{"type":"profile","name":"default"}}}"#)
                .expect("minimal spec");
        spec.spec.work_dir = dir;
        for (k, v) in labels {
            spec.metadata.labels.insert(k.to_string(), v.to_string());
        }
        let id = uuid::Uuid::new_v4();
        let child = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("a child spawns");
        let handle = Arc::new(crate::PodHandle {
            id,
            execution_deadline: crate::lifecycle::execution_deadline(&spec).unwrap(),
            manifest_hash: crate::delivered_spec::fixture_hash(&spec),
            spec,
            created_at: 1_757_000_000,
            log_path: st.state_dir.join("pod.log"),
            proxy_addr: Mutex::new(Some("http://127.0.0.1:1".to_string())),
            driver_state: crate::DriverState::Local(Box::new(crate::LocalPod {
                child: Mutex::new(child),
                signed_proxy: Mutex::new(None),
                // What `spawn_local_pod` passes when no workspace is granted.
                subordinate_ids: None,
                workload_door: crate::lifecycle::local_workload_door(&crate::lifecycle::pod_dir(
                    &st.state_dir,
                    id,
                ))
                .expect("door path"),
            })),
            parent_pod_id: parent,
            posture_stamp: None,
            owner: owner.map(str::to_string),
            capacity: tokio::sync::Mutex::new(None),
            // A fixture names no lineage: a child of it is refused memory, never given a guess.
            memory_lineage: crate::memory_provisioning::LineageRoot::Unresolved {
                parent: uuid::Uuid::nil(),
            },
        });
        st.pods.lock().await.insert(id, handle);
        id
    }

    /// A local pod that exits on its own is cleaned up by the reaper
    /// (`cleanup_after_exit`), not cancelled. Its signed proxy must stop either way.
    /// Local cleanup used to do nothing while cancel shut the proxy down, so a pod
    /// that finished normally left its proxy listening for the node's lifetime.
    #[tokio::test]
    async fn a_local_pod_that_exits_on_its_own_stops_its_signed_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let target: std::net::SocketAddr = "127.0.0.1:9".parse().expect("addr");
        let proxy = crate::signed_proxy::SignedProxy::start(
            target,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[7; 32])),
            None,
        )
        .await
        .expect("signed proxy starts");
        let listening = proxy.listen_addr();
        // Non-vacuity: the proxy is up before the pod exits.
        assert!(tokio::net::TcpStream::connect(listening).await.is_ok());

        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("a child spawns");
        let _ = child.wait().await;
        let mut spec: nucleus_spec::PodSpec =
            serde_json::from_str(r#"{"apiVersion":"nucleus/v1","kind":"Pod","spec":{"policy":{"type":"profile","name":"default"}}}"#)
                .expect("minimal spec");
        spec.spec.work_dir = dir.path().to_path_buf();
        let handle = crate::PodHandle {
            id: uuid::Uuid::new_v4(),
            execution_deadline: crate::lifecycle::execution_deadline(&spec).unwrap(),
            manifest_hash: crate::delivered_spec::fixture_hash(&spec),
            spec,
            created_at: 1_757_000_000,
            log_path: st.state_dir.join("pod.log"),
            proxy_addr: Mutex::new(None),
            driver_state: crate::DriverState::Local(Box::new(crate::LocalPod {
                child: Mutex::new(child),
                signed_proxy: Mutex::new(Some(proxy)),
                subordinate_ids: None,
                workload_door: std::path::PathBuf::from("/nonexistent/workload.sock"),
            })),
            parent_pod_id: None,
            posture_stamp: None,
            owner: None,
            capacity: tokio::sync::Mutex::new(None),
            // A fixture names no lineage: a child of it is refused memory, never given a guess.
            memory_lineage: crate::memory_provisioning::LineageRoot::Unresolved {
                parent: uuid::Uuid::nil(),
            },
        };
        assert!(matches!(
            handle.status().await,
            crate::PodState::Exited { .. }
        ));

        handle.cleanup_after_exit().await.unwrap();

        // The direct observable, and the defect's own shape: cleanup TOOK the proxy and awaited
        // its shutdown. `LocalPod::teardown` does `.take()` then `SignedProxy::shutdown().await`,
        // so an empty slot means both happened. This cannot race with anything.
        let crate::DriverState::Local(local) = &handle.driver_state else {
            unreachable!("the handle above was built with a Local driver")
        };
        assert!(
            local.signed_proxy.lock().await.is_none(),
            "cleanup_after_exit left the signed proxy attached to the pod"
        );

        // And the end-to-end one: it stops answering. POLLED, not sampled once, because
        // "connect succeeds" is NOT evidence that a listener is alive.
        //
        // Measured 2026-09-20 on macOS, running this crate's tests with 16 threads: for 10-20 ms
        // after the listener is dropped, a connect to its port still completes. Sometimes an
        // accepted connection is still draining, and an immediate `TcpListener::bind` of the same
        // address reports AddrInUse; sometimes nothing holds it at all and that same bind
        // SUCCEEDS while connect keeps completing. The second case is the giveaway -- the port is
        // free, so no proxy is listening, and the assertion was reading the loopback stack rather
        // than this code. It reproduced in isolation from `SignedProxy::shutdown` alone, with no
        // pod machinery involved.
        //
        // Polling loses none of the test's force. The bug it guards is a proxy that listened for
        // the node's whole lifetime: that one never refuses, so it still fails, just ten seconds
        // later. Sampling once cost five open PRs a red on `Code Coverage (llvm-cov)`, whose
        // instrumentation is slow enough to lose this race about one run in six.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::net::TcpStream::connect(listening).await.is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the signed proxy of a pod that exited on its own is still listening"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    async fn cancel_all(st: &NodeState) {
        for (_, h) in st.pods.lock().await.iter() {
            let _ = h.cancel().await;
        }
    }

    fn exits_audited(st: &NodeState) -> usize {
        std::fs::read_to_string(st.state_dir.join("lifecycle.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("\"pod_exited\""))
            .count()
    }

    /// An exited pod is reaped ONCE. Exited pods stay in the registry, and the
    /// reaper used to redo everything for them on every pass: another `pod_exited`
    /// entry in the lifecycle audit log each 10 s (one pod recorded six exits on a
    /// live node), and another identity release, which warned that the registry
    /// keys had drifted apart because the first release had already removed them.
    #[tokio::test]
    async fn an_exited_pod_is_reaped_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let pod = register(&st, None).await;
        let _cancelled = cancel_pod(
            State(st.clone()),
            Extension(CallerScope::NodeWide),
            AxumPath(pod),
        )
        .await
        .expect("cancel");

        let mut reaped = std::collections::HashSet::new();
        crate::reap_once(&st, &mut reaped).await;
        // Non-vacuity: the pod did exit, and the first pass did audit it.
        assert_eq!(exits_audited(&st), 1, "the first pass audits the exit");
        crate::reap_once(&st, &mut reaped).await;
        crate::reap_once(&st, &mut reaped).await;
        assert_eq!(
            exits_audited(&st),
            1,
            "a later pass re-audited the same exit"
        );
    }

    /// Reaping once must not mean cascading once: a child still running under a
    /// parent that exited is cancelled on the next pass even if the parent was
    /// already reaped, so a cascade that failed is retried rather than lost.
    #[tokio::test]
    async fn a_child_of_an_already_reaped_parent_is_still_cascaded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let parent = register(&st, None).await;
        let _cancelled = cancel_pod(
            State(st.clone()),
            Extension(CallerScope::NodeWide),
            AxumPath(parent),
        )
        .await
        .expect("cancel");
        let mut reaped = std::collections::HashSet::new();
        crate::reap_once(&st, &mut reaped).await;

        // A child that is running under the reaped parent when a later pass comes.
        let child = register(&st, Some(parent)).await;
        crate::reap_once(&st, &mut reaped).await;
        let state_of = get_pod(&st, child).await.expect("child").status().await;
        assert!(
            !matches!(state_of, crate::PodState::Running),
            "a running child of an exited parent was left running: {state_of:?}"
        );
        cancel_all(&st).await;
    }

    /// An unidentified caller — an operator on the node's own API — sees every
    /// pod. A pod caller sees only its own lineage. This is the same rule the
    /// predicates state, asserted here through the handler that applies it.
    #[tokio::test]
    async fn collect_pod_infos_scopes_to_the_callers_lineage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let a = register(&st, None).await;
        let b = register(&st, None).await;
        let child_of_a = register(&st, Some(a)).await;

        let all = collect_pod_infos(&st, &CallerScope::NodeWide).await;
        assert_eq!(all.len(), 3, "an operator sees every pod");

        let seen: Vec<uuid::Uuid> = collect_pod_infos(&st, &CallerScope::Pod(a))
            .await
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert!(seen.contains(&a), "a pod sees itself");
        assert!(seen.contains(&child_of_a), "and its own child");
        assert!(!seen.contains(&b), "never a sibling: {seen:?}");
        cancel_all(&st).await;
    }

    /// A pod that exists is found; one that does not is a 404 rather than a
    /// panic or an empty success.
    #[tokio::test]
    async fn get_pod_finds_a_registered_pod_and_refuses_an_unknown_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let id = register(&st, None).await;

        let found = get_pod(&st, id).await.expect("a registered pod is found");
        assert_eq!(found.id, id);

        let Err(err) = get_pod(&st, uuid::Uuid::new_v4()).await else {
            panic!("an unknown id must not resolve");
        };
        assert!(matches!(err, ApiError::NotFound), "{err:?}");
        cancel_all(&st).await;
    }

    /// The scoped lookup is the one a pod's request goes through, and it must
    /// refuse a sibling BY ID — otherwise lineage scoping is only a filter on
    /// listings and not on access.
    #[tokio::test]
    async fn a_pod_cannot_fetch_a_sibling_by_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let a = register(&st, None).await;
        let b = register(&st, None).await;

        assert!(
            get_pod_for_caller(&st, a, &CallerScope::Pod(a))
                .await
                .is_ok(),
            "a pod reaches itself"
        );
        assert!(
            get_pod_for_caller(&st, b, &CallerScope::Pod(a))
                .await
                .is_err(),
            "a pod must not reach a sibling by naming its id"
        );
        assert!(
            get_pod_for_caller(&st, b, &CallerScope::NodeWide)
                .await
                .is_ok(),
            "an operator reaches any pod"
        );
        cancel_all(&st).await;
    }

    /// Cancelling stops the pod but LEAVES it in the registry.
    ///
    /// Worth pinning because it is easy to assume otherwise — nothing in the
    /// node removes a pod from `state.pods`, so a cancelled pod stays listable
    /// and fetchable with its state now `Exited`. A reader who assumed removal
    /// would misread the 404 the receipt route returns next (see below).
    #[tokio::test]
    async fn a_cancelled_pod_stops_but_stays_addressable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let id = register(&st, None).await;

        let _cancelled = cancel_pod(
            axum::extract::State(st.clone()),
            axum::Extension(CallerScope::NodeWide),
            axum::extract::Path(id),
        )
        .await
        .expect("a running pod cancels");

        let pod = get_pod(&st, id)
            .await
            .expect("a cancelled pod is still registered");
        assert!(
            matches!(pod.status().await, crate::PodState::Exited { .. }),
            "cancel must actually stop the child"
        );
    }

    /// Cancellation retains the pod, but may leave no exit report. Preserve
    /// the receipt route's 404 while telling the operator which fact is absent.
    #[tokio::test]
    async fn a_pod_with_no_exit_report_is_not_reported_as_a_missing_pod() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let id = register(&st, None).await;
        let _cancelled = cancel_pod(
            axum::extract::State(st.clone()),
            axum::Extension(CallerScope::NodeWide),
            axum::extract::Path(id),
        )
        .await
        .expect("cancels");

        // The pod still exists; only its report is unavailable.
        assert!(get_pod(&st, id).await.is_ok());
        let Err(err) = get_receipt(
            axum::extract::State(st.clone()),
            axum::Extension(CallerScope::NodeWide),
            axum::extract::Path(id),
        )
        .await
        else {
            panic!("no exit report, so no receipt");
        };
        assert!(matches!(err, ApiError::ExitReportUnavailable), "{err:?}");
        use axum::response::IntoResponse as _;
        use http_body_util::BodyExt as _;
        let response = err.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "pod exit report is unavailable");
    }

    /// A receipt is refused for a pod that has not exited — the handler carries
    /// `pod_receipt`'s distinction rather than flattening it.
    #[tokio::test]
    async fn a_receipt_for_a_running_pod_is_refused_not_fabricated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let id = register(&st, None).await;

        let Err(err) = get_receipt(
            axum::extract::State(st.clone()),
            axum::Extension(CallerScope::NodeWide),
            axum::extract::Path(id),
        )
        .await
        else {
            panic!("a running pod has no receipt");
        };
        let rendered = format!("{err:?}");
        assert!(
            rendered.contains("has not exited"),
            "the caller must be told to wait, not that the pod is missing: {rendered}"
        );
        cancel_all(&st).await;
    }

    // ── Federated tenants (ADR 0001) ────────────────────────────────────────
    //
    // Two tenants' pods side by side. Every per-pod route resolves through
    // `get_pod_for_caller`, so each is driven through its real handler here:
    // a tenant sees its own pod and gets 404 — not 403 — for the other's.

    const TENANT_A: &str = "spiffe://tenant-a.example.invalid/ns/rt-a/sa/alice";
    const TENANT_B: &str = "spiffe://tenant-b.example.invalid/ns/rt-b/sa/bob";

    fn tenant(td: &str) -> CallerScope {
        CallerScope::Tenant(td.to_string())
    }

    #[tokio::test]
    async fn a_tenant_reaches_its_own_pods_and_404s_on_anothers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let st = state(&dir);
        let a = register_as(&st, None, Some(TENANT_A)).await;
        let b = register_as(&st, None, Some(TENANT_B)).await;
        let operators = register(&st, None).await;
        let (ta, tb) = (
            tenant("tenant-a.example.invalid"),
            tenant("tenant-b.example.invalid"),
        );

        assert!(get_pod_for_caller(&st, a, &ta).await.is_ok());
        for other in [b, operators] {
            assert!(matches!(
                get_pod_for_caller(&st, other, &ta).await,
                Err(ApiError::NotFound)
            ));
            let logs = pod_logs(State(st.clone()), Extension(ta.clone()), AxumPath(other)).await;
            assert!(matches!(logs, Err(ApiError::NotFound)), "logs");
            let receipt =
                get_receipt(State(st.clone()), Extension(ta.clone()), AxumPath(other)).await;
            assert!(matches!(receipt, Err(ApiError::NotFound)), "receipt");
            let cancel =
                cancel_pod(State(st.clone()), Extension(ta.clone()), AxumPath(other)).await;
            assert!(matches!(cancel, Err(ApiError::NotFound)), "cancel");
        }
        // The refusals above did not cancel B's pod: B still reaches it.
        assert!(get_pod_for_caller(&st, b, &tb).await.is_ok());

        let listed: Vec<Uuid> = collect_pod_infos(&st, &ta)
            .await
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(listed, vec![a], "a tenant lists exactly its own pods");
        assert_eq!(
            collect_pod_infos(&st, &CallerScope::NodeWide).await.len(),
            3,
            "the operator lists all"
        );
        cancel_all(&st).await;
    }

    /// Snapshot is refused to a tenant at the policy, whatever the pod.
    #[test]
    fn a_tenant_may_not_snapshot() {
        use crate::auth::{AuthContext, AuthorizationPolicy, Operation};
        let policy = AuthorizationPolicy::new("node.local")
            .with_federated_trust_domains(["tenant-a.example.invalid"]);
        let ctx = AuthContext::from_spiffe(TENANT_A.to_string());
        for op in [
            Operation::CreatePod,
            Operation::ListPods,
            Operation::GetPod,
            Operation::CancelPod,
            Operation::StreamLogs,
            Operation::GetReceipt,
        ] {
            assert!(policy.authorize(&ctx, op).is_ok(), "{op:?}");
        }
        assert!(policy.authorize(&ctx, Operation::SnapshotPod).is_err());
        assert!(policy.authorize(&ctx, Operation::Lockdown).is_err());
        // An unbound foreign domain is still refused outright.
        let stranger = AuthContext::from_spiffe(TENANT_B.to_string());
        assert!(policy.authorize(&stranger, Operation::GetPod).is_err());
        // And a tenant is never let onto the gRPC surface, which does not scope
        // by tenant.
        let mut req = tonic::Request::new(());
        req.extensions_mut().insert(ctx);
        assert!(crate::auth::authorize_grpc_operation(&req, &policy, Operation::GetPod).is_err());
    }

    /// The resolver both transports use: a tenant is a tenant, not node-wide.
    #[test]
    fn a_federated_peer_resolves_to_its_tenant_not_the_operator() {
        use crate::auth::AuthorizationPolicy;
        let policy = AuthorizationPolicy::new("node.local")
            .with_operator_identity("spiffe://node.local/ns/system/sa/cli")
            .with_federated_trust_domains(["tenant-a.example.invalid"]);
        let resolve = |id: &str| policy.caller_scope(None, id).expect("a placed identity");
        assert_eq!(resolve(TENANT_A), tenant("tenant-a.example.invalid"));
        assert_eq!(
            resolve("spiffe://node.local/ns/system/sa/cli"),
            CallerScope::NodeWide
        );
        let pod = Uuid::new_v4();
        assert_eq!(
            resolve(&format!("spiffe://node.local/ns/pods/sa/{pod}")),
            CallerScope::Pod(pod),
            "a pod presenting its own SVID is a pod, as admission already read it"
        );
    }

    /// A pod's caller token is a bearer secret. Presented by a tenant peer it
    /// is a replay, and the tenant stays a tenant. The control is the same
    /// token from a node-domain peer, which still proves the pod.
    #[test]
    fn a_tenant_replaying_a_pod_token_is_still_the_tenant() {
        use crate::auth::AuthorizationPolicy;
        let policy = AuthorizationPolicy::new("node.local")
            .with_operator_identity("spiffe://node.local/ns/system/sa/cli")
            .with_federated_trust_domains(["tenant-a.example.invalid"]);
        let victim = Uuid::new_v4();
        let as_tenant = policy.caller_scope(Some(victim), TENANT_A).expect("placed");
        assert_eq!(as_tenant, tenant("tenant-a.example.invalid"));
        assert_eq!(
            policy.proved_pod(Some(victim), TENANT_A),
            None,
            "admission reads the same decider"
        );
        let as_node_peer = policy
            .caller_scope(Some(victim), "spiffe://node.local/ns/system/sa/cli")
            .expect("placed");
        assert_eq!(as_node_peer, CallerScope::Pod(victim), "the control");
    }

    /// The unauthenticated parent header is the operator's alone. A tenant that
    /// names a victim pod as parent gets a root pod, not a child of the victim.
    #[test]
    fn a_tenant_cannot_name_a_parent_by_header() {
        let victim = Uuid::new_v4();
        let header = victim.to_string();
        let none: &[Arc<PodHandle>] = &[];
        assert_eq!(
            resolve_parent_pod_id(&tenant("tenant-a.example.invalid"), Some(&header), none),
            Ok(None)
        );
        assert_eq!(
            resolve_parent_pod_id(&CallerScope::NodeWide, Some(&header), none),
            Ok(Some(victim)),
            "the control: the operator's header still applies"
        );
    }
}
