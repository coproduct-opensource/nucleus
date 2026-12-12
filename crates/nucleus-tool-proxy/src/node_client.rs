#![allow(clippy::disallowed_types)] // #1216 exempt: node management HTTP client (infrastructure, not agent I/O)
//! HTTP client for nucleus-node pod management.
//!
//! Used by orchestrator pods to create and manage sub-pods via the
//! nucleus-node REST API, authenticating with the pod's OWN SVID over mTLS
//! — the same identity guest-init already fetches for Tier 1/2 sandbox proof
//! (`NUCLEUS_IDENTITY_CERT`/`_KEY`/`_TRUST_BUNDLE`), reused here rather than
//! minting a second one. Move B: this used to HMAC-sign every request with
//! `proxy_auth_secret` — a value the pod never independently held (the node
//! injected it at spawn) and which the node's `/v1/pods` API in fact
//! verified against a DIFFERENT secret (`auth_secret`), a pre-existing
//! mismatch this migration sidesteps rather than needing to first untangle.
//! Since the node's HTTP listener now requires mTLS unconditionally (see
//! `nucleus-node/src/http_serve.rs`), there is no HMAC fallback to keep.

/// The header names, imported rather than restated. Both sides reading one
/// definition is what keeps a typo from silently degrading every caller to
/// "unidentified" — the fail-open direction, and one that raises no error.
pub(crate) use nucleus_client::{HEADER_POD_ID, HEADER_POD_TOKEN};
use portcullis::flow_graph::FlowGraph;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::ingest::observe_into_graph;
use nucleus::portcullis::NodeKind;

/// Whether a (pod id, token) pair amounts to an identity — the decision itself,
/// separated from where the values come from so it can be tested without
/// mutating process-wide environment state.
///
/// An EMPTY value is treated as absent. It would otherwise be presented as a
/// real claim: the node would see `x-nucleus-pod-id: ` on every request, fail to
/// parse it, and log "claimed an identity it could not prove" for traffic that
/// claimed nothing — turning a quiet default into a permanent false alarm, which
/// is how a genuine one stops being noticed.
fn caller_identity_from(id: Option<String>, token: Option<String>) -> Option<(String, String)> {
    let id = id.filter(|v| !v.is_empty())?;
    let token = token.filter(|v| !v.is_empty())?;
    Some((id, token))
}

/// The (pod id, token) pair this proxy presents so the node can tell WHICH pod
/// is calling.
///
/// Both come from guest-init, which fetched the token over this pod's own vsock
/// socket — the host decided which pod that is. `None` on a deployment where
/// identity was never fetched; the node still accepts unidentified callers, so
/// omitting the headers degrades to the older behaviour rather than failing.
pub(crate) fn caller_identity_headers() -> Option<(String, String)> {
    caller_identity_from(
        std::env::var("NUCLEUS_POD_ID").ok(),
        std::env::var("NUCLEUS_POD_CALLER_TOKEN").ok(),
    )
}
use portcullis::{Act, PodId, PodSink};
use portcullis_effects::authority::{Authority, SpendError};
use portcullis_effects::runtime::NodeHttpResponse;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The four things this client does to a pod, as [`Act`]s — the ONE rendering
/// of each target, shared by the handler that mints an [`Authority`] and the
/// method below that spends it (G-1).
///
/// **Why the client spends (2026-09-27).** Every handler in `pod_mgmt.rs` ran
/// `check_manage_pods` and then called straight through: a decision ran, and
/// the request to the node did not need its result. Spending here, before the
/// request is built, is what makes the node call unreachable without a
/// discharge earned for this exact act — the `broker_client::perform_line`
/// pattern, where the refusal happens before there is anything to send.
pub(crate) mod acts {
    use super::{Act, PodId, PodSink, Uuid};

    /// A create, bound to the SHA-256 of the exact spec YAML sent to the node.
    ///
    /// The subject is the digest, not the name: a pod spec is the whole of
    /// what the child will be, so an authority earned for one spec must not
    /// pay for a different one — and the proxy rewrites the requested spec
    /// (narrowing, stripping, clamping) before sending it, so the only honest
    /// target is the bytes that actually cross.
    pub(crate) fn create(yaml: &str) -> Act {
        use sha2::{Digest, Sha256};
        Act::ManagePod {
            pod: PodId::new(format!("spec:sha256:{}", hex::encode(Sha256::digest(yaml)))),
            sink: PodSink::AgentSpawn,
        }
    }

    /// A listing. `*` because the node answers for every pod this caller may
    /// manage; `get_pod_status` filters that answer and spends the same act.
    pub(crate) fn list() -> Act {
        Act::ManagePod {
            pod: PodId::new("*"),
            sink: PodSink::Observe,
        }
    }

    /// Reading one pod's logs.
    pub(crate) fn logs(id: Uuid) -> Act {
        Act::ManagePod {
            pod: PodId::new(id.to_string()),
            sink: PodSink::Observe,
        }
    }

    /// Stopping one pod — the only act that spends `PodSink::Teardown`.
    pub(crate) fn cancel(id: Uuid) -> Act {
        Act::ManagePod {
            pod: PodId::new(id.to_string()),
            sink: PodSink::Teardown,
        }
    }
}

/// Thin HTTP client wrapping nucleus-node pod management endpoints.
#[derive(Clone)]
pub struct NodeClient {
    base_url: String,
    http: reqwest::Client,
    /// The flow graph every node response is observed into.
    ///
    /// A response from the node is external bytes entering the session: pod ids,
    /// statuses, and — for `pod_logs` — whatever a CHILD POD wrote. All of it is
    /// returned to the agent. Before this, none of it created a flow node, so
    /// the egress gate could not see any of it; `nucleus-observed-lint` reported
    /// all four read sites and the pod-management handlers above them.
    ///
    /// Held here rather than passed per call because the observation belongs
    /// next to the ingest, which is the position the lint takes and the reason
    /// it reports at the reading function rather than at an observing ancestor.
    flow_graph: Arc<Mutex<FlowGraph>>,
}

/// Information about a managed pod (mirrors nucleus-node PodInfo).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodInfo {
    pub id: Uuid,
    pub name: Option<String>,
    pub created_at_unix: u64,
    pub state: PodState,
    pub proxy_addr: Option<String>,
}

/// Pod state (mirrors nucleus-node PodState).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PodState {
    Running,
    Exited { code: Option<i32> },
    Error { message: String },
}

/// Response from creating a pod.
#[derive(Debug, Deserialize)]
pub struct CreatePodResponse {
    pub id: Uuid,
    pub proxy_addr: Option<String>,
}

/// Error from node client operations.
#[derive(Debug)]
pub enum NodeClientError {
    Local(String),
    Reply(NodeHttpResponse<String>),
}

impl NodeClientError {
    pub fn into_workload_error(self) -> String {
        match self {
            Self::Local(message) => format!("node client error: {message}"),
            Self::Reply(message) => {
                format!("node client error: {}", message.into_workload_payload())
            }
        }
    }
}

impl std::fmt::Display for NodeClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(message) => write!(f, "node client error: {message}"),
            Self::Reply(_) => f.write_str("node client error: node response rejected"),
        }
    }
}

impl std::error::Error for NodeClientError {}

impl From<SpendError> for NodeClientError {
    /// A refused spend, named as one. The request was never built, so this is
    /// never a transport failure and must not read like one.
    fn from(e: SpendError) -> Self {
        Self::Local(format!(
            "authority refused before any request was sent: {e}"
        ))
    }
}

impl NodeClient {
    /// Build a node client that authenticates over mTLS with the given SVID
    /// identity, presenting it to a node whose HTTP listener now requires
    /// mTLS unconditionally.
    ///
    /// `identity_pem` is the SVID cert and key concatenated in one buffer —
    /// the same convention `nucleus-cli`'s `load_mtls_config` and
    /// `nucleus-sdk::MtlsConfig` already use, so callers can build it the
    /// same way: read cert bytes, push a newline, extend with key bytes.
    /// `trust_bundle_pem` is the node's CA root, used to validate the
    /// server's cert chain. In place of hostname verification the server's
    /// certificate must name the node's SPIFFE ID, because the node's SVID
    /// carries a SPIFFE URI SAN, never a DNS or IP SAN — SPIFFE identity, not
    /// hostname, is this system's trust model. Every node-facing client
    /// builds its TLS the same way: `nucleus_identity::node_tls`.
    pub fn new(
        base_url: String,
        identity_pem: &[u8],
        trust_bundle_pem: &[u8],
        flow_graph: Arc<Mutex<FlowGraph>>,
    ) -> Result<Self, NodeClientError> {
        // Idempotent — see nucleus-cli's `create_client` for why this must
        // run before building any reqwest client on the `rustls-no-provider`
        // feature, and why installing it again here is harmless.
        let _ = nucleus_tls_provider::ring_provider().install_default();

        // The node's certificate names it by SPIFFE ID, never by hostname,
        // so `node_tls` replaces the hostname check with a check that the
        // certificate chains to the node's CA AND names exactly the node in
        // this pod's own trust domain. The same CA certifies pods, so the
        // chain alone would not say which workload answered. It also signs
        // federated tenants' SVIDs; those carry `ClientAuth` only, so the
        // server-usage check refuses one before it could receive this
        // client's caller token.
        let tls = nucleus_identity::node_tls::node_client_config(identity_pem, trust_bundle_pem)
            .map_err(|e| {
                NodeClientError::Local(format!("failed to build the node TLS configuration: {e}"))
            })?;

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|e| NodeClientError::Local(format!("failed to build mTLS client: {e}")))?;

        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
            flow_graph,
        })
    }

    /// Create a sub-pod from a PodSpec YAML string, spending an authority
    /// earned for [`acts::create`] of exactly these bytes.
    pub async fn create_pod(
        &self,
        yaml: &str,
        a: Authority,
    ) -> Result<NodeHttpResponse<CreatePodResponse>, NodeClientError> {
        // Spent BEFORE the body is built — see `acts`.
        let _bundle = a.spend_on(&acts::create(yaml))?;
        let body = serde_json::json!({ "yaml": yaml });
        self.post_json("/v1/pods", &body).await
    }

    /// List the pods this caller may manage, spending an [`acts::list`]
    /// authority.
    pub async fn list_pods(
        &self,
        a: Authority,
    ) -> Result<NodeHttpResponse<Vec<PodInfo>>, NodeClientError> {
        let _bundle = a.spend_on(&acts::list())?;
        self.get_json("/v1/pods").await
    }

    /// Observe bytes that arrived from the node.
    ///
    /// `HTTPResponse` — Internal confidentiality, Untrusted integrity — is the
    /// truthful label for a control-plane reply from the node that launched this
    /// pod. It raises the integrity ceiling without tripping `is_tainted`, which
    /// fires only on `Adversarial`.
    ///
    /// A GAP, named rather than papered over: `pod_logs` returns a CHILD POD's
    /// log content, which is whatever that pod wrote and may include anything it
    /// fetched. That deserves `Adversarial`, and no `NodeKind` names it — the
    /// closest, `McpToolResult`, carries the right integrity under a wrong name.
    /// Adding a variant touches the IFC kernel and its Lean, so it is not folded
    /// in here. Untrusted is strictly better than the nothing it replaces, and
    /// this comment is the record of what it still under-calls.
    async fn observe_node_response(&self, bytes: &[u8]) {
        observe_into_graph(
            &self.flow_graph,
            NodeKind::HTTPResponse,
            true,
            crate::ingest_content_hash(bytes),
        )
        .await;
    }

    async fn response_error(&self, message: String) -> NodeClientError {
        self.observe_node_response(message.as_bytes()).await;
        NodeClientError::Reply(NodeHttpResponse::from_node_payload(message))
    }

    /// Read one pod's logs, spending an [`acts::logs`] authority for `id`.
    pub async fn pod_logs(
        &self,
        id: Uuid,
        a: Authority,
    ) -> Result<NodeHttpResponse<String>, NodeClientError> {
        let _bundle = a.spend_on(&acts::logs(id))?;
        let url = format!("{}/v1/pods/{}/logs", self.base_url, id);
        let mut request = self.http.get(&url);
        if let Some((pod_id, token)) = caller_identity_headers() {
            request = request.header(HEADER_POD_ID, pod_id);
            request = request.header(HEADER_POD_TOKEN, token);
        }

        let response = request
            .send()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;

        if !response.status().is_success() {
            return Err(self
                .response_error(format!("pod_logs failed: HTTP {}", response.status()))
                .await);
        }

        // A child pod's log content — the most external thing this client
        // returns. Observed before it is handed back to the agent.
        let bytes = response
            .bytes()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;
        self.observe_node_response(&bytes).await;
        String::from_utf8(bytes.to_vec())
            .map(NodeHttpResponse::from_node_payload)
            .map_err(|e| NodeClientError::Reply(NodeHttpResponse::from_node_payload(e.to_string())))
    }

    /// Cancel a running pod, spending an [`acts::cancel`] authority for `id`.
    ///
    /// The one pod act a tainted session may still take: the kernel classes
    /// `(ManagePods, CloudMutation)` as authority-reducing, and the node admits
    /// a cancel only for the calling pod and its direct children.
    pub async fn cancel_pod(
        &self,
        id: Uuid,
        a: Authority,
    ) -> Result<NodeHttpResponse<()>, NodeClientError> {
        let _bundle = a.spend_on(&acts::cancel(id))?;
        let url = format!("{}/v1/pods/{}/cancel", self.base_url, id);
        let body_bytes = b"{}";

        let mut request = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(body_bytes.to_vec());
        if let Some((pod_id, token)) = caller_identity_headers() {
            request = request.header(HEADER_POD_ID, pod_id);
            request = request.header(HEADER_POD_TOKEN, token);
        }

        let response = request
            .send()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;

        // No body is read here — the status is the whole of what crosses. It is
        // still information from the node that reaches the agent, as a success
        // or a refusal, so it is observed on BOTH paths rather than only the
        // happy one.
        if !response.status().is_success() {
            return Err(self
                .response_error(format!("cancel_pod failed: HTTP {}", response.status()))
                .await);
        }

        self.observe_node_response(response.status().as_str().as_bytes())
            .await;
        Ok(NodeHttpResponse::from_node_payload(()))
    }

    /// POST with a JSON body, authenticated by the client cert presented at
    /// the TLS handshake — no per-request signing needed.
    async fn post_json<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<NodeHttpResponse<R>, NodeClientError> {
        let url = format!("{}{}", self.base_url, path);
        let body_bytes =
            serde_json::to_vec(body).map_err(|e| NodeClientError::Local(e.to_string()))?;

        let mut request = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(body_bytes);
        if let Some((pod_id, token)) = caller_identity_headers() {
            request = request.header(HEADER_POD_ID, pod_id);
            request = request.header(HEADER_POD_TOKEN, token);
        }

        let response = request
            .send()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            return Err(self
                .response_error(format!("HTTP {}: {}", status, text))
                .await);
        }

        // Read the body as BYTES so it can be observed before it is parsed. The
        // previous `response.json::<R>()` consumed the response without ever
        // exposing what arrived, which is why nothing could observe it.
        let bytes = response
            .bytes()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;
        self.observe_node_response(&bytes).await;
        serde_json::from_slice::<R>(&bytes)
            .map(NodeHttpResponse::from_node_payload)
            .map_err(|e| NodeClientError::Reply(NodeHttpResponse::from_node_payload(e.to_string())))
    }

    /// GET, authenticated by the client cert presented at the TLS handshake.
    async fn get_json<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<NodeHttpResponse<R>, NodeClientError> {
        let url = format!("{}{}", self.base_url, path);
        let mut request = self.http.get(&url);
        if let Some((pod_id, token)) = caller_identity_headers() {
            request = request.header(HEADER_POD_ID, pod_id);
            request = request.header(HEADER_POD_TOKEN, token);
        }

        let response = request
            .send()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            return Err(self
                .response_error(format!("HTTP {}: {}", status, text))
                .await);
        }

        // Read the body as BYTES so it can be observed before it is parsed. The
        // previous `response.json::<R>()` consumed the response without ever
        // exposing what arrived, which is why nothing could observe it.
        let bytes = response
            .bytes()
            .await
            .map_err(|e| NodeClientError::Local(e.to_string()))?;
        self.observe_node_response(&bytes).await;
        serde_json::from_slice::<R>(&bytes)
            .map(NodeHttpResponse::from_node_payload)
            .map_err(|e| NodeClientError::Reply(NodeHttpResponse::from_node_payload(e.to_string())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_reply_details_are_released_only_in_the_workload_message() {
        let error = NodeClientError::Reply(NodeHttpResponse::from_node_payload(
            "HTTP 409 Conflict: duplicate name".to_owned(),
        ));

        assert!(!format!("{error:?}").contains("duplicate name"));
        assert!(!error.to_string().contains("duplicate name"));
        assert_eq!(
            error.into_workload_error(),
            "node client error: HTTP 409 Conflict: duplicate name"
        );
    }

    #[test]
    fn test_pod_state_deserialize_externally_tagged() {
        // nucleus-node uses externally-tagged serde (no `tag` attribute)
        let running: PodState = serde_json::from_str(r#""running""#).unwrap();
        assert!(matches!(running, PodState::Running));

        let exited: PodState = serde_json::from_str(r#"{"exited":{"code":0}}"#).unwrap();
        assert!(matches!(exited, PodState::Exited { code: Some(0) }));

        let error: PodState = serde_json::from_str(r#"{"error":{"message":"boom"}}"#).unwrap();
        assert!(matches!(error, PodState::Error { message } if message == "boom"));
    }

    #[test]
    fn test_pod_info_deserialize() {
        let json = r#"{
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "name": "test-pod",
            "created_at_unix": 1700000000,
            "state": "running",
            "proxy_addr": "127.0.0.1:8080"
        }"#;
        let info: PodInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.name, Some("test-pod".to_string()));
        assert!(matches!(info.state, PodState::Running));
    }

    #[test]
    fn test_pod_info_deserialize_exited() {
        let json = r#"{
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "name": null,
            "created_at_unix": 1700000000,
            "state": {"exited": {"code": 42}},
            "proxy_addr": null
        }"#;
        let info: PodInfo = serde_json::from_str(json).unwrap();
        assert!(matches!(info.state, PodState::Exited { code: Some(42) }));
    }
}

#[cfg(test)]
mod caller_identity_tests {
    use super::caller_identity_from;

    fn s(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    #[test]
    fn both_present_is_an_identity() {
        assert_eq!(
            caller_identity_from(s("pod-1"), s("tok")),
            Some(("pod-1".to_string(), "tok".to_string()))
        );
    }

    /// A pod id without its token is not an identity — the id alone is a claim
    /// anyone could make, so presenting it would be worse than presenting
    /// nothing.
    #[test]
    fn an_id_without_a_token_is_not_an_identity() {
        assert_eq!(caller_identity_from(s("pod-1"), None), None);
        assert_eq!(caller_identity_from(None, s("tok")), None);
    }

    /// Empty is absent, not present-and-blank. See `caller_identity_from`.
    #[test]
    fn empty_values_are_absent() {
        assert_eq!(caller_identity_from(s(""), s("tok")), None);
        assert_eq!(caller_identity_from(s("pod-1"), s("")), None);
    }

    /// The two header names must differ, or one would overwrite the other and
    /// the token would travel under the id's name.
    #[test]
    fn the_two_headers_are_distinct() {
        assert_ne!(super::HEADER_POD_ID, super::HEADER_POD_TOKEN);
    }
}

#[cfg(test)]
mod mtls_tests {
    //! Satisfy-before-refute for Move B: construct a real client that
    //! completes an mTLS handshake and gets a real response before trusting
    //! that an unrelated CA is refused. Mirrors
    //! `nucleus-cli/src/node.rs`'s `create_client_completes_a_real_mtls_handshake`
    //! / `create_client_refuses_a_server_from_an_unrelated_ca` pair — same
    //! primitives, same two-sided proof, different client.
    use super::*;
    use nucleus_identity::{CaClient, CsrOptions, Identity, SelfSignedCa, TlsServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use nucleus_ifc_kernel::discharge::test_helpers::bundle_for_subject;
    use portcullis_effects::receipt::ReceiptLog;

    /// A witnessed authority earned for exactly `act` — what a handler mints
    /// from `run_gate::preflight_pod`, minus the obligations.
    fn authority_for(act: &Act) -> Authority {
        Authority::new(bundle_for_subject(
            act.operation(),
            act.sink_class(),
            &act.subject(),
        ))
        .witnessed_by(Arc::new(ReceiptLog::new()))
    }

    fn list_authority() -> Authority {
        authority_for(&acts::list())
    }

    /// A client with a real SVID aimed at a port nothing listens on, so any
    /// request that IS sent fails as a transport error, instantly. The spend
    /// refusals below are told apart from that by their message.
    async fn client_at_a_closed_port() -> NodeClient {
        let trust_domain = "node-client-spend-test.nucleus.local";
        let ca = SelfSignedCa::new(trust_domain).unwrap();
        let cert = issue(&ca, trust_domain, "tool-proxy").await;
        let mut identity_pem = cert.chain_pem().into_bytes();
        identity_pem.push(b'\n');
        identity_pem.extend_from_slice(cert.private_key_pem().as_bytes());
        let bundle_pem = ca
            .trust_bundle()
            .roots()
            .iter()
            .map(|c| c.to_pem())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        NodeClient::new(
            "https://127.0.0.1:1".to_string(),
            &identity_pem,
            &bundle_pem,
            Arc::new(Mutex::new(FlowGraph::new())),
        )
        .unwrap()
    }

    const REFUSED: &str = "authority refused before any request was sent";

    /// **A cancel is refused before anything is sent** (2026-09-27).
    ///
    /// An authority earned to cancel pod A, or to observe pod B, cannot cancel
    /// pod B — and the refusal comes from the spend, not from the network: the
    /// base URL is a closed port, so a request that had been sent would fail
    /// with a transport error instead. Non-vacuity: the correctly-earned
    /// authority DOES reach the network, and fails there.
    ///
    /// A-19 probe: deleting the `spend_on` line in `cancel_pod` turns the first
    /// two assertions into transport errors, and this test red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_spends_before_sending() {
        let client = client_at_a_closed_port().await;
        let a = Uuid::from_u128(0xA);
        let b = Uuid::from_u128(0xB);

        let wrong_pod = client
            .cancel_pod(b, authority_for(&acts::cancel(a)))
            .await
            .expect_err("an authority for pod A must not cancel pod B");
        assert!(wrong_pod.to_string().contains(REFUSED), "{wrong_pod}");

        let wrong_sink = client
            .cancel_pod(b, authority_for(&acts::logs(b)))
            .await
            .expect_err("an observe authority must not pay for a teardown");
        assert!(wrong_sink.to_string().contains(REFUSED), "{wrong_sink}");

        let sent = client
            .cancel_pod(b, authority_for(&acts::cancel(b)))
            .await
            .expect_err("nothing listens on the closed port");
        assert!(
            !sent.to_string().contains(REFUSED),
            "the right authority must reach the transport: {sent}"
        );
    }

    /// **A create authority is bound to the exact spec bytes.** The subject is
    /// the SHA-256 of the YAML, so an authority earned for one spec cannot pay
    /// for another — and the correctly-earned one reaches the transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_binds_the_spec_digest() {
        use sha2::{Digest, Sha256};
        let yaml = "metadata: {name: child}\n";
        let other = "metadata: {name: someone-else}\n";
        assert_eq!(
            acts::create(yaml).subject(),
            format!("spec:sha256:{}", hex::encode(Sha256::digest(yaml)))
        );
        assert_ne!(acts::create(yaml).subject(), acts::create(other).subject());

        let client = client_at_a_closed_port().await;
        let swapped = client
            .create_pod(other, authority_for(&acts::create(yaml)))
            .await
            .expect_err("an authority for one spec must not create another");
        assert!(swapped.to_string().contains(REFUSED), "{swapped}");

        let sent = client
            .create_pod(yaml, authority_for(&acts::create(yaml)))
            .await
            .expect_err("nothing listens on the closed port");
        assert!(!sent.to_string().contains(REFUSED), "{sent}");
    }

    async fn issue(
        ca: &SelfSignedCa,
        trust_domain: &str,
        service: &str,
    ) -> nucleus_identity::WorkloadCertificate {
        issue_as(ca, &Identity::new(trust_domain, "system", service)).await
    }

    async fn issue_as(
        ca: &SelfSignedCa,
        identity: &Identity,
    ) -> nucleus_identity::WorkloadCertificate {
        let csr = CsrOptions::new(identity.to_spiffe_uri())
            .generate()
            .unwrap();
        ca.sign_csr(
            csr.csr(),
            csr.private_key(),
            identity,
            std::time::Duration::from_secs(3600),
        )
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_pods_completes_a_real_mtls_handshake() {
        let trust_domain = "node-client-mtls-test.nucleus.local";
        let ca = SelfSignedCa::new(trust_domain).unwrap();
        let trust_bundle = ca.trust_bundle().clone();

        let server_cert = issue(&ca, trust_domain, "node").await;
        let client_cert = issue(&ca, trust_domain, "tool-proxy").await;

        let mut identity_pem = client_cert.chain_pem().into_bytes();
        identity_pem.push(b'\n');
        identity_pem.extend_from_slice(client_cert.private_key_pem().as_bytes());
        let bundle_pem = trust_bundle
            .roots()
            .iter()
            .map(|c| c.to_pem())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let (stream, _peer) = tcp_listener.accept().await.unwrap();
            let acceptor = TlsServerConfig::new(server_cert, trust_bundle)
                .build_acceptor()
                .unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n]).starts_with("GET /v1/pods"),
                "server should have received the real request the client sent, \
                 with no HMAC headers to sign or verify"
            );
            tls.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n[]",
            )
            .await
            .unwrap();
        });

        let client = NodeClient::new(
            format!("https://{addr}"),
            &identity_pem,
            &bundle_pem,
            Arc::new(Mutex::new(FlowGraph::new())),
        )
        .unwrap();
        let pods = client
            .list_pods(list_authority())
            .await
            .expect("a real mTLS handshake against the SAME CA must succeed");
        assert!(pods.into_workload_payload().is_empty());

        server_handle.await.unwrap();
    }

    /// The refute half: a server cert from an UNRELATED CA must be refused
    /// even though it names the node — proving the client pins the SVID's
    /// own trust bundle, not a broader store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_pods_refuses_a_server_from_an_unrelated_ca() {
        let real_domain = "node-client-refuse-test.nucleus.local";
        let real_ca = SelfSignedCa::new(real_domain).unwrap();
        let client_cert = issue(&real_ca, real_domain, "tool-proxy").await;
        let real_trust_bundle = real_ca.trust_bundle().clone();

        let stranger_domain = "stranger.node-client.nucleus.local";
        let stranger_ca = SelfSignedCa::new(stranger_domain).unwrap();
        let server_cert = issue(&stranger_ca, stranger_domain, "node").await;
        let stranger_trust_bundle = stranger_ca.trust_bundle().clone();

        let mut identity_pem = client_cert.chain_pem().into_bytes();
        identity_pem.push(b'\n');
        identity_pem.extend_from_slice(client_cert.private_key_pem().as_bytes());
        let bundle_pem = real_trust_bundle
            .roots()
            .iter()
            .map(|c| c.to_pem())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let (stream, _peer) = tcp_listener.accept().await.unwrap();
            let acceptor = TlsServerConfig::new(server_cert, stranger_trust_bundle)
                .build_acceptor()
                .unwrap();
            // A refused handshake never reaches `accept`'s Ok path — this
            // task's job is just to hold the listening socket open.
            let _ = acceptor.accept(stream).await;
        });

        let client = NodeClient::new(
            format!("https://{addr}"),
            &identity_pem,
            &bundle_pem,
            Arc::new(Mutex::new(FlowGraph::new())),
        )
        .unwrap();
        let result = client.list_pods(list_authority()).await;
        assert!(
            result.is_err(),
            "a server cert from an unrelated CA must be refused, not silently trusted"
        );

        server_handle.abort();
    }

    /// The node's CA certifies pods as well as the node, so a verified chain
    /// alone does not identify the node. A server presenting a sibling pod's
    /// certificate from the SAME CA is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn list_pods_accepts_only_the_node_from_its_own_ca() {
        let trust_domain = "node-client-peer-test.nucleus.local";
        let ca = SelfSignedCa::new(trust_domain).unwrap();
        let client_cert = issue(&ca, trust_domain, "tool-proxy").await;
        let sibling = Identity::new(trust_domain, "pods", Uuid::from_u128(0xB).to_string());
        let server_cert = issue_as(&ca, &sibling).await;
        let trust_bundle = ca.trust_bundle().clone();

        let mut identity_pem = client_cert.chain_pem().into_bytes();
        identity_pem.push(b'\n');
        identity_pem.extend_from_slice(client_cert.private_key_pem().as_bytes());
        let bundle_pem = trust_bundle.roots()[0].to_pem().as_bytes().to_vec();

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let (stream, _peer) = tcp_listener.accept().await.unwrap();
            let acceptor = TlsServerConfig::new(server_cert, trust_bundle)
                .build_acceptor()
                .unwrap();
            // Answers exactly as the node would, so the only way the client
            // can fail is by refusing the certificate.
            if let Ok(mut tls) = acceptor.accept(stream).await {
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n[]",
                    )
                    .await;
            }
        });

        let client = NodeClient::new(
            format!("https://{addr}"),
            &identity_pem,
            &bundle_pem,
            Arc::new(Mutex::new(FlowGraph::new())),
        )
        .unwrap();
        let result = client.list_pods(list_authority()).await;
        assert!(
            result.is_err(),
            "a pod's certificate from the node's own CA must not be taken for the node"
        );

        server_handle.abort();
    }
}
