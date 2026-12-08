//! A running node's registry is reloaded, not restarted (`pod_authority/registry.rs`), and a
//! binding's allocations are bounded per UTC day (`pod_authority/daily.rs`). Every test here
//! keeps ONE `PodAuthority` for its whole length: "no restart" is the property under test.

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Utc};
use portcullis::TimeLattice;

use super::*;
use crate::pod_authority::registry::ReloadOutcome;

/// One node, one binding (A) whose ceiling and allowance each test rewrites.
pub(super) struct Live {
    pub(super) st: IngressState,
    a: Issuer,
    /// The second tenant, so a reload has a tenant set to keep; it signs nothing.
    b: Issuer,
    pub(super) path: PathBuf,
    /// Days added to the real UTC date, as the allowance reads it.
    day: Arc<AtomicI64>,
    pub(super) dir: tempfile::TempDir,
    /// A distinct subject per exchange, so no token is a replay of another.
    n: std::sync::atomic::AtomicU32,
}

/// The binding's ceiling: `codegen` with an explicit budget and window.
pub(super) fn ceiling(budget: u32, from: DateTime<Utc>, until: DateTime<Utc>) -> PermissionLattice {
    let mut l = PermissionLattice::codegen();
    l.budget.max_cost_usd = rust_decimal::Decimal::from(budget);
    l.time = TimeLattice::between(from, until);
    l
}

pub(super) fn open_window() -> (DateTime<Utc>, DateTime<Utc>) {
    let now = Utc::now();
    (
        now - chrono::Duration::seconds(60),
        now + chrono::Duration::hours(1),
    )
}

/// The registry file: one upstream and two tenants, A with `ceiling` (and
/// `per_day`, if any), B fixed. `third` adds a tenant, which a reload refuses.
fn registry(
    live_a: &Issuer,
    b: &Issuer,
    a: &PermissionLattice,
    per_day: Option<&str>,
    third: bool,
) -> String {
    let base = format!(
        r#"
[[upstream]]
name = "model-api"
base_url = "https://model.example.invalid/v1"
header = "authorization"
value_prefix = "Bearer "
[upstream.credential.env]
var = "MODEL_TOKEN"

[[caller]]
label = "runtime-a"
issuer = "{ISS_A}"
audience = "{AUD}"
algs = ["ES256"]
jwks = {{ inline = '{jwks_a}' }}
max_lifetime_secs = 900
trust_domain = "{TD_A}"
upstreams = ["model-api"]
ceiling = {{ profile = "read_only" }}

[[caller]]
label = "runtime-b"
issuer = "{ISS_B}"
audience = "{AUD}"
algs = ["ES256"]
jwks = {{ inline = '{jwks_b}' }}
max_lifetime_secs = 900
trust_domain = "{TD_B}"
ceiling = {{ profile = "read_only" }}
"#,
        jwks_a = live_a.jwks(),
        jwks_b = b.jwks(),
    );
    let mut doc: toml::Table = toml::from_str(&base).unwrap();
    let callers = doc["caller"].as_array_mut().unwrap();
    let a_table = callers[0].as_table_mut().unwrap();
    let mut inline = toml::Table::new();
    inline.insert("inline".into(), toml::Value::try_from(a).unwrap());
    a_table.insert("ceiling".into(), toml::Value::Table(inline));
    if let Some(usd) = per_day {
        a_table.insert(
            "max_cost_usd_per_day".into(),
            toml::Value::String(usd.into()),
        );
    }
    if third {
        let mut c = callers[1].as_table().unwrap().clone();
        c.insert("label".into(), "runtime-c".into());
        c.insert("issuer".into(), "https://issuer-c.example.invalid".into());
        c.insert("trust_domain".into(), "tenant-c.example.invalid".into());
        callers.push(toml::Value::Table(c));
    }
    toml::to_string(&doc).unwrap()
}

impl Live {
    pub(super) fn new(a_ceiling: &PermissionLattice, per_day: Option<&str>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (a, b) = (Issuer::new(ISS_A, "key-a"), Issuer::new(ISS_B, "key-b"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upstreams.toml");
        std::fs::write(&path, registry(&a, &b, a_ceiling, per_day, false)).unwrap();
        let args = AuthorityArgs {
            root_minter_spiffe_id: None,
            cert_trust_anchors: Vec::new(),
            max_children_per_pod: 8,
            upstreams: Some(path.clone()),
            upstreams_poll_secs: 0,
            federation_issuer: None,
            ingress: FederationArgs::default(),
            approvals: crate::host_decide::effects::ApprovalTimingArgs::HUMAN,
        };
        let day = Arc::new(AtomicI64::new(0));
        let clock_day = Arc::clone(&day);
        let authority =
            PodAuthority::new(&args, NODE_TD, dir.path(), &crate::pod_authority::NO_TPM)
                .unwrap()
                .with_day_clock(Arc::new(move || {
                    Utc::now().date_naive()
                        + chrono::Duration::days(clock_day.load(Ordering::SeqCst))
                }));
        let identity =
            crate::identity::IdentityManager::new(NODE_TD, Duration::from_secs(3600)).unwrap();
        Self {
            st: IngressState {
                request_proofs: None,
                authority: Arc::new(authority),
                identity,
                gate: Arc::new(Semaphore::new(4)),
            },
            a,
            b,
            path,
            day,
            dir,
            n: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Rewrite the file as an operator (or a keeper) would.
    fn rewrite(&self, a_ceiling: &PermissionLattice, per_day: Option<&str>, third: bool) {
        std::fs::write(
            &self.path,
            registry(&self.a, &self.b, a_ceiling, per_day, third),
        )
        .unwrap();
    }

    /// A fresh token through the exchange, as `POST /v1/pods` would then use it.
    pub(super) async fn exchange(&self) -> Result<Admission, Refusal> {
        let sub = format!("agent-{}", self.n.fetch_add(1, Ordering::SeqCst));
        let resp = exchange(
            &self.st,
            Some(&format!("Bearer {}", self.a.token(&sub, now()))),
            None,
            &body(&csr_for(&principal_a(&sub)), None),
            now(),
        )
        .await?;
        Ok(admission(&resp))
    }

    /// Admit a pod of `budget` USD and keep it: it holds its allocation.
    pub(super) async fn admit(
        &self,
        who: &Admission,
        budget: u32,
    ) -> Result<uuid::Uuid, crate::ApiError> {
        let pod = uuid::Uuid::new_v4();
        self.st
            .authority
            .admit_kept(who, &pod_spec(Vec::new(), budget), pod)
            .await
            .map(|_| pod)
    }

    /// Where the binding's ledger is persisted: the key format is pinned here too.
    fn ledger_path(&self) -> PathBuf {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(b"nucleus/federated-ledger/v1\0");
        h.update(TD_A.as_bytes());
        let key: [u8; 32] = h.finalize().into();
        self.dir
            .path()
            .join("authority/external")
            .join(format!("{}.json", hex::encode(key)))
    }

    /// The binding's persisted ledger record.
    pub(super) fn ledger_file(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.ledger_path()).unwrap()).unwrap()
    }

    /// Set binding A's `settle` mode in the file and reload it.
    pub(super) fn settle(&self, mode: &str) -> ReloadOutcome {
        let mut doc: toml::Table =
            toml::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap();
        doc["caller"].as_array_mut().unwrap()[0]
            .as_table_mut()
            .unwrap()
            .insert("settle".into(), toml::Value::String(mode.into()));
        std::fs::write(&self.path, toml::to_string(&doc).unwrap()).unwrap();
        self.st.authority.reload_registry(false)
    }
}

pub(super) fn refused_with(r: &Result<uuid::Uuid, crate::ApiError>, what: &str) -> bool {
    matches!(r, Err(crate::ApiError::Authority(m)) if m.contains(what))
}

/// (a) The window a caller's delegation carries is the binding's. A lapsed
/// window refuses the pod; the operator renews it in the file; the SAME node
/// admits the next exchange.
#[tokio::test]
async fn renewing_a_window_by_reload_admits_what_the_lapsed_one_refused() {
    let now = Utc::now();
    let lapsed = ceiling(
        10,
        now - chrono::Duration::hours(2),
        now - chrono::Duration::hours(1),
    );
    let live = Live::new(&lapsed, None);
    let who = live
        .exchange()
        .await
        .expect("the exchange itself still answers");
    let refused = live.admit(&who, 1).await;
    assert!(refused_with(&refused, "expired"), "{refused:?}");

    let (from, until) = open_window();
    live.rewrite(&ceiling(10, from, until), None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );

    let who = live.exchange().await.unwrap();
    live.admit(&who, 1)
        .await
        .expect("the renewed window admits, with no restart");
}

/// (b) A file that does not validate changes nothing: the bindings in force
/// stay in force, the node keeps serving, and health names what was refused.
#[tokio::test]
async fn an_invalid_registry_on_reload_keeps_the_old_one_serving() {
    use sha2::Digest as _;
    let (from, until) = open_window();
    let good = ceiling(10, from, until);
    let live = Live::new(&good, None);
    let health = live.st.authority.registry_health();
    let active = health["active_sha256"].clone();
    assert_eq!(health["reload"], "ok");

    // A typo'd field: start-up refuses it, so a reload must too.
    let mut text = std::fs::read_to_string(&live.path).unwrap();
    text.push_str("\n[[upstream]]\nname = \"x\"\nbase_url = \"https://x.example.invalid\"\nheader = \"h\"\ntypo = 1\n[upstream.credential.env]\nvar = \"X\"\n");
    std::fs::write(&live.path, &text).unwrap();
    let outcome = live.st.authority.reload_registry(false);
    assert!(matches!(outcome, ReloadOutcome::Refused(_)), "{outcome:?}");
    let health = live.st.authority.registry_health();
    assert_eq!(health["reload"], "refused");
    assert_eq!(
        health["active_sha256"], active,
        "the old file is still in force"
    );
    assert_eq!(
        health["refused_sha256"],
        json!(hex::encode(sha2::Sha256::digest(text.as_bytes())))
    );
    // Polled again, the same bad file is not re-read or re-logged.
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Unchanged
    );

    // Still serving, under the old bindings.
    let who = live.exchange().await.unwrap();
    live.admit(&who, 1)
        .await
        .expect("the node is still admitting");

    // A valid file that adds a tenant is refused too: that is a restart.
    live.rewrite(&good, None, true);
    let outcome = live.st.authority.reload_registry(false);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused(m) if m.contains("trust domains")),
        "{outcome:?}"
    );
    assert!(
        live.st
            .authority
            .caller_bindings()
            .by_trust_domain("tenant-c.example.invalid")
            .is_none()
    );

    // Put back, the file is the one in force again: nothing to reload, and
    // nothing refused any more.
    live.rewrite(&good, None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Unchanged
    );
    assert_eq!(live.st.authority.registry_health()["reload"], "ok");
    // And a different good file is applied.
    live.rewrite(&ceiling(11, from, until), None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    assert_eq!(live.st.authority.registry_health()["reload"], "ok");
}

/// (c) The registry decides the ceiling. Raising `max_cost_usd` admits what
/// was refused; consumption and the retired list are carried over exactly;
/// lowering it below what is spent admits nothing more and refunds nothing.
#[tokio::test]
async fn raising_the_ceiling_by_reload_admits_and_keeps_history_exact() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(5, from, until), None);
    let who = live.exchange().await.unwrap();
    let first = live.admit(&who, 5).await.expect("the whole ceiling");
    live.st.authority.release_child(first).await;
    let refused = live.admit(&who, 1).await;
    assert!(refused_with(&refused, "budget conservation"), "{refused:?}");
    let before = live.ledger_file();
    assert_eq!(before["ledger"]["consumed_micro"], 5_000_000);
    assert_eq!(before["max_micro"], 5_000_000);

    live.rewrite(&ceiling(20, from, until), None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    let who = live.exchange().await.unwrap();
    live.admit(&who, 1)
        .await
        .expect("the raised ceiling admits, with no restart");
    let after = live.ledger_file();
    assert_eq!(after["ledger"], before["ledger"], "history byte-identical");
    assert_eq!(after["max_micro"], 20_000_000);

    // Lowered below what is used (5 consumed + 1 allocated): nothing more is
    // admitted, and nothing already spent is clamped away.
    live.rewrite(&ceiling(2, from, until), None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    let who = live.exchange().await.unwrap();
    let refused = live.admit(&who, 1).await;
    assert!(refused_with(&refused, "budget conservation"), "{refused:?}");
    assert_eq!(live.ledger_file()["ledger"], before["ledger"]);
    let held = live.st.authority.held().await;
    let ledger = held.external.values().next().unwrap();
    assert_eq!(
        (ledger.max, ledger.consumed, ledger.allocated),
        (6_000_000, 5_000_000, 1_000_000),
        "max(ceiling, consumed + allocated): nothing spent is clamped away"
    );
}

/// (d) A binding's day: exhausted, refused; the next UTC day admits, with no
/// restart. An unspawned pod's allocation is credited to the day it was
/// charged to.
#[tokio::test]
async fn a_spent_day_refuses_and_the_next_utc_day_admits() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(100, from, until), Some("3"));
    let who = live.exchange().await.unwrap();
    live.admit(&who, 2).await.unwrap();
    live.admit(&who, 1).await.unwrap();
    let refused = live.admit(&who, 1).await;
    assert!(refused_with(&refused, "daily allowance"), "{refused:?}");
    // The day is the only thing refusing: the ledger had room.
    assert!(!refused_with(&refused, "budget conservation"));

    live.day.fetch_add(1, Ordering::SeqCst);
    let pod = uuid::Uuid::new_v4();
    let (_plan, reservation) = live
        .st
        .authority
        .admit_pod(
            &who,
            pod_spec(Vec::new(), 3),
            pod,
            crate::host_decide::HostStart::unreviewed(crate::host_decide::StartingLabel::Clean),
            crate::delivered_spec::Delivery::AsAdmitted,
        )
        .await
        .expect("a new UTC day admits");
    assert!(refused_with(&live.admit(&who, 1).await, "daily allowance"));
    // The pod never ran: its 3 come back to the day they were charged to.
    reservation.release().await;
    live.admit(&who, 3)
        .await
        .expect("the unspawned allocation was credited back");
    let days = &live.ledger_file()["days"];
    assert_eq!(days.as_object().unwrap().len(), 2, "{days}");
    assert!(
        days.as_object().unwrap().values().all(|v| v == 3_000_000),
        "{days}"
    );
}

/// (e) A ledger written before days existed (version 1) still loads, and its
/// consumption still binds. A version this code does not know is refused.
#[tokio::test]
async fn a_version_one_ledger_still_loads() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(5, from, until), Some("100"));
    let who = live.exchange().await.unwrap();
    // Byte for byte what `persist_external` wrote before this change.
    let restore_into = |text: &str| {
        let path = live.ledger_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path); // written 0o400
        std::fs::write(path, text).unwrap();
    };
    restore_into(
        r#"{"version":1,"max_micro":5000000,"ledger":{"consumed_micro":2000000,"retired":[]}}"#,
    );

    // A second node process over the same state: the restart path.
    let args = AuthorityArgs {
        root_minter_spiffe_id: None,
        cert_trust_anchors: Vec::new(),
        max_children_per_pod: 8,
        upstreams: Some(live.path.clone()),
        upstreams_poll_secs: 0,
        federation_issuer: None,
        ingress: FederationArgs::default(),
        approvals: crate::host_decide::effects::ApprovalTimingArgs::HUMAN,
    };
    let node = |live: &Live| {
        PodAuthority::new(
            &args,
            NODE_TD,
            live.dir.path(),
            &crate::pod_authority::NO_TPM,
        )
        .unwrap()
    };
    let restarted = node(&live);
    restarted.restore_from_disk().await;
    restarted
        .admit_kept(&who, &pod_spec(Vec::new(), 3), uuid::Uuid::new_v4())
        .await
        .expect("5 ceiling - 2 consumed in the v1 record = 3");
    let refused = restarted
        .admit_kept(&who, &pod_spec(Vec::new(), 1), uuid::Uuid::new_v4())
        .await;
    assert!(
        matches!(&refused, Err(crate::ApiError::Authority(m)) if m.contains("budget conservation")),
        "{refused:?}"
    );
    let rewritten = live.ledger_file();
    assert_eq!(rewritten["version"], 2);
    assert_eq!(rewritten["ledger"]["consumed_micro"], 2_000_000);

    restore_into(r#"{"version":9,"max_micro":5000000,"ledger":{"consumed_micro":0,"retired":[]}}"#);
    let restarted = node(&live);
    restarted.restore_from_disk().await;
    let refused = restarted
        .admit_kept(&who, &pod_spec(Vec::new(), 1), uuid::Uuid::new_v4())
        .await;
    assert!(
        matches!(&refused, Err(crate::ApiError::Authority(m)) if m.contains("could not restore")),
        "{refused:?}"
    );
}

/// The poll picks up a changed file by itself; nothing signals the node.
#[tokio::test]
async fn a_changed_file_is_reloaded_by_the_poll() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(5, from, until), None);
    crate::pod_authority::registry::spawn(
        Arc::clone(&live.st.authority),
        Duration::from_millis(20),
    );
    let before = live.st.authority.registry_health()["active_sha256"].clone();
    live.rewrite(&ceiling(7, from, until), None, false);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while live.st.authority.registry_health()["active_sha256"] == before {
        assert!(
            std::time::Instant::now() < deadline,
            "the poll never reloaded"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let bindings = live.st.authority.caller_bindings();
    let budget = &bindings.by_trust_domain(TD_A).unwrap().ceiling().budget;
    assert_eq!(budget.max_cost_usd, rust_decimal::Decimal::from(7));
}

/// The finding behind (c), on the restart path: before the registry was made
/// authoritative, the ledger's ceiling persisted at first charge won forever,
/// so even a RESTART with a raised `max_cost_usd` admitted nothing more.
#[tokio::test]
async fn a_raised_ceiling_applies_across_a_restart_too() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(5, from, until), None);
    let who = live.exchange().await.unwrap();
    let first = live.admit(&who, 5).await.unwrap();
    live.st.authority.release_child(first).await;
    live.rewrite(&ceiling(20, from, until), None, false);

    let args = AuthorityArgs {
        root_minter_spiffe_id: None,
        cert_trust_anchors: Vec::new(),
        max_children_per_pod: 8,
        upstreams: Some(live.path.clone()),
        upstreams_poll_secs: 0,
        federation_issuer: None,
        ingress: FederationArgs::default(),
        approvals: crate::host_decide::effects::ApprovalTimingArgs::HUMAN,
    };
    let restarted = PodAuthority::new(
        &args,
        NODE_TD,
        live.dir.path(),
        &crate::pod_authority::NO_TPM,
    )
    .unwrap();
    restarted.restore_from_disk().await;
    // The delegation from before the restart carries the old ceiling (5, of
    // which none is left in the lattice's own count); a new exchange is what a
    // caller does after a restart, and its certificate carries 20.
    let fresh = {
        let f = IngressState {
            request_proofs: None,
            authority: Arc::new(restarted),
            identity: live.st.identity.clone(),
            gate: Arc::new(Semaphore::new(1)),
        };
        let sub = "after-restart";
        let resp = exchange(
            &f,
            Some(&format!("Bearer {}", live.a.token(sub, now()))),
            None,
            &body(&csr_for(&principal_a(sub)), None),
            now(),
        )
        .await
        .unwrap();
        (f, admission(&resp))
    };
    fresh
        .0
        .authority
        .admit_kept(&fresh.1, &pod_spec(Vec::new(), 1), uuid::Uuid::new_v4())
        .await
        .expect("the registry's raised ceiling binds after a restart");
    assert_eq!(live.ledger_file()["ledger"]["consumed_micro"], 5_000_000);
}

/// A token exchanged before a reload is refused after it, through the node's own exchange:
/// the reloaded binding shares its predecessor's replay cache. Without that, every token
/// exchanged before a reload had one more use after it.
#[tokio::test]
async fn a_token_exchanged_before_a_reload_is_refused_by_the_reloaded_binding() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(5, from, until), None);
    let sub = "spent-before-reload";
    let bearer = format!("Bearer {}", live.a.token(sub, now()));
    let request = body(&csr_for(&principal_a(sub)), None);
    let present = || exchange(&live.st, Some(&bearer), None, &request, now());
    present().await.expect("first use");
    assert!(present().await.is_err(), "a replay before any reload");

    live.rewrite(&ceiling(6, from, until), None, false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    assert_eq!(
        present().await.err(),
        Some(Refusal::Unauthorized("token refused by its binding")),
        "the reloaded binding still refuses the spent token"
    );
    // Control: the reloaded binding admits a token it has not seen.
    live.exchange()
        .await
        .expect("a fresh token after the reload");
}

/// A spent day stays spent across a reload (which rebuilds every binding) and across a
/// restart (which rebuilds every ledger from disk): neither is a way to a second day's
/// allowance inside one UTC day. Raising the allowance in the file is the way, and the
/// reload alone applies it.
#[tokio::test]
async fn a_spent_day_stays_spent_across_a_reload_and_a_restart() {
    let (from, until) = open_window();
    let live = Live::new(&ceiling(100, from, until), Some("2"));
    let who = live.exchange().await.unwrap();
    live.admit(&who, 2).await.unwrap();
    assert!(refused_with(&live.admit(&who, 1).await, "daily allowance"));

    // A reload that changes the binding (its ceiling) but not its allowance.
    live.rewrite(&ceiling(101, from, until), Some("2"), false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    let who = live.exchange().await.unwrap();
    let refused = live.admit(&who, 1).await;
    assert!(
        refused_with(&refused, "daily allowance"),
        "after a reload: {refused:?}"
    );

    // A restart over the same state directory, on the same UTC day.
    let args = AuthorityArgs {
        root_minter_spiffe_id: None,
        cert_trust_anchors: Vec::new(),
        max_children_per_pod: 8,
        upstreams: Some(live.path.clone()),
        upstreams_poll_secs: 0,
        federation_issuer: None,
        ingress: FederationArgs::default(),
        approvals: crate::host_decide::effects::ApprovalTimingArgs::HUMAN,
    };
    let restarted = PodAuthority::new(
        &args,
        NODE_TD,
        live.dir.path(),
        &crate::pod_authority::NO_TPM,
    )
    .unwrap();
    restarted.restore_from_disk().await;
    let refused = restarted
        .admit_kept(&who, &pod_spec(Vec::new(), 1), uuid::Uuid::new_v4())
        .await;
    assert!(
        matches!(&refused, Err(crate::ApiError::Authority(m)) if m.contains("daily allowance")),
        "after a restart: {refused:?}"
    );

    // The operator's raise, by reload: today's earlier charge still counts against it.
    live.rewrite(&ceiling(101, from, until), Some("3"), false);
    assert_eq!(
        live.st.authority.reload_registry(false),
        ReloadOutcome::Applied
    );
    let who = live.exchange().await.unwrap();
    live.admit(&who, 1).await.expect("2 spent of a raised 3");
    assert!(refused_with(&live.admit(&who, 1).await, "daily allowance"));
}

/// (f) `settle = "metered"`: a pod's release consumes what the host metered
/// into its own ledger (the path brokered call charges take), at most its
/// allocation, and the rest returns to the ledger and to the day it was charged
/// to; so the day counts what pods spent. Without it, the whole allocation, as
/// before. An unknown `settle` refuses the registry.
#[tokio::test]
async fn a_metered_binding_charges_the_day_what_its_pods_spent() {
    use std::str::FromStr;
    let usd = |s: &str| rust_decimal::Decimal::from_str(s).unwrap();
    let (from, until) = open_window();
    let live = Live::new(&ceiling(100, from, until), Some("5"));
    let settle = |mode: &str| live.settle(mode);
    // Not yet metered: a pod that ran is charged its whole allocation.
    let who = live.exchange().await.unwrap();
    let whole = live.admit(&who, 2).await.unwrap();
    live.st.authority.meter(whole, usd("0.25")).await.unwrap();
    live.st.authority.release_child(whole).await;
    assert_eq!(live.ledger_file()["ledger"]["consumed_micro"], 2_000_000);
    // What `GET /v1/pods/{id}/ended` reports for it: the whole allocation it was charged.
    assert_eq!(
        live.st.authority.settled_spend(whole).await,
        Some(2_000_000)
    );

    assert_eq!(settle("metered"), ReloadOutcome::Applied);
    let who = live.exchange().await.unwrap();
    let a = live.admit(&who, 3).await.expect("2 + 3 fills the day");
    assert!(refused_with(&live.admit(&who, 1).await, "daily allowance"));
    live.st.authority.meter(a, usd("0.5")).await.unwrap();
    live.st.authority.release_child(a).await;
    assert_eq!(live.st.authority.settled_spend(a).await, Some(500_000));
    // The day keeps 2 + 0.5: 2 fits, then 1 more does not.
    assert_eq!(live.ledger_file()["ledger"]["consumed_micro"], 2_500_000);
    let b = live
        .admit(&who, 2)
        .await
        .expect("the unspent 2.5 came back to the day");
    assert!(refused_with(&live.admit(&who, 1).await, "daily allowance"));
    // A pod that spent nothing is charged nothing.
    live.st.authority.release_child(b).await;
    assert_eq!(
        live.st.authority.settled_spend(b).await,
        Some(0),
        "a ledger charged nothing reports 0, not unknown"
    );
    assert_eq!(live.ledger_file()["ledger"]["consumed_micro"], 2_500_000);
    live.admit(&who, 2).await.expect("b's 2 came back too");

    assert!(
        !matches!(
            settle("everything"),
            ReloadOutcome::Applied | ReloadOutcome::Unchanged
        ),
        "an unknown settle mode refuses the registry"
    );
}

/// A pod admitted under a binding that names a compartment has the compartment's key in its
/// own certificate: it survives the re-root and the hop to the pod. A reload that changes the
/// definition changes the digest the next pod carries, with no restart.
#[tokio::test]
async fn a_pod_under_a_named_compartment_carries_it_and_a_reload_moves_its_digest() {
    let (from, until) = open_window();
    let a_ceiling = ceiling(10, from, until);
    let live = Live::new(&a_ceiling, None);
    let with_compartment = |profile: &str| {
        let mut doc: toml::Table =
            toml::from_str(&registry(&live.a, &live.b, &a_ceiling, None, false)).unwrap();
        doc["caller"].as_array_mut().unwrap()[0]
            .as_table_mut()
            .unwrap()
            .insert("compartment".into(), "pilot".into());
        let mut def = toml::Table::new();
        def.insert("name".into(), "pilot".into());
        let mut spec = toml::Table::new();
        spec.insert("profile".into(), profile.into());
        def.insert("ceiling".into(), toml::Value::Table(spec));
        doc.insert(
            "compartment".into(),
            toml::Value::Array(vec![toml::Value::Table(def)]),
        );
        std::fs::write(&live.path, toml::to_string(&doc).unwrap()).unwrap();
        assert_eq!(
            live.st.authority.reload_registry(false),
            ReloadOutcome::Applied
        );
    };
    let named_of_pod = |pod: uuid::Uuid| {
        let authority = live.st.authority.clone();
        async move {
            let boot = authority
                .boot_certificate(pod)
                .await
                .expect("a certificate");
            let token = portcullis::token::AttenuationToken::from_base64(&boot.token_b64).unwrap();
            portcullis::cert_compartment::named_of(
                &token.certificate().effective_permissions().capabilities,
            )
        }
    };

    with_compartment("codegen");
    let who = live.exchange().await.unwrap();
    let first = live
        .admit(&who, 1)
        .await
        .expect("admitted under the compartment");
    let first = named_of_pod(first).await;
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0].0.starts_with("compartment@pilot:"));

    // (`read_only` would also do, but its $0 budget is a ceiling too: nothing could be admitted.)
    with_compartment("release");
    let who = live.exchange().await.unwrap();
    let second = named_of_pod(live.admit(&who, 1).await.expect("admitted")).await;
    assert_eq!(second.len(), 1);
    assert_ne!(first, second, "a changed definition has a new digest");
}
