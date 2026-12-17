//! End-to-end: produce a real signed bundle via nucleus-control-plane,
//! POST it to the verifier service via in-process tower::oneshot, and
//! confirm the trust-anchor and self-check paths produce the documented
//! responses.

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::Engine as _;
use http_body_util::BodyExt;
use nucleus_control_plane::{
    AgentDriverRef, Destination, InputRef, JobSpec, MockJobRunner, execute_job,
};
use nucleus_envelope::Bundle;
use nucleus_lineage::{CallSpiffeId, InMemorySink, Jwks, LocalIssuer};
use nucleus_verifier_service::{app::AppState, build_app};
use serde_json::{Value, json};
use tower::ServiceExt;

/// Build a real, signed bundle so the verifier sees genuine input.
fn build_signed_bundle() -> (Bundle, Jwks, LocalIssuer) {
    let issuer = LocalIssuer::random().unwrap();
    let jwks: Jwks = serde_json::from_value(issuer.publish_jwks()).unwrap();
    let sink = InMemorySink::new();
    let runner = MockJobRunner;
    let session_root = CallSpiffeId::pod("test.nucleus.local", "agents", "subject").unwrap();
    let spec = JobSpec {
        input_ref: InputRef::Inline {
            content: json!({"x": "y"}),
        },
        task: "summarize".to_string(),
        destination: Destination::InResponse,
        policy_profile: "report-extraction".to_string(),
        agent_driver: AgentDriverRef {
            name: "mock".to_string(),
            version: None,
            config: json!({}),
        },
    };
    let bundle = execute_job(
        &spec,
        &session_root,
        &runner,
        &sink,
        &issuer,
        jwks.clone(),
        Vec::new(),
        None,
        None,
    )
    .unwrap();
    (bundle, jwks, issuer)
}

async fn read_json(body: Body) -> Value {
    let bytes = body.collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("JSON")
}

#[tokio::test]
async fn healthz_returns_ok() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&bytes[..], b"ok");
}

#[tokio::test]
async fn root_describes_the_service() {
    let resp = build_app(AppState::default())
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let s = String::from_utf8_lossy(&bytes);
    assert!(s.contains("POST /v1/verify"), "got: {s}");
}

#[tokio::test]
async fn verify_with_trust_jwks_returns_out_of_band_mode() {
    let (bundle, jwks, _issuer) = build_signed_bundle();
    let req_body = json!({
        "bundle": bundle,
        "trust_jwks": jwks,
    });
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["trust_mode"], "out_of_band");
    assert_eq!(body["report"]["edge_count"], 5);
    assert_eq!(body["report"]["trust_domain"], "test.nucleus.local");
    assert!(body["report"]["head_edge_hash_hex"].as_str().unwrap().len() == 64);
}

#[tokio::test]
async fn verify_without_jwks_runs_self_check_with_clear_warning() {
    let (bundle, _jwks, _issuer) = build_signed_bundle();
    let req_body = json!({"bundle": bundle});
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["trust_mode"], "self_check_only");
}

#[tokio::test]
async fn verify_with_wrong_jwks_returns_422() {
    // Produce a bundle signed by issuer A; verify against an unrelated
    // issuer B's JWKS. This is exactly the CRIT-1 attacker-JWKS path.
    let (bundle, _jwks_a, _issuer_a) = build_signed_bundle();
    let issuer_b = LocalIssuer::random().unwrap();
    let jwks_b: Jwks = serde_json::from_value(issuer_b.publish_jwks()).unwrap();

    let req_body = json!({
        "bundle": bundle,
        "trust_jwks": jwks_b,
    });
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "verification_failed");
}

/// **HIGH-1 (#1648 / audit) fix.** Verify the cap on
/// `trusted_witnesses_hex` fires at the route layer with 400, BEFORE
/// any per-entry hex parse — closing the DoS amplifier of forcing the
/// verifier to do 64 × N Ed25519 verifies per request.
#[tokio::test]
async fn verify_rejects_oversized_trusted_witnesses_hex() {
    let (bundle, jwks, _issuer) = build_signed_bundle();
    // 33 entries exceeds MAX_TRUSTED_WITNESSES_PER_REQUEST = 32.
    let too_many: Vec<String> = (0..33)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[0] = i as u8;
            hex::encode(bytes)
        })
        .collect();
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "bundle": bundle,
                        "trust_jwks": jwks,
                        "trusted_witnesses_hex": too_many,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "bad_request");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("33 entries") && msg.contains("max 32"),
        "expected cap-rejection message; got {msg:?}",
    );
}

#[tokio::test]
async fn malformed_json_returns_400() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    // axum's Json extractor returns 422 for "could not be decoded" / 400 for "missing".
    // We just assert it's a 4xx and not 500.
    assert!(
        resp.status().is_client_error(),
        "expected 4xx, got {}",
        resp.status()
    );
}

// ─────────────────────────────────────────────────────────────────
// Hash-lookup endpoint (#68) + AppState wiring (#93)
// ─────────────────────────────────────────────────────────────────

async fn fresh_db_state() -> AppState {
    let pool = nucleus_verifier_service::connect_and_migrate("sqlite::memory:")
        .await
        .expect("in-memory db");
    AppState {
        db: Some(pool),
        signer: None,
        metrics: None,
        merkle: None,
        witness: None,
        agent_card: None,
        credit_store: None,
        credit_ledger_root: None,
    }
}

#[tokio::test]
async fn lookup_returns_503_when_persistence_disabled() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri(format!("/v1/bundles/{}/verify", "a".repeat(64)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "persistence_disabled");
}

#[tokio::test]
async fn lookup_returns_400_for_malformed_hash() {
    let state = fresh_db_state().await;
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/v1/bundles/notahex/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["error"], "bad_request");
}

#[tokio::test]
async fn lookup_returns_404_for_unknown_hash() {
    let state = fresh_db_state().await;
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri(format!("/v1/bundles/{}/verify", "f".repeat(64)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn verify_then_lookup_returns_stored_report() {
    let state = fresh_db_state().await;
    let app = build_app(state);

    // 1) POST /v1/verify with a real signed bundle.
    let (bundle, jwks, _issuer) = build_signed_bundle();
    let bundle_hash_hex = hex::encode(nucleus_envelope::canonical_bundle_hash(&bundle));
    let verify_req = json!({"bundle": bundle, "trust_jwks": jwks});
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&verify_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2) GET /v1/bundles/{hash}/verify returns the stored report.
    let lookup = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/bundles/{bundle_hash_hex}/verify"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lookup.status(), StatusCode::OK);
    let body = read_json(lookup.into_body()).await;
    assert_eq!(body["envelope_hash"], bundle_hash_hex);
    assert_eq!(body["ok"], true);
    assert!(body["submitted_at"].as_i64().unwrap() > 0);
    assert_eq!(body["report"]["trust_domain"], "test.nucleus.local");
    assert_eq!(body["report"]["edge_count"], 5);
}

#[tokio::test]
async fn verify_failure_records_with_error_kind() {
    let state = fresh_db_state().await;
    let app = build_app(state);

    // Bundle signed by issuer A; verified against unrelated issuer B's JWKS.
    let (bundle, _jwks_a, _issuer_a) = build_signed_bundle();
    let bundle_hash_hex = hex::encode(nucleus_envelope::canonical_bundle_hash(&bundle));
    let issuer_b = LocalIssuer::random().unwrap();
    let jwks_b: Jwks = serde_json::from_value(issuer_b.publish_jwks()).unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"bundle": bundle, "trust_jwks": jwks_b})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // The failure persisted with an error_kind discriminant.
    let lookup = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/bundles/{bundle_hash_hex}/verify"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lookup.status(), StatusCode::OK);
    let body = read_json(lookup.into_body()).await;
    assert_eq!(body["ok"], false);
    assert!(
        body["error_kind"].as_str().is_some(),
        "failure must record an error_kind discriminant; got {body}"
    );
    // report must be omitted on failure
    assert!(body.get("report").is_none() || body["report"].is_null());
}

// ─────────────────────────────────────────────────────────────────
// Transparency log endpoints (#69 iter-1)
// ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn log_size_returns_zero_on_fresh_db() {
    let state = fresh_db_state().await;
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/v1/log/size")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["tree_size"], 0);
}

#[tokio::test]
async fn log_size_returns_503_without_db() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/v1/log/size")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn log_sth_returns_genesis_on_empty_log() {
    let state = fresh_db_state().await;
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["tree_size"], 0);
    assert_eq!(body["root_hash_hex"], "0".repeat(64));
    assert_eq!(body["signed"], false);
}

#[tokio::test]
async fn successful_verify_advances_log_tip() {
    let state = fresh_db_state().await;
    let app = build_app(state);

    // Tip before any verify is genesis (all-zeros).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp.into_body()).await;
    let tip_before = body["root_hash_hex"].as_str().unwrap().to_string();
    assert_eq!(tip_before, "0".repeat(64));

    // POST /v1/verify with a real signed bundle.
    let (bundle, jwks, _issuer) = build_signed_bundle();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"bundle": bundle, "trust_jwks": jwks})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Tip after verify advances + tree_size becomes 1.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["tree_size"], 1);
    let tip_after = body["root_hash_hex"].as_str().unwrap().to_string();
    assert_ne!(
        tip_after, tip_before,
        "tip must advance after a successful verify"
    );
    assert_eq!(tip_after.len(), 64, "tip must be 64-char hex SHA-256");
}

#[tokio::test]
async fn failed_verify_does_not_advance_log() {
    let state = fresh_db_state().await;
    let app = build_app(state);

    // Bundle signed by A; verified against B's JWKS → 422.
    let (bundle, _jwks_a, _issuer_a) = build_signed_bundle();
    let issuer_b = LocalIssuer::random().unwrap();
    let jwks_b: Jwks = serde_json::from_value(issuer_b.publish_jwks()).unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"bundle": bundle, "trust_jwks": jwks_b})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Log tip MUST still be genesis — failed verifications must not
    // be admitted to the public transparency log (would pollute
    // chain with garbage entries).
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["tree_size"], 0);
    assert_eq!(body["root_hash_hex"], "0".repeat(64));
}

// ─────────────────────────────────────────────────────────────────
// Signed STH + /.well-known/jwks.json (#94 iter-2 + #71 partial)
// ─────────────────────────────────────────────────────────────────

use nucleus_verifier_service::VerifierSigner;
use std::sync::Arc;

async fn signed_state() -> AppState {
    let pool = nucleus_verifier_service::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    AppState {
        db: Some(pool),
        signer: Some(Arc::new(VerifierSigner::random())),
        metrics: None,
        merkle: None,
        witness: None,
        agent_card: None,
        credit_store: None,
        credit_ledger_root: None,
    }
}

#[tokio::test]
async fn well_known_jwks_returns_published_key() {
    let state = signed_state().await;
    let expected_kid = state.signer.as_ref().unwrap().kid().to_string();
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert_eq!(keys[0]["alg"], "EdDSA");
    assert_eq!(keys[0]["kid"], expected_kid);
}

#[tokio::test]
async fn well_known_jwks_returns_empty_keys_without_signer() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["keys"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn signed_sth_includes_signature_and_kid() {
    let state = signed_state().await;
    let expected_kid = state.signer.as_ref().unwrap().kid().to_string();
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["signed"], true);
    assert_eq!(body["kid"], expected_kid);
    let sig_b64 = body["signature_b64"].as_str().unwrap();
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    assert_eq!(sig.len(), 64, "Ed25519 signature must be 64 bytes");
}

#[tokio::test]
async fn signed_sth_signature_verifies_against_published_jwks() {
    // End-to-end: fetch JWKS, fetch STH, reconstruct canonical bytes,
    // verify signature. This is exactly the path a client SDK runs.
    let state = signed_state().await;
    let app = build_app(state.clone());

    // Append one entry so the chain head is non-trivial.
    let (bundle, jwks, _issuer) = build_signed_bundle();
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"bundle": bundle, "trust_jwks": jwks})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Fetch STH.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = read_json(resp.into_body()).await;
    let tree_size = body["tree_size"].as_i64().unwrap();
    let timestamp_ms = body["timestamp_ms"].as_i64().unwrap();
    let root_hash_hex = body["root_hash_hex"].as_str().unwrap();
    let sig_b64 = body["signature_b64"].as_str().unwrap();

    // Fetch JWKS.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let jwks_body = read_json(resp.into_body()).await;
    let x_b64url = jwks_body["keys"][0]["x"].as_str().unwrap();

    // Reconstruct verifying key + canonical bytes.
    let vk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(x_b64url)
        .unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(
        &<[u8; 32]>::try_from(vk_bytes.as_slice()).unwrap(),
    )
    .unwrap();

    let root_bytes: [u8; 32] = hex::decode(root_hash_hex)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let canonical =
        nucleus_verifier_service::canonical_sth_bytes(tree_size, timestamp_ms, &root_bytes);

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    let sig_array: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&sig_array);

    ed25519_dalek::Verifier::verify(&vk, &canonical, &signature)
        .expect("end-to-end: signed STH must verify against published JWKS");
}

#[tokio::test]
async fn unsigned_sth_path_still_works_without_signer() {
    // Persistence enabled but no signer: STH endpoint returns the
    // chain head with signed=false.
    let pool = nucleus_verifier_service::connect_and_migrate("sqlite::memory:")
        .await
        .unwrap();
    let state = AppState {
        db: Some(pool),
        signer: None,
        metrics: None,
        merkle: None,
        witness: None,
        agent_card: None,
        credit_store: None,
        credit_ledger_root: None,
    };
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/v1/log/sth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["signed"], false);
    assert!(body.get("signature_b64").is_none() || body["signature_b64"].is_null());
    assert!(body.get("kid").is_none() || body["kid"].is_null());
}

#[tokio::test]
async fn well_known_configuration_describes_service_correctly() {
    // Service description must reflect both modes (signer present/absent
    // and db present/absent). This test exercises the signer+db case.
    let state = signed_state().await;
    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/.well-known/nucleus-verifier-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["service"], "nucleus-verifier");
    assert!(body["service_version"].is_string());
    assert!(body["envelope_schema_version_supported"].is_array());
    assert!(
        body["envelope_schema_version_supported"][0]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert_eq!(body["jwks_uri"], "/.well-known/jwks.json");
    assert_eq!(body["endpoints"]["verify"], "/v1/verify");
    assert_eq!(
        body["endpoints"]["bundle_lookup"],
        "/v1/bundles/{hash}/verify"
    );
    assert_eq!(body["endpoints"]["log_size"], "/v1/log/size");
    assert_eq!(body["endpoints"]["log_sth"], "/v1/log/sth");
    assert_eq!(body["sth"]["signed"], true);
    assert_eq!(body["sth"]["signing_algorithm"], "EdDSA");
    assert!(
        body["sth"]["domain_separator"]
            .as_str()
            .unwrap()
            .starts_with("nucleus-verifier-sth/")
    );
    assert_eq!(body["persistence"]["enabled"], true);
    assert_eq!(body["persistence"]["bundle_lookup_supported"], true);
    assert_eq!(body["persistence"]["transparency_log_supported"], true);
    assert_eq!(body["limits"]["max_bundle_bytes"], 2 * 1024 * 1024);
}

#[tokio::test]
async fn well_known_agent_card_returns_404_without_card() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/.well-known/agent-card.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn well_known_agent_card_verifies_against_matching_key() {
    use nucleus_agent_card::{
        A2A_PROTOCOL_VERSION, AgentCapabilities, AgentCard, AgentInterface, JsonWebKey,
        NucleusClaims, sign_card, verify_card,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use std::sync::Arc;

    // Out-of-band card-signing key (resolved by the caller separately).
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let der = pkcs8.as_ref().to_vec();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).unwrap();
    let pk = kp.public_key().as_ref();
    let resolved_key = JsonWebKey::ec_p256(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pk[1..33]),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pk[33..65]),
    );

    // The bundle issuer whose JWKS the card advertises.
    let issuer = LocalIssuer::random().unwrap();
    let advertised: Jwks = serde_json::from_value(issuer.publish_jwks()).unwrap();

    let card = AgentCard {
        name: "Nucleus Verifier".to_string(),
        description: "verifier-service integration test card".to_string(),
        supported_interfaces: vec![AgentInterface {
            url: "https://verifier.test.nucleus.local/a2a/v1".to_string(),
            protocol_binding: "HTTP+JSON".to_string(),
            tenant: None,
            protocol_version: A2A_PROTOCOL_VERSION.to_string(),
        }],
        provider: None,
        version: "1.0.0".to_string(),
        documentation_url: None,
        capabilities: AgentCapabilities::default(),
        security_schemes: Default::default(),
        security_requirements: vec![],
        default_input_modes: vec!["application/json".to_string()],
        default_output_modes: vec!["application/json".to_string()],
        skills: vec![],
        signatures: vec![],
        icon_url: None,
    }
    .with_nucleus_claims(&NucleusClaims {
        spiffe_id: "spiffe://test.nucleus.local/ns/verifier/sa/svc".to_string(),
        did: "did:web:verifier.test.nucleus.local".to_string(),
        supported_envelope_schema_versions: vec!["1".to_string()],
        jwks_uri: None,
        trust_jwks: advertised,
        runtime_guarantees: None,
    })
    .unwrap();
    let signed = sign_card(card, &der, "verifier-card-key-1").unwrap();

    let state = AppState {
        agent_card: Some(Arc::new(signed)),
        ..AppState::default()
    };

    let resp = build_app(state)
        .oneshot(
            Request::builder()
                .uri("/.well-known/agent-card.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The returned card MUST verify against the matching resolved key.
    let body = read_json(resp.into_body()).await;
    let returned: AgentCard = serde_json::from_value(body).unwrap();
    let verified = verify_card(&returned, &resolved_key)
        .expect("served agent card must verify against the matching out-of-band key");
    assert_eq!(verified.claims().did, "did:web:verifier.test.nucleus.local");
}

#[tokio::test]
async fn well_known_configuration_reflects_stateless_mode() {
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/.well-known/nucleus-verifier-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["sth"]["signed"], false);
    assert_eq!(body["persistence"]["enabled"], false);
    assert_eq!(body["persistence"]["bundle_lookup_supported"], false);
    assert_eq!(body["persistence"]["transparency_log_supported"], false);
}

// ─────────────────────────────────────────────────────────────────
// Durable credit ledger: POST /v1/credit/{agent_id}/accrue + GET standing
// ─────────────────────────────────────────────────────────────────

/// A genuinely-honest settlement receipt, built with the SAME proven kernels
/// recompute checks against (so a Match is real, not asserted).
fn honest_settlement_receipt(
    price_micro: u64,
    delivered_bps: u64,
) -> nucleus_recompute::ClearingReceipt {
    use nucleus_econ_kernels::{classify, refund, seller_gross};
    nucleus_recompute::ClearingReceipt::Settlement(nucleus_recompute::SettlementClaim {
        price_micro,
        delivered_bps,
        verdict: classify(delivered_bps),
        seller_gross: seller_gross(price_micro, delivered_bps),
        refund: refund(price_micro, delivered_bps),
    })
}

/// The counterparty every accrual test countersigns with. A DISTINCT key from
/// any submitter, so the two-party admission check is genuinely exercised rather
/// than satisfied by a self-countersignature.
fn peer() -> ed25519_dalek::SigningKey {
    test_key(200)
}

/// A fixed session for countersigned test clearings.
fn test_session() -> nucleus_receipt::Session {
    nucleus_receipt::Session {
        session_id: "spiffe://test/countersigned".into(),
        issuer_kid: "test-kid".into(),
        issued_at_micros: 1_717_000_000_000_000,
        parent_chain: vec![],
    }
}

/// A genuinely countersigned clearing: `issuer` signs the receipt, `counter`
/// signs the SAME canonical bytes. Both signatures are real, so a Match is real.
fn countersigned(
    r: &nucleus_recompute::ClearingReceipt,
    issuer: &ed25519_dalek::SigningKey,
    counter: &ed25519_dalek::SigningKey,
) -> nucleus_recompute::envelope::CountersignedClearing {
    use ed25519_dalek::Signer as _;
    let receipt = nucleus_receipt::Receipt::sign(
        test_session(),
        vec![nucleus_recompute::envelope::to_economic_projection(r)],
        issuer,
    );
    let canonical =
        nucleus_receipt::canonical_signing_bytes(&receipt.session, &receipt.projections);
    let sig = counter.sign(&canonical);
    nucleus_recompute::envelope::CountersignedClearing {
        receipt,
        issuer_pubkey_hex: hex::encode(issuer.verifying_key().to_bytes()),
        countersigner_pubkey_hex: hex::encode(counter.verifying_key().to_bytes()),
        countersignature_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            sig.to_bytes(),
        ),
    }
}

/// A countersigned honest settlement, as the JSON the accrue endpoint takes.
fn countersigned_json(
    price_micro: u64,
    delivered_bps: u64,
    issuer: &ed25519_dalek::SigningKey,
    counter: &ed25519_dalek::SigningKey,
) -> serde_json::Value {
    let r = honest_settlement_receipt(price_micro, delivered_bps);
    serde_json::to_value(countersigned(&r, issuer, counter)).expect("serialize")
}

/// An `AppState` whose credit ledger is a fresh store opened at `path`.
/// Returned by value; `.oneshot()` consumes the router so the store handle drops
/// before the next call reopens the same path (redb is single-handle).
fn credit_state(path: &std::path::Path) -> AppState {
    let store =
        nucleus_creditworthiness::store::CreditLedgerStore::open(path).expect("open credit ledger");
    AppState {
        credit_store: Some(Arc::new(store)),
        ..AppState::default()
    }
}

/// A shared-store `AppState`: clone it per oneshot to drive the SAME ledger
/// across multiple in-process requests (POST then GET against one handle).
fn shared_credit_state(path: &std::path::Path) -> AppState {
    let store = Arc::new(
        nucleus_creditworthiness::store::CreditLedgerStore::open(path).expect("open credit ledger"),
    );
    AppState {
        credit_store: Some(store),
        ..AppState::default()
    }
}

// ── Authenticated-accrue test kit (detached Ed25519 over the body bytes) ──

/// Deterministic Ed25519 signing key from a one-byte seed (tests only).
fn test_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

/// The canonical ledger identity for a key: lowercase hex of its verifying key —
/// what the authenticated handler derives and uses as the URL `{agent_id}`.
fn key_id(sk: &ed25519_dalek::SigningKey) -> String {
    hex::encode(sk.verifying_key().to_bytes())
}

/// Detached-sign the EXACT `bytes` with `sk`; return `(pubkey_hex, sig_b64)`.
fn sign_bytes(sk: &ed25519_dalek::SigningKey, bytes: &[u8]) -> (String, String) {
    use ed25519_dalek::Signer;
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sk.sign(bytes).to_bytes());
    (pubkey_hex, sig_b64)
}

/// Build a `POST /v1/credit/{path_id}/accrue` carrying `body_bytes` verbatim and
/// (optionally) the two detached-Ed25519 auth headers. `None` omits a header
/// (to exercise the missing-header 401 path); the body bytes are sent exactly so
/// a signature over them stays valid (no re-serialization).
fn accrue_with_headers(
    path_id: &str,
    body_bytes: Vec<u8>,
    pubkey_hex: Option<&str>,
    sig_b64: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/credit/{path_id}/accrue"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(pk) = pubkey_hex {
        b = b.header(nucleus_verifier_service::auth::PUBKEY_HEADER, pk);
    }
    if let Some(sig) = sig_b64 {
        b = b.header(nucleus_verifier_service::auth::SIGNATURE_HEADER, sig);
    }
    b.body(Body::from(body_bytes)).unwrap()
}

/// Happy-path signed accrue: serialize `body`, sign those exact bytes with `sk`,
/// and POST to `/v1/credit/{path_id}/accrue` with both auth headers. `path_id`
/// is separate from the signer so a test can drive the confused-deputy case;
/// pass `&key_id(sk)` for the authentic path.
fn signed_accrue_request(
    sk: &ed25519_dalek::SigningKey,
    path_id: &str,
    body: &serde_json::Value,
) -> Request<Body> {
    let bytes = serde_json::to_vec(body).unwrap();
    let (pk, sig) = sign_bytes(sk, &bytes);
    accrue_with_headers(path_id, bytes, Some(&pk), Some(&sig))
}

/// GET the (public) standing for `id`. No query string since #2524: the bond
/// is priced against the agent's REGISTERED ceiling, so there is nothing left
/// for a reader to supply.
fn standing_request(id: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/v1/credit/{id}"))
        .body(Body::empty())
        .unwrap()
}

// ── Bond registration kit (#2524) ────────────────────────────────────────────

/// The canonical ledger root the test service is configured with.
const TEST_ROOT: [u8; 32] = [7u8; 32];

/// An `AppState` with a shared credit store AND a configured canonical root,
/// so `POST /v1/bond/{id}` is live. Without the root that route 503s, which is
/// itself asserted below.
fn bond_state(path: &std::path::Path) -> AppState {
    let store = std::sync::Arc::new(
        nucleus_creditworthiness::store::CreditLedgerStore::open(path).expect("open credit ledger"),
    );
    AppState {
        credit_store: Some(store),
        credit_ledger_root: Some(nucleus_witness_olog::LedgerRoot(TEST_ROOT)),
        ..AppState::default()
    }
}

#[tokio::test]
async fn credit_writes_enforce_size_and_signature_before_reporting_malformed_json() {
    use nucleus_verifier_service::auth::{PUBKEY_HEADER, SIGNATURE_HEADER};

    let dir = tempfile::tempdir().unwrap();
    let app = build_app(bond_state(&dir.path().join("credit.redb")));
    let sk = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let id = key_id(&sk);
    let (pk, valid) = sign_bytes(&sk, b"{");
    let (_, unrelated) = sign_bytes(&sk, b"{}");
    const LIMIT: usize = 2 * 1024 * 1024;

    for path in [format!("/v1/bond/{id}"), format!("/v1/credit/{id}/accrue")] {
        // Same malformed JSON, different signature. Also pin the inclusive
        // body limit without relying on a caller-supplied Content-Length.
        for (size, signature, expected) in [
            (1, &unrelated, StatusCode::UNAUTHORIZED),
            (1, &valid, StatusCode::BAD_REQUEST),
            (LIMIT, &unrelated, StatusCode::UNAUTHORIZED),
            (LIMIT + 1, &unrelated, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let request = Request::post(&path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(PUBKEY_HEADER, &pk)
                .header(SIGNATURE_HEADER, signature)
                .body(Body::from(vec![b'{'; size]))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected, "body length {size}");
        }
    }
}

/// An escrow attestation signed by `sk` for its own derived identity.
fn escrow_json(
    sk: &ed25519_dalek::SigningKey,
    amount_micro: u64,
    bid_ceiling_micro: u64,
    root: [u8; 32],
) -> serde_json::Value {
    let att = nucleus_witness_olog::sign_escrow(
        sk,
        nucleus_witness_olog::EscrowAttestation {
            agent_id: key_id(sk),
            rail: "x402-evm".into(),
            escrow_ref: "0xlock".into(),
            amount_micro: nucleus_witness_olog::AmountMicro(amount_micro),
            pinned_root: nucleus_witness_olog::LedgerRoot(root),
            bid_ceiling_micro,
            kid: "escrow-1".into(),
            sig_b64: String::new(),
        },
    );
    serde_json::to_value(att).expect("serialize attestation")
}

/// `POST /v1/bond/{path_id}` with the two detached-Ed25519 auth headers.
fn signed_bond_request(
    sk: &ed25519_dalek::SigningKey,
    path_id: &str,
    body: &serde_json::Value,
) -> Request<Body> {
    let bytes = serde_json::to_vec(body).unwrap();
    let (pk, sig) = sign_bytes(sk, &bytes);
    Request::builder()
        .method("POST")
        .uri(format!("/v1/bond/{path_id}"))
        .header("content-type", "application/json")
        .header("x-nucleus-agent-pubkey", pk)
        .header("x-nucleus-signature", sig)
        .body(Body::from(bytes))
        .unwrap()
}

#[tokio::test]
async fn credit_accrue_then_standing_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");

    // Instance #1: accrue honest receipts under the signer's own identity.
    let sk = test_key(1);
    let id = key_id(&sk);
    let receipts = vec![
        countersigned_json(400_000, 10_000, &sk, &peer()),
        countersigned_json(300_000, 10_000, &sk, &peer()),
    ];
    let body = json!({ "receipts": receipts });
    let resp = build_app(bond_state(&path))
        .oneshot(signed_accrue_request(&sk, &id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 700_000);
    assert_eq!(j["event_count"], 2);
    // No lock registered ⇒ NOT PRICED. Asserted as null rather than 0: #2524's
    // whole point is that "no ceiling on record" is not "a ceiling of zero".
    assert!(j["bond"].is_null(), "unpriced without a registered lock");
    assert_eq!(j["appended"], 2);
    assert_eq!(j["head_hash_hex"].as_str().unwrap().len(), 64);
    // Instance #1's router (and its store handle) is dropped at this `;`.

    // Instance #1b: register a lock. 700k of standing against a 1M ceiling
    // leaves a 300k floor, so 300k of collateral is exactly enough — the
    // reputation-substitutes-for-capital kernel, reached end to end.
    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 300_000, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["bond"]["required_bond_micro"], 300_000);
    assert_eq!(j["bond"]["deters"], true);
    // The endpoint says out loud that it did not confirm the rail.
    assert_eq!(j["rail_confirmed"], false);

    // Instance #2: a DIFFERENT store opened at the SAME path — the persisted
    // standing AND the registered lock both come back, proving the reopen
    // survives (end-to-end durability). The GET is PUBLIC: no signature,
    // queried by the same hex id.
    let resp = build_app(bond_state(&path))
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 700_000);
    assert_eq!(j["event_count"], 2);
    assert_eq!(j["bond"]["bid_ceiling_micro"], 1_000_000);
    assert_eq!(j["bond"]["locked_micro"], 300_000);
    assert_eq!(j["bond"]["required_bond_micro"], 300_000);
    assert_eq!(j["bond"]["deters"], true);
}

// ── #2524: the bond is priced against a REGISTERED ceiling ───────────────────

/// **The defect, as a test.** Before #2524 an agent named its own
/// `max_defection_gain_micro` on the request that priced its bond — it declared
/// the number its collateral was measured against. Now that number comes from a
/// lock the agent SIGNED, and a request that tries to supply one is refused
/// outright rather than quietly ignored.
#[tokio::test]
async fn an_agent_cannot_price_its_own_bond_by_asking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);
    let receipts = vec![countersigned_json(400_000, 10_000, &sk, &peer())];

    // The pre-#2524 body shape. 400 — not a silent drop.
    let resp = build_app(bond_state(&path))
        .oneshot(signed_accrue_request(
            &sk,
            &id,
            &json!({ "receipts": receipts, "max_defection_gain_micro": u64::MAX }),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a caller-supplied gain is refused, not ignored"
    );

    // And with the field gone the accrual works, priced at nothing until a
    // lock exists.
    let resp = build_app(bond_state(&path))
        .oneshot(signed_accrue_request(
            &sk,
            &id,
            &json!({ "receipts": receipts }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(read_json(resp.into_body()).await["bond"].is_null());
}

/// A lock registered for somebody else is refused, even though the request
/// signature and the attestation signature are both valid and both the
/// caller's. This is the confused-deputy case one layer in from the path check.
#[tokio::test]
async fn bond_register_for_another_agent_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);

    // Attestation signed by `sk`, but naming `other` as the agent.
    let other = key_id(&test_key(2));
    let mut att = nucleus_witness_olog::EscrowAttestation {
        agent_id: other,
        rail: "x402-evm".into(),
        escrow_ref: "0xlock".into(),
        amount_micro: nucleus_witness_olog::AmountMicro(1_000_000),
        pinned_root: nucleus_witness_olog::LedgerRoot(TEST_ROOT),
        bid_ceiling_micro: 1_000_000,
        kid: "escrow-1".into(),
        sig_b64: String::new(),
    };
    att = nucleus_witness_olog::sign_escrow(&sk, att);
    let body = serde_json::to_value(att).unwrap();

    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(&sk, &id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// Registering under a path that is not the signer's identity is the
/// confused-deputy case, and 403s before anything is read.
#[tokio::test]
async fn bond_register_under_another_path_is_403() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let victim = key_id(&test_key(2));

    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &victim,
            &escrow_json(&sk, 1_000_000, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// Collateral locked against a fork is not collateral here — non-portability,
/// end to end.
#[tokio::test]
async fn bond_register_on_a_forked_root_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);

    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 1_000_000, 1_000_000, [9u8; 32]),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// A fresh identity cannot register a ceiling its collateral does not cover —
/// no Sybil discount, through the API.
#[tokio::test]
async fn bond_register_under_collateralized_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);

    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 999_999, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // One micro more clears it, so the refusal above is the floor and not a
    // blanket rejection — the boundary, not the neighbourhood.
    let resp = build_app(bond_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 1_000_000, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

/// Without a configured canonical root the route 503s rather than registering
/// locks whose non-portability nobody checked. The fail-closed direction: an
/// unconfigured root must not read as "every root is fine".
#[tokio::test]
async fn bond_register_503s_without_a_configured_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);

    // `credit_state` has a store but no root.
    let resp = build_app(credit_state(&path))
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 1_000_000, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// **A lock stops pricing when the standing behind it goes.** The lock is
/// re-checked against CURRENT reputation on every read, so a caught defection
/// that drops an agent below its registered floor unprices its bond — rather
/// than leaving a pass that was true at registration time.
#[tokio::test]
async fn a_caught_defection_unprices_a_lock_that_leaned_on_reputation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let sk = test_key(1);
    let id = key_id(&sk);
    let state = bond_state(&path);

    // Honest history first: 700k of standing.
    let receipts = vec![
        countersigned_json(400_000, 10_000, &sk, &peer()),
        countersigned_json(300_000, 10_000, &sk, &peer()),
    ];
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(
            &sk,
            &id,
            &json!({ "receipts": receipts }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Register a 1M ceiling backed by only 300k of capital — the rest is
    // reputation. Legitimate now.
    let resp = build_app(state.clone())
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, 300_000, 1_000_000, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "leaning on reputation is allowed"
    );

    // The counterparty records a defection, burning the standing the lock
    // leaned on. A defection is a receipt RECOMPUTE catches, not merely a poor
    // delivery: the defector inflates its own take and the kernel disagrees.
    let mut tampered = honest_settlement_receipt(700_000, 10_000);
    if let nucleus_recompute::ClearingReceipt::Settlement(ref mut c) = tampered {
        c.seller_gross += 1;
    }
    let defection = serde_json::to_value(countersigned(&tampered, &sk, &peer())).unwrap();
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(
            &peer(),
            &id,
            &json!({ "receipts": [defection] }),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the counterparty may write this ledger"
    );

    // The SAME stored lock no longer prices: 300k of capital does not cover a
    // 1M ceiling without the reputation that just went.
    let resp = build_app(state)
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert!(
        j["bond"].is_null(),
        "a lock whose reputation collapsed must stop pricing, not keep its old pass"
    );
}

#[tokio::test]
async fn credit_endpoints_503_when_disabled_but_stateless_still_works() {
    // accrue → 503 persistence_disabled. The persistence check precedes auth, so
    // a disabled deployment still reports 503 (not 401) — and an unsigned probe
    // here proves the ordering.
    let body = json!({ "receipts": [] });
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/credit/agent-a/accrue")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["error"], "persistence_disabled");

    // standing → 503 persistence_disabled
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .uri("/v1/credit/agent-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["error"], "persistence_disabled");

    // The stateless POST /v1/credit is UNCHANGED — the required non-breaking
    // default (no --credit-db => the only credit endpoint with behavior). It is
    // recompute-only and stays unauthenticated (no standing is minted).
    let receipts = vec![honest_settlement_receipt(500_000, 10_000)];
    let body = json!({ "receipts": receipts, "max_defection_gain_micro": 1_000_000 });
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/credit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 500_000);
    assert_eq!(j["required_bond_micro"], 500_000);
}

#[tokio::test]
async fn credit_accrue_replay_idempotent_under_auth() {
    // Replaying the signer's OWN valid envelope verbatim is a harmless no-op:
    // per-identity receipt_hash dedup ⇒ appended==0, standing + head unchanged.
    // This carries the prior idempotence guarantee onto the signed path.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let receipts = vec![countersigned_json(400_000, 10_000, &sk, &peer())];
    let body = json!({ "receipts": receipts });
    // Sign ONCE; the captured (bytes, pk, sig) is replayed verbatim below.
    let bytes = serde_json::to_vec(&body).unwrap();
    let (pk, sig) = sign_bytes(&sk, &bytes);

    // First accrual: 1 new entry.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&pk),
            Some(&sig),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j1 = read_json(resp.into_body()).await;
    assert_eq!(j1["appended"], 1);
    assert_eq!(j1["reputation_micro"], 400_000);
    let head1 = j1["head_hash_hex"].as_str().unwrap().to_string();

    // Replay the EXACT same signed envelope: deduped → 0 appended, stable.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&pk),
            Some(&sig),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j2 = read_json(resp.into_body()).await;
    assert_eq!(j2["appended"], 0);
    assert_eq!(j2["reputation_micro"], 400_000);
    assert_eq!(j2["event_count"], 1);
    assert_eq!(j2["head_hash_hex"].as_str().unwrap(), head1);
}

#[tokio::test]
async fn credit_standing_is_isolated_per_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    // Accrue under identity A only (signed by A).
    let sk_a = test_key(1);
    let id_a = key_id(&sk_a);
    let receipts = vec![countersigned_json(600_000, 10_000, &sk_a, &peer())];
    let body = json!({ "receipts": receipts });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk_a, &id_a, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // A different identity B never accrued: zero standing → full bond. A's
    // accrual did not leak across identities.
    let id_b = key_id(&test_key(2));
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id_b))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 0);
    assert_eq!(j["event_count"], 0);
    assert!(j["bond"].is_null(), "a stranger has no registered lock");
}

#[tokio::test]
async fn credit_accrue_caught_defection_burns_standing_through_the_api() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    // The defection is submitted BY THE COUNTERPARTY, against the defector's
    // ledger. This is #2510's whole point: under the old self-write binding only
    // the key-holder could append to its own history, so this debit was
    // adversarially unreachable — a defector simply never submitted the receipt
    // that convicted it. The counterparty can now, because it holds a clearing
    // the defector signed.
    let defector = test_key(1);
    let defector_id = key_id(&defector);
    let counterparty = test_key(2);

    let honest = honest_settlement_receipt(1_000_000, 10_000);
    let mut tampered = honest_settlement_receipt(1_000_000, 10_000);
    if let nucleus_recompute::ClearingReceipt::Settlement(ref mut c) = tampered {
        c.seller_gross += 1; // the defector inflates its own take
    }
    // The defector ISSUES both (it signs its own claims); the counterparty
    // countersigns. Recompute, not either signature, decides which is a lie.
    let receipts = vec![
        serde_json::to_value(countersigned(&honest, &defector, &counterparty)).unwrap(),
        serde_json::to_value(countersigned(&tampered, &defector, &counterparty)).unwrap(),
    ];
    let body = json!({ "receipts": receipts });

    // Submitted by the COUNTERPARTY's key, against the DEFECTOR's id.
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&counterparty, &defector_id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    // 1,000,000 honest credit − 1,000,000 caught-defection debit = 0 standing.
    assert_eq!(j["reputation_micro"], 0);
    assert_eq!(j["event_count"], 2);
    assert_eq!(j["appended"], 2);

    // And it is visible on the defector's public standing — acceptance
    // criterion: "a counterparty-submitted defection appears in GET /v1/credit/{id}".
    let resp = build_app(state)
        .oneshot(standing_request(&defector_id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 2);
    assert_eq!(j["reputation_micro"], 0);
}

/// A single-signed receipt is refused: 422, nothing written.
#[tokio::test]
async fn credit_accrue_single_signed_receipt_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    // The OLD wire shape: a bare, unsigned ClearingReceipt.
    let body = json!({
        "receipts": [honest_settlement_receipt(400_000, 10_000)]
    });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk, &id, &body))
        .await
        .unwrap();
    // It cannot even deserialize into a two-party envelope.
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // A well-formed envelope whose countersignature is absent is the sharper
    // case: it parses, and is refused on the signature.
    let mut unsigned = countersigned(&honest_settlement_receipt(400_000, 10_000), &sk, &peer());
    unsigned.countersignature_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 64]);
    let body = json!({
        "receipts": [serde_json::to_value(unsigned).unwrap()]
    });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk, &id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["error"], "verification_failed");

    // Nothing written by either attempt.
    let resp = build_app(state)
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
}

/// A self-countersigned clearing is refused — the self-write hole wearing a
/// second signature.
#[tokio::test]
async fn credit_accrue_self_countersigned_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let body = json!({
        "receipts": [countersigned_json(400_000, 10_000, &sk, &sk)]
    });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk, &id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let resp = build_app(state)
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
}

/// A third party who signed nothing can write nobody's ledger, even holding a
/// genuinely countersigned clearing between two other parties.
#[tokio::test]
async fn credit_accrue_by_a_non_party_is_422() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let alice = test_key(1);
    let bob = test_key(2);
    let mallory = test_key(3);
    let alice_id = key_id(&alice);

    // A real clearing between Alice and Bob, replayed by Mallory.
    let body = json!({
        "receipts": [countersigned_json(400_000, 10_000, &alice, &bob)]
    });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&mallory, &alice_id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let resp = build_app(state)
        .oneshot(standing_request(&alice_id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0, "Mallory wrote nothing");
}

// ── Authenticated-identity binding: the gap this change closes ──

#[tokio::test]
async fn credit_accrue_unsigned_is_401_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let receipts = vec![countersigned_json(400_000, 10_000, &sk, &peer())];
    let body = json!({ "receipts": receipts });
    let bytes = serde_json::to_vec(&body).unwrap();

    // No signature headers at all → 401.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(&id, bytes.clone(), None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["error"], "unauthorized");

    // Pubkey present but signature missing → still 401.
    let (pk, _sig) = sign_bytes(&sk, &bytes);
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(&id, bytes.clone(), Some(&pk), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Nothing was written: standing for the id is still empty.
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
    assert_eq!(j["reputation_micro"], 0);
}

#[tokio::test]
async fn credit_accrue_bad_signature_is_401() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let body = json!({ "receipts": [countersigned_json(400_000, 10_000, &sk, &peer())] });
    let bytes = serde_json::to_vec(&body).unwrap();
    let pk = hex::encode(sk.verifying_key().to_bytes());

    // Valid pubkey, garbage 64-byte signature → 401.
    let garbage = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&pk),
            Some(&garbage),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Truncated (non-64-byte) signature → 401.
    let truncated = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&pk),
            Some(&truncated),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Still nothing written.
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
}

#[tokio::test]
async fn credit_accrue_tampered_body_is_401() {
    // The core integrity property: a signature over body A does not authorize
    // body B. Sign one body, submit a DIFFERENT one under the same pubkey.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let body_a = json!({ "receipts": [countersigned_json(400_000, 10_000, &sk, &peer())] });
    let body_b = json!({ "receipts": [countersigned_json(999_000, 10_000, &sk, &peer())] });
    let bytes_a = serde_json::to_vec(&body_a).unwrap();
    let bytes_b = serde_json::to_vec(&body_b).unwrap();
    let (pk, sig_over_a) = sign_bytes(&sk, &bytes_a);

    // Send body B with a signature computed over body A → verify fails → 401.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes_b,
            Some(&pk),
            Some(&sig_over_a),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Nothing written.
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
}

#[tokio::test]
async fn credit_accrue_confused_deputy_non_party_subject_is_422() {
    // Was `..._path_mismatch_is_403`, asserting that the path had to equal the
    // submitter's own id. #2510 deliberately relaxes that — `{agent_id}` may now
    // name the OTHER party, which is what lets a counterparty record a
    // defection. The property it was really guarding is unchanged and asserted
    // here in its new form: you cannot write the ledger of someone who did not
    // sign the clearing. The check moved from "is it your own id" to "is it a
    // party's id", which is strictly what the signatures support.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    // A third identity, party to nothing.
    let other_id = key_id(&test_key(42));
    // A real clearing between K and its peer — K is a party, `other_id` is not.
    let body = json!({ "receipts": [countersigned_json(400_000, 10_000, &sk, &peer())] });

    // Valid signature by K, but the path names an identity that signed nothing.
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk, &other_id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["error"], "verification_failed");

    // Neither the signer's id nor the targeted id got any entry.
    for q in [&id, &other_id] {
        let resp = build_app(state.clone())
            .oneshot(standing_request(q))
            .await
            .unwrap();
        let j = read_json(resp.into_body()).await;
        assert_eq!(j["event_count"], 0, "no write under {q}");
    }
}

#[tokio::test]
async fn credit_accrue_cross_identity_double_claim_is_prevented() {
    // The Sybil/double-claim case, still PREVENTED: capture identity A's
    // fully-valid signed accrue and replay it under a DIFFERENT id. It cannot
    // inflate B's standing. The refusal reason changed with #2510 — B is not a
    // signing party to A's clearing, rather than B simply not being the
    // submitter — but the guarantee is the same, and now rests on the
    // signatures rather than on the path.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk_a = test_key(1);
    let id_a = key_id(&sk_a);
    let body = json!({ "receipts": [countersigned_json(400_000, 10_000, &sk_a, &peer())] });
    let bytes = serde_json::to_vec(&body).unwrap();
    let (pk_a, sig_a) = sign_bytes(&sk_a, &bytes);

    // A's authentic accrual succeeds and builds A's standing.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id_a,
            bytes.clone(),
            Some(&pk_a),
            Some(&sig_a),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Replay A's captured envelope verbatim under B's id → 422 (B signed
    // nothing). The same receipt cannot be claimed a second time under B.
    let id_b = key_id(&test_key(2));
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id_b,
            bytes.clone(),
            Some(&pk_a),
            Some(&sig_a),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // B's standing is untouched; A's is intact.
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id_b))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["event_count"], 0);
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id_a))
        .await
        .unwrap();
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 400_000);
}

#[tokio::test]
async fn credit_accrue_invalid_pubkey_is_401() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(1);
    let id = key_id(&sk);
    let body = json!({ "receipts": [countersigned_json(400_000, 10_000, &sk, &peer())] });
    let bytes = serde_json::to_vec(&body).unwrap();
    let (_, sig) = sign_bytes(&sk, &bytes);

    // Non-hex pubkey → 401.
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some("nothex!!"),
            Some(&sig),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid hex but wrong length (31 bytes) → 401.
    let short = hex::encode([0u8; 31]);
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&short),
            Some(&sig),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Syntactically 32 bytes but NOT a valid Ed25519 point → 401. ~half of all
    // 32-byte encodings fail decompression; find one deterministically.
    let mut n: u8 = 1;
    let bad_point = loop {
        let candidate = [n; 32];
        if ed25519_dalek::VerifyingKey::from_bytes(&candidate).is_err() {
            break candidate;
        }
        n = n
            .checked_add(1)
            .expect("an invalid Ed25519 point must exist");
    };
    let bad_hex = hex::encode(bad_point);
    let resp = build_app(state.clone())
        .oneshot(accrue_with_headers(
            &id,
            bytes.clone(),
            Some(&bad_hex),
            Some(&sig),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn credit_standing_read_requires_no_signature() {
    // Standing is a public, recomputable read: GET works with NO auth header and
    // returns the post-accrual value.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");
    let state = shared_credit_state(&path);

    let sk = test_key(3);
    let id = key_id(&sk);
    let body = json!({ "receipts": [countersigned_json(500_000, 10_000, &sk, &peer())] });
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(&sk, &id, &body))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // GET with no signature header → 200, value matches the accrual.
    let resp = build_app(state.clone())
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let j = read_json(resp.into_body()).await;
    assert_eq!(j["reputation_micro"], 500_000);
    assert_eq!(j["event_count"], 1);
}

#[tokio::test]
async fn credit_authenticated_standing_matches_stateless_post() {
    // Parity under auth: the durable standing minted through the SIGNED accrue
    // path equals the stateless POST /v1/credit value for the same receipts —
    // re-asserting the proven commutative-monoid fold through the gated API.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credit.redb");

    // The SAME two clearings in both wire shapes: bare for the stateless
    // recompute endpoint, countersigned for the authenticated accrue path. The
    // standing must agree — the fold does not care how the clearing was
    // authenticated, only what it recomputes to.
    let sk = test_key(1);
    let bare = vec![
        honest_settlement_receipt(400_000, 10_000),
        honest_settlement_receipt(300_000, 10_000),
    ];
    let receipts: Vec<serde_json::Value> = bare
        .iter()
        .map(|r| serde_json::to_value(countersigned(r, &sk, &peer())).unwrap())
        .collect();
    let max = 1_000_000u64;

    // Stateless recompute (no auth, no store) — takes the BARE receipts.
    let resp = build_app(AppState::default())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/credit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "receipts": bare, "max_defection_gain_micro": max }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let stateless = read_json(resp.into_body()).await;

    // Authenticated durable accrue — takes the COUNTERSIGNED ones, submitted by
    // the issuing party (a party to every clearing, as the route requires).
    let id = key_id(&sk);
    let state = bond_state(&path);
    let resp = build_app(state.clone())
        .oneshot(signed_accrue_request(
            &sk,
            &id,
            &json!({ "receipts": receipts }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let durable = read_json(resp.into_body()).await;
    assert_eq!(durable["reputation_micro"], stateless["reputation_micro"]);

    // Since #2524 the durable side prices against a REGISTERED ceiling, so the
    // bond halves are only comparable once one exists. Register `max` as the
    // ceiling, fully collateralized, and the parity holds again — which is the
    // sharper statement: the registered-ceiling path and the stateless
    // calculator agree on `required_bond` for the same gain and the same
    // events, so moving the gain out of the request changed WHERE the number
    // comes from and not WHAT it is.
    let resp = build_app(state.clone())
        .oneshot(signed_bond_request(
            &sk,
            &id,
            &escrow_json(&sk, max, max, TEST_ROOT),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "lock registers");

    let resp = build_app(state)
        .oneshot(standing_request(&id))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let standing = read_json(resp.into_body()).await;
    assert_eq!(standing["bond"]["bid_ceiling_micro"], max);
    assert_eq!(
        standing["bond"]["required_bond_micro"],
        stateless["required_bond_micro"]
    );
}

/// R2 e2e: the public recompute verifier endpoint. A real signed clearing is
/// produced (proven kernels), POSTed to /v1/clearing/verify, and verifies
/// (signature + recompute). A forged output under a VALID signature is rejected
/// by RECOMPUTE — the moat a signature-only verifier can't provide.
#[tokio::test]
async fn clearing_verify_recomputes_and_catches_forgery_under_valid_signature() {
    use ed25519_dalek::SigningKey;
    use nucleus_receipt::{Receipt, Session};
    use nucleus_recompute::{ClearingReceipt, envelope::to_economic_projection, issue_settlement};

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk_hex = hex::encode(sk.verifying_key().to_bytes());
    let session = Session {
        session_id: "spiffe://test/clearing".into(),
        issuer_kid: "test-kid".into(),
        issued_at_micros: 1_717_000_000_000_000,
        parent_chain: vec![],
    };

    async fn post_clearing(receipt: &Receipt, vk_hex: &str) -> Value {
        let resp = build_app(AppState::default())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/clearing/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(
                            &json!({"receipt": receipt, "verifying_key_hex": vk_hex}),
                        )
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        read_json(resp.into_body()).await
    }

    // Honest signed clearing → verified (signature + recompute).
    let honest = issue_settlement(1_000_000, 9_500);
    let signed = Receipt::sign(session.clone(), vec![to_economic_projection(&honest)], &sk);
    let body = post_clearing(&signed, &vk_hex).await;
    assert_eq!(
        body["verified"], true,
        "honest clearing must verify: {body}"
    );
    assert_eq!(body["verdict"], "verified");

    // Forged output under a VALID signature → rejected by recompute.
    let mut claim = match issue_settlement(1_000_000, 9_500) {
        ClearingReceipt::Settlement(c) => c,
        _ => unreachable!(),
    };
    claim.seller_gross += 1; // the lie
    let signed_forged = Receipt::sign(
        session,
        vec![to_economic_projection(&ClearingReceipt::Settlement(claim))],
        &sk,
    );
    let body = post_clearing(&signed_forged, &vk_hex).await;
    assert_eq!(body["verified"], false, "forged clearing must be rejected");
    assert_eq!(body["verdict"], "mismatch:seller_gross");
}

/// S1 e2e: the public payout verifier endpoint — the one that makes a revenue
/// share trustless. A payee POSTs the payout it was sent and learns whether its
/// own share is what the proven kernels produce, without trusting the operator.
///
/// Both directions are exercised: an honest payout verifies, and a payout whose
/// signature is genuinely valid but whose split has been skimmed is rejected.
/// The second is the case a signature-only verifier cannot catch.
#[tokio::test]
async fn payout_verify_endpoint_verifies_honest_and_rejects_a_skim() {
    use ed25519_dalek::SigningKey;
    use nucleus_econ_kernels::commons::CommonsShare;
    use nucleus_receipt::{Receipt, Session};
    use nucleus_recompute::issue_settlement;
    use nucleus_recompute::payout::{Attribution, envelope::to_payout_projection, issue_payout};

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let vk_hex = hex::encode(sk.verifying_key().to_bytes());
    let session = || Session {
        session_id: "spiffe://test/payout".into(),
        issuer_kid: "test-kid".into(),
        issued_at_micros: 1_717_000_000_000_000,
        parent_chain: vec![],
    };
    let attribution = || Attribution {
        workload_spiffe_id: "spiffe://nucleus.local/runtime/acme".into(),
        assurance: 1,
        offer_hash_hex: "a".repeat(64),
        disclosure_hash_hex: "b".repeat(64),
    };
    let shares = || {
        vec![
            CommonsShare {
                destination: "runtime".into(),
                bps: 3_000,
            },
            CommonsShare {
                destination: "seller".into(),
                bps: 6_500,
            },
            CommonsShare {
                destination: "commons".into(),
                bps: 500,
            },
        ]
    };

    async fn post_payout(receipt: &Receipt, vk_hex: &str) -> Value {
        let resp = build_app(AppState::default())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/payout/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(
                            &json!({"receipt": receipt, "verifying_key_hex": vk_hex}),
                        )
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        read_json(resp.into_body()).await
    }

    // Honest payout → verified.
    let honest = issue_payout(issue_settlement(1_000_000, 10_000), shares(), attribution())
        .expect("well-formed");
    let signed = Receipt::sign(session(), vec![to_payout_projection(&honest)], &sk);
    let body = post_payout(&signed, &vk_hex).await;
    assert_eq!(body["verified"], true, "honest payout must verify: {body}");
    assert_eq!(body["verdict"], "verified");

    // Skimmed split under a VALID signature → rejected by recompute.
    let mut skimmed = issue_payout(issue_settlement(1_000_000, 10_000), shares(), attribution())
        .expect("well-formed");
    skimmed.allocations[0].amount_micro += 1; // to the runtime
    skimmed.allocations[2].amount_micro -= 1; // from the commons
    let signed_skimmed = Receipt::sign(session(), vec![to_payout_projection(&skimmed)], &sk);
    let body = post_payout(&signed_skimmed, &vk_hex).await;
    assert_eq!(body["verified"], false, "a skimmed payout must be rejected");
    assert_eq!(body["verdict"], "mismatch:allocations");

    // A payout over a fabricated clearing fails on the CLEARING, not the split —
    // the pool has to be real before the split can be honest.
    let nucleus_recompute::ClearingReceipt::Settlement(mut claim) =
        issue_settlement(1_000_000, 10_000)
    else {
        unreachable!()
    };
    claim.seller_gross += 500_000;
    let lying = nucleus_recompute::payout::PayoutClaim {
        clearing: nucleus_recompute::ClearingReceipt::Settlement(claim),
        shares: shares(),
        attribution: attribution(),
        allocations: vec![],
    };
    let signed_lying = Receipt::sign(session(), vec![to_payout_projection(&lying)], &sk);
    let body = post_payout(&signed_lying, &vk_hex).await;
    assert_eq!(body["verified"], false);
    assert_eq!(body["verdict"], "mismatch:seller_gross");
}
