//! End-to-end tests that drive the axum app via `tower::ServiceExt::oneshot`
//! — no TCP socket, no real bind. The MockJobRunner runs synchronously
//! so polling typically lands a `Completed` state on the very next call.
//!
//! Requires `--features insecure-dev` (MockJobRunner + the random LocalIssuer
//! via `build_demo_state`). Production builds (default features) refuse the mock
//! runner and the demo issuer (most-paranoid #6); without the feature this file
//! compiles to an empty test binary.
#![cfg(feature = "insecure-dev")]

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use nucleus_control_plane::{
    AgentDriverRef, Destination, InputRef, JobSpec, JobState, MockJobRunner,
};
use nucleus_control_plane_server::{
    AppState, build_app, registry::RunnerRegistry, state::build_demo_state,
};
use nucleus_envelope::{Bundle, TrustAnchor, verify_bundle};
use nucleus_lineage::{InMemorySink, Jwks};
use serde_json::Value;
use tower::ServiceExt;

fn sample_spec() -> JobSpec {
    JobSpec {
        input_ref: InputRef::Inline {
            content: serde_json::json!({"raw": "hello"}),
        },
        task: "summarize".to_string(),
        destination: Destination::InResponse,
        policy_profile: "report-extraction".to_string(),
        agent_driver: AgentDriverRef {
            name: "mock".to_string(),
            version: None,
            config: serde_json::json!({}),
        },
    }
}

fn fresh_state() -> AppState {
    let runners = RunnerRegistry::new().register("mock", Box::new(MockJobRunner));
    let sink = Arc::new(InMemorySink::new());
    build_demo_state(
        runners,
        sink,
        "test.nucleus.local",
        "agents",
        "control-plane",
    )
    .expect("demo state should build")
}

async fn read_json(body: Body) -> Value {
    let bytes = body.collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("response body should be JSON")
}

async fn poll_until_completed(app: axum::Router, job_id: &str, max_attempts: usize) -> Value {
    for attempt in 0..max_attempts {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/jobs/{job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = read_json(resp.into_body()).await;
        let state = body.get("state").and_then(|s| s.as_str()).unwrap_or("");
        if state == "completed" {
            return body;
        }
        if state == "failed" {
            panic!("job failed on attempt {attempt}: {body}");
        }
        // Brief sleep to actually surrender runtime time to the
        // spawned blocking task. `yield_now` alone is not sufficient
        // when the worker is single-threaded and the blocking task
        // is awaiting on a thread-pool result.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("job {job_id} did not reach completed state within {max_attempts} polls");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthz_returns_ok() {
    let app = build_app(fresh_state());
    let resp = app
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_then_poll_then_fetch_bundle() {
    let state = fresh_state();
    let app = build_app(state.clone());

    // 1) Submit.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let submission = read_json(resp.into_body()).await;
    let job_id = submission["job_id"].as_str().unwrap().to_string();
    assert_eq!(location, format!("/v1/jobs/{job_id}"));

    // 2) Poll until Completed.
    let final_state = poll_until_completed(app.clone(), &job_id, 100).await;
    assert_eq!(final_state["state"], "completed");

    // 3) Fetch bundle.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/jobs/{job_id}/bundle"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bundle: Bundle = serde_json::from_value(read_json(resp.into_body()).await).unwrap();
    assert_eq!(bundle.envelope.edges.len(), 5);

    // And it verifies against the server's actual issuer JWKS.
    let jwks: Jwks = serde_json::from_value(state.issuer.publish_jwks()).unwrap();
    let report = verify_bundle(&bundle, &TrustAnchor::from_jwks(jwks))
        .expect("bundle from API must verify against the issuer JWKS");
    assert_eq!(report.edge_count, 5);
}

/// `GET /v1/jobs/{id}/attestation?format=…` — the standard exports, signed by
/// the build platform's own lineage key (the key whose JWKS verifies the
/// bundle), with the produced artifact as a subject.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_job_serves_a_platform_signed_attestation_in_every_format() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

    let state = fresh_state();
    let app = build_app(state.clone());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let job_id = read_json(resp.into_body()).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    poll_until_completed(app.clone(), &job_id, 100).await;

    let get = |uri: String| {
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    };

    // The artifact digest the signed lineage records for this job.
    let bundle: Bundle = serde_json::from_value(
        read_json(get(format!("/v1/jobs/{job_id}/bundle")).await.into_body()).await,
    )
    .unwrap();
    let artifact_digest = bundle
        .envelope
        .edges
        .iter()
        .find(|e| matches!(e.kind, nucleus_lineage::EdgeKind::ArtifactProduced))
        .and_then(|e| e.child.content_hash_hex())
        .expect("the mock runner records its artifact's digest")
        .to_string();

    let jwks = state.issuer.publish_jwks();
    let x = URL_SAFE_NO_PAD
        .decode(jwks["keys"][0]["x"].as_str().unwrap())
        .unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&x.try_into().unwrap()).unwrap();

    for (format, sigstore, predicate) in [
        (
            "in-toto",
            false,
            "https://nucleus.coproduct.io/agent-provenance/v2",
        ),
        ("slsa", false, "https://slsa.dev/provenance/v1"),
        (
            "sigstore",
            true,
            "https://nucleus.coproduct.io/agent-provenance/v2",
        ),
        ("sigstore-slsa", true, "https://slsa.dev/provenance/v1"),
    ] {
        let resp = get(format!("/v1/jobs/{job_id}/attestation?format={format}")).await;
        assert_eq!(resp.status(), StatusCode::OK, "{format}");
        let doc = read_json(resp.into_body()).await;
        let dsse = if sigstore { &doc["dsseEnvelope"] } else { &doc };
        let payload = B64.decode(dsse["payload"].as_str().unwrap()).unwrap();
        let pae = nucleus_envelope::binding::pae_bytes(
            dsse["payloadType"].as_str().unwrap(),
            &[&payload],
        );
        let sig: [u8; 64] = B64
            .decode(dsse["signatures"][0]["sig"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        ed25519_dalek::Verifier::verify(&vk, &pae, &ed25519_dalek::Signature::from_bytes(&sig))
            .unwrap_or_else(|e| panic!("{format}: platform signature must verify: {e}"));
        let stmt: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(stmt["predicateType"], predicate, "{format}");
        let digests: Vec<&str> = stmt["subject"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["digest"]["sha256"].as_str().unwrap())
            .collect();
        assert!(
            digests.contains(&artifact_digest.as_str()),
            "{format}: artifact {artifact_digest} must be a subject: {digests:?}"
        );
    }

    // An unknown or missing format is a 400, never a default.
    for uri in [
        format!("/v1/jobs/{job_id}/attestation?format=c2pa"),
        format!("/v1/jobs/{job_id}/attestation"),
    ] {
        assert_eq!(
            get(uri.clone()).await.status(),
            StatusCode::BAD_REQUEST,
            "{uri}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_driver_returns_422() {
    let app = build_app(fresh_state());
    let mut spec = sample_spec();
    spec.agent_driver.name = "does-not-exist".to_string();
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&spec).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["error"], "unknown_driver");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_job_returns_404() {
    let app = build_app(fresh_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/jobs/job-nonexistent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_on_in_progress_job_returns_409() {
    // We can't reliably observe a "running" state because the mock is
    // synchronous, but we CAN poke directly at the registry to install
    // a queued/running state and check the route response.
    let state = fresh_state();
    let id = state
        .jobs
        .insert(JobState::Queued {
            submitted_at: chrono::Utc::now(),
            // Planted directly, read back through an auth-disabled app: the
            // reader is the sentinel principal, which owns only sentinel-owned
            // jobs (ADR 0001) — exactly what an auth-disabled submission records.
            owner: nucleus_control_plane_server::auth::UNAUTHENTICATED_SUB.to_string(),
        })
        .unwrap();
    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/jobs/{id}/bundle"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = read_json(resp.into_body()).await;
    assert_eq!(body["error"], "conflict");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idempotency_key_collapses_duplicate_submissions() {
    let state = fresh_state();
    let app = build_app(state);
    let payload = serde_json::to_vec(&sample_spec()).unwrap();

    // First submission — 202.
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "client-key-42")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let body1 = read_json(resp1.into_body()).await;
    let first_id = body1["job_id"].as_str().unwrap().to_string();

    // Second submission, same key + body — 200, same job_id.
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "client-key-42")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = read_json(resp2.into_body()).await;
    assert_eq!(body2["job_id"], first_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_streams_lifecycle_to_completion() {
    use futures_util::StreamExt;

    let state = fresh_state();
    let app = build_app(state);

    // Submit a job and grab its id.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let job_id = read_json(resp.into_body()).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Connect to the SSE stream.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/jobs/{job_id}/events/stream"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );

    // Drain the stream, parsing event lines until we see a `closing` event
    // or we exceed a soft cap. We expect at minimum a final
    // state=completed and then a closing event.
    let mut body_stream = resp.into_body().into_data_stream();
    let mut buf = Vec::new();
    let mut saw_completed = false;
    let mut saw_closing = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let chunk =
            tokio::time::timeout(std::time::Duration::from_millis(200), body_stream.next()).await;
        let next = match chunk {
            Ok(Some(Ok(bytes))) => bytes,
            Ok(Some(Err(e))) => panic!("body error: {e}"),
            Ok(None) => break,
            Err(_) => continue, // timeout — wait for more
        };
        buf.extend_from_slice(&next);
        let s = String::from_utf8_lossy(&buf).into_owned();
        if s.contains("\"state\":\"completed\"") {
            saw_completed = true;
        }
        if s.contains("event: closing") {
            saw_closing = true;
            break;
        }
    }
    assert!(
        saw_completed,
        "expected a completed state_changed event; got:\n{}",
        String::from_utf8_lossy(&buf)
    );
    assert!(
        saw_closing,
        "expected a closing event; got:\n{}",
        String::from_utf8_lossy(&buf)
    );
}

#[tokio::test]
async fn sse_delivers_terminal_event_when_body_poll_is_delayed() {
    use nucleus_control_plane_server::events::JobEvent;

    let state = fresh_state();
    let owner = nucleus_control_plane_server::auth::UNAUTHENTICATED_SUB.to_string();
    let queued = JobState::Queued {
        submitted_at: chrono::Utc::now(),
        owner: owner.clone(),
    };
    let id = state.jobs.insert(queued.clone()).unwrap();
    state
        .events
        .publish(&id, JobEvent::StateChanged { state: queued });
    let resp = build_app(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/v1/jobs/{id}/events/stream"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let failed = JobState::Failed {
        started_at: None,
        failed_at: chrono::Utc::now(),
        reason: "job interrupted".into(),
        owner,
    };
    state.jobs.update(&id, failed.clone()).unwrap();
    state
        .events
        .publish(&id, JobEvent::StateChanged { state: failed });
    state.events.publish(
        &id,
        JobEvent::Closing {
            reason: "terminal_state",
        },
    );
    state.events.close(&id);

    let body = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        resp.into_body().collect(),
    )
    .await
    .unwrap()
    .unwrap()
    .to_bytes();
    let stream = std::str::from_utf8(&body).unwrap();
    let (_, after_failure) = stream.split_once("\"state\":\"failed\"").expect(stream);
    assert!(after_failure.contains("event: closing"), "{stream}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_for_unknown_job_returns_404() {
    let app = build_app(fresh_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/jobs/job-nonexistent/events/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_late_subscriber_to_completed_job_gets_catchup_and_closes() {
    use futures_util::StreamExt;
    use nucleus_control_plane::JobOutcome;

    // Hand-craft a registry state where the job is already completed,
    // then subscribe to SSE — the handler must emit the terminal state
    // + a closing event and end the stream without hanging.
    let state = fresh_state();
    let sink = nucleus_lineage::InMemorySink::new();
    let issuer = nucleus_lineage::LocalIssuer::random().unwrap();
    let jwks: Jwks = serde_json::from_value(issuer.publish_jwks()).unwrap();

    // Build a real completed bundle so the state shape is honest.
    let bundle = nucleus_control_plane::execute_job(
        &sample_spec(),
        &nucleus_lineage::CallSpiffeId::pod("late.nucleus.local", "agents", "sub").unwrap(),
        &MockJobRunner,
        &sink,
        &issuer,
        jwks,
        Vec::new(),
        None,
        None,
    )
    .unwrap();

    let now = chrono::Utc::now();
    let id = state
        .jobs
        .insert(JobState::Completed {
            started_at: now,
            completed_at: now,
            outcome: Box::new(JobOutcome {
                bundle,
                delivered: true,
            }),
            // Planted directly, read back through an auth-disabled app: the
            // reader is the sentinel principal, which owns only sentinel-owned
            // jobs (ADR 0001) — exactly what an auth-disabled submission records.
            owner: nucleus_control_plane_server::auth::UNAUTHENTICATED_SUB.to_string(),
        })
        .unwrap();

    let app = build_app(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/jobs/{id}/events/stream"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body_stream = resp.into_body().into_data_stream();
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(100), body_stream.next()).await
        {
            Ok(Some(Ok(bytes))) => buf.extend_from_slice(&bytes),
            Ok(_) => break, // stream ended
            Err(_) => continue,
        }
    }
    let s = String::from_utf8_lossy(&buf);
    assert!(
        s.contains("\"state\":\"completed\"") && s.contains("event: closing"),
        "late subscriber must get terminal state + closing; got:\n{s}"
    );
}

/// CRIT-1 regression. Concurrent jobs MUST produce independently
/// verifiable bundles. Earlier code shared one SPIFFE pod URI across
/// every job, which made `extract_session_subgraph` (URI-prefix filter
/// on a shared sink) sweep up every concurrent job's edges. The
/// resulting bundles failed chain verification because `prev_hash`
/// values were signed against per-job emission order, not the
/// interleaved global order.
///
/// Fix: `AppState::new_session_pod` mints a per-session unique SA
/// segment (`<sa>-<uuid>`). This test runs N jobs in parallel and
/// asserts every bundle verifies, plus that no two bundles share
/// any edges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_jobs_produce_independently_verifying_bundles() {
    use std::collections::HashSet;

    let state = fresh_state();
    let app = build_app(state.clone());
    let jwks: Jwks = serde_json::from_value(state.issuer.publish_jwks()).unwrap();

    const N: usize = 8;
    let mut handles = Vec::with_capacity(N);
    for i in 0..N {
        let app = app.clone();
        let spec = JobSpec {
            input_ref: InputRef::Inline {
                content: serde_json::json!({"i": i}),
            },
            task: format!("task-{i}"),
            ..sample_spec()
        };
        handles.push(tokio::spawn(async move {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/jobs")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_vec(&spec).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::ACCEPTED);
            let body = read_json(resp.into_body()).await;
            body["job_id"].as_str().unwrap().to_string()
        }));
    }
    let job_ids: Vec<String> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .map(|j| j.unwrap())
        .collect();

    // Wait for all jobs to complete, then fetch every bundle.
    for id in &job_ids {
        let _ = poll_until_completed(app.clone(), id, 200).await;
    }

    let mut bundles = Vec::with_capacity(N);
    for id in &job_ids {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/v1/jobs/{id}/bundle"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "bundle fetch for {id}");
        let bundle: Bundle = serde_json::from_value(read_json(resp.into_body()).await).unwrap();
        bundles.push(bundle);
    }

    // Every bundle independently verifies against the shared trust JWKS.
    let trusted = TrustAnchor::from_jwks(jwks);
    for (i, bundle) in bundles.iter().enumerate() {
        verify_bundle(bundle, &trusted)
            .unwrap_or_else(|e| panic!("bundle {i} for job {} failed verify: {e}", job_ids[i]));
        assert_eq!(bundle.envelope.edges.len(), 5);
    }

    // No two bundles share any edge child. (If session roots were
    // shared, every bundle would contain every other bundle's edges.)
    let mut all_children: HashSet<String> = HashSet::new();
    for bundle in &bundles {
        for edge in &bundle.envelope.edges {
            assert!(
                all_children.insert(edge.child.to_string()),
                "edge child {} appeared in more than one bundle — sessions are leaking",
                edge.child
            );
        }
    }
}

/// v2.2 regression: every bundle the control-plane server produces
/// must carry a PayloadBinding signed by the same key that signs edges.
/// Pinning here ensures a future refactor that drops `Some(issuer)` from
/// `execute_job` in routes.rs is caught.
///
/// Beefed up per audit HIGH-1/HIGH-2: pin the kid identity (so a
/// future side-channel binding key gets caught) AND demonstrate that
/// payload tampering breaks verification through the API surface
/// (the v1→v2.2 gap-closure claim, demonstrated end-to-end, not just
/// at the library boundary).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_bundles_carry_payload_binding() {
    let state = fresh_state();
    let app = build_app(state.clone());
    let jwks: Jwks = serde_json::from_value(state.issuer.publish_jwks()).unwrap();
    let issuer_kid = nucleus_lineage::EdgeSigner::kid(state.issuer.as_ref()).to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let job_id = read_json(resp.into_body()).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = poll_until_completed(app.clone(), &job_id, 100).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/jobs/{job_id}/bundle"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bundle: Bundle = serde_json::from_value(read_json(resp.into_body()).await).unwrap();

    let binding = bundle
        .binding
        .as_ref()
        .expect("server bundles MUST carry a v2.2 PayloadBinding");

    // HIGH-1: the binding's keyid MUST equal the edge issuer's kid,
    // so JWKS lookup at the verifier resolves to the same key.
    // Without this, a future refactor introducing a side-channel
    // binding key (and forgetting to embed its JWK) would still pass
    // the require_payload_binding test as long as the OOB jwks
    // contained the side-channel key.
    assert_eq!(
        binding.keyid, issuer_kid,
        "binding.keyid must match the edge issuer's kid"
    );

    // HIGH-1: if a Merkle anchor is present, the binding's
    // merkle_root_hex must equal the anchor's sth.root_hash_hex
    // byte-for-byte. Pins the v2.2+v2 combined path.
    if let Some(anchor) = &bundle.envelope.merkle_anchor {
        assert_eq!(
            binding.merkle_root_hex.as_deref(),
            Some(anchor.sth.root_hash_hex.as_str()),
            "binding merkle_root_hex must equal envelope.merkle_anchor.sth.root_hash_hex"
        );
    }

    let trust = TrustAnchor::from_jwks(jwks.clone()).require_payload_binding();
    let report = verify_bundle(&bundle, &trust)
        .expect("server bundle must verify with require_payload_binding");
    assert!(report.payload_binding_verified);

    // HIGH-2: demonstrate the v1→v2.2 gap closure end-to-end.
    // Mutate the payload and re-verify with require_payload_binding;
    // verification MUST fail. This was the documented v1 limitation
    // that v2.2 closes.
    let mut tampered = bundle.clone();
    tampered.payload = serde_json::json!({"task": "TAMPERED"});
    let err = verify_bundle(&tampered, &trust)
        .expect_err("payload tamper must fail when require_payload_binding is set");
    assert!(
        matches!(
            err,
            nucleus_envelope::VerifyBundleError::BadPayloadBinding { .. }
        ),
        "expected BadPayloadBinding, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_inputref_url_at_api_boundary() {
    let app = build_app(fresh_state());
    let mut spec = sample_spec();
    spec.input_ref = InputRef::Url {
        url: "https://example.com/data".to_string(),
    };
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&spec).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = read_json(resp.into_body()).await;
    assert!(
        body["message"].as_str().unwrap().contains("SSRF"),
        "expected SSRF-flagged rejection, got: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_inputref_localpath_at_api_boundary() {
    let app = build_app(fresh_state());
    let mut spec = sample_spec();
    spec.input_ref = InputRef::LocalPath {
        path: std::path::PathBuf::from("/etc/passwd"),
    };
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&spec).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idempotency_key_with_different_body_creates_new_job() {
    let state = fresh_state();
    let app = build_app(state);

    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "same-key")
                .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let id1 = read_json(resp1.into_body()).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut different = sample_spec();
    different.task = "different task".to_string();
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "same-key")
                .body(Body::from(serde_json::to_vec(&different).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::ACCEPTED,
        "different body must NOT reuse the prior job"
    );
    let id2 = read_json(resp2.into_body()).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(id1, id2);
}

// ─────────────────────────────────────────────────────────────────
// SPIFFE auth (#79)
// ─────────────────────────────────────────────────────────────────

mod spiffe_auth {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
    use ed25519_dalek::{SECRET_KEY_LENGTH, Signer as _, SigningKey};
    use nucleus_control_plane_server::SpiffeAuthConfig;
    use nucleus_oidc_core::{Jwk, Jwks as OidcJwks};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) struct Signer {
        signing_key: SigningKey,
        kid: String,
    }

    impl Signer {
        pub(super) fn new() -> Self {
            Self {
                signing_key: SigningKey::from_bytes(&[31u8; SECRET_KEY_LENGTH]),
                kid: "test-kid".to_string(),
            }
        }
        pub(super) fn jwks(&self) -> OidcJwks {
            let vk = self.signing_key.verifying_key();
            OidcJwks {
                keys: vec![Jwk {
                    kty: "OKP".to_string(),
                    kid: self.kid.clone(),
                    alg: Some("EdDSA".to_string()),
                    use_: Some("sig".to_string()),
                    crv: Some("Ed25519".to_string()),
                    x: Some(B64URL.encode(vk.to_bytes())),
                    y: None,
                    n: None,
                    e: None,
                }],
            }
        }
        pub(super) fn mint(&self, sub: &str, aud: &str) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let header_json = format!(r#"{{"alg":"EdDSA","kid":"{}"}}"#, self.kid);
            let payload = serde_json::json!({"sub": sub, "aud": aud, "exp": now + 600, "iat": now});
            let h = B64URL.encode(header_json.as_bytes());
            let p = B64URL.encode(payload.to_string().as_bytes());
            let signed_input = format!("{h}.{p}");
            let sig = self.signing_key.sign(signed_input.as_bytes());
            format!("{h}.{p}.{}", B64URL.encode(sig.to_bytes()))
        }
    }

    fn auth_enabled_state(signer: &Signer) -> AppState {
        let rr = RunnerRegistry::new().register("mock", Box::new(MockJobRunner));
        let sink: Arc<dyn nucleus_lineage::LineageSink> = Arc::new(InMemorySink::new());
        let mut s = build_demo_state(rr, sink, "test.nucleus.local", "agents", "subject")
            .expect("build_demo_state");
        s.spiffe_auth = Some(Arc::new(SpiffeAuthConfig::new(
            signer.jwks(),
            "https://control.test/api",
            "spiffe://test.nucleus.local/ns/agents/sa/",
        )));
        s
    }

    #[tokio::test]
    async fn submit_without_token_returns_401_when_auth_enabled() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn submit_with_malformed_bearer_returns_401() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer not.a.jwt")
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn submit_with_wrong_audience_returns_403() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let token = signer.mint(
            "spiffe://test.nucleus.local/ns/agents/sa/coder",
            "https://OTHER.test/api",
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn submit_with_wrong_subject_prefix_returns_403() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let token = signer.mint(
            "spiffe://test.nucleus.local/ns/OTHER/sa/coder",
            "https://control.test/api",
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn submit_with_valid_jwt_svid_returns_202() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let token = signer.mint(
            "spiffe://test.nucleus.local/ns/agents/sa/coder",
            "https://control.test/api",
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    /// #2433 acceptance: the owner recorded on a submitted job is the
    /// already-verified SPIFFE subject `RequireSpiffeAuth` extracted from
    /// the caller's JWT-SVID — not something the caller supplies itself,
    /// and not silently blank.
    #[tokio::test]
    async fn submitted_job_records_the_verified_caller_as_owner() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let sub = "spiffe://test.nucleus.local/ns/agents/sa/coder";
        let token = signer.mint(sub, "https://control.test/api");
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = build_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = read_json(resp.into_body()).await;
        assert_eq!(body["state"]["owner"], sub);
    }

    #[tokio::test]
    async fn healthz_works_even_with_auth_enabled() {
        let signer = Signer::new();
        let state = auth_enabled_state(&signer);
        let resp = build_app(state)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

/// Ownership scoping (#2441, ADR 0001): a job is visible and controllable
/// ONLY to the principal that submitted it, and a different principal is
/// answered exactly as if the job did not exist.
mod ownership {
    use super::*;
    use nucleus_control_plane_server::SpiffeAuthConfig;

    const AUD: &str = "https://control.test/api";
    const CODER: &str = "spiffe://test.nucleus.local/ns/agents/sa/coder";
    const REVIEWER: &str = "spiffe://test.nucleus.local/ns/agents/sa/reviewer";

    fn auth_state(signer: &super::spiffe_auth::Signer) -> AppState {
        let rr = RunnerRegistry::new().register("mock", Box::new(MockJobRunner));
        let sink: Arc<dyn nucleus_lineage::LineageSink> = Arc::new(InMemorySink::new());
        let mut s = build_demo_state(rr, sink, "test.nucleus.local", "agents", "subject")
            .expect("build_demo_state");
        s.spiffe_auth = Some(Arc::new(SpiffeAuthConfig::new(
            signer.jwks(),
            AUD,
            "spiffe://test.nucleus.local/ns/agents/sa/",
        )));
        s
    }

    async fn submit_as(app: axum::Router, token: &str, idem: Option<&str>) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/v1/jobs")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(k) = idem {
            b = b.header("idempotency-key", k);
        }
        let req = b
            .body(Body::from(serde_json::to_vec(&sample_spec()).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        (status, read_json(resp.into_body()).await)
    }

    async fn status_as(app: axum::Router, token: &str, method: Method, uri: &str) -> StatusCode {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_job_is_not_found_for_any_principal_but_its_owner() {
        let signer = super::spiffe_auth::Signer::new();
        let app = build_app(auth_state(&signer));
        let coder = signer.mint(CODER, AUD);
        let reviewer = signer.mint(REVIEWER, AUD);

        let (status, body) = submit_as(app.clone(), &coder, None).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = body["job_id"].as_str().expect("job_id").to_string();
        assert_eq!(body["state"]["owner"], CODER);

        // The owner sees it on every job-scoped route …
        assert_eq!(
            status_as(app.clone(), &coder, Method::GET, &format!("/v1/jobs/{id}")).await,
            StatusCode::OK
        );
        // … and a different, fully authenticated principal in the same trust
        // domain is told it does not exist — on every job route, including
        // the mutating one and the bundle (the thing the caller paid for).
        for (method, path) in [
            (Method::GET, format!("/v1/jobs/{id}")),
            (Method::GET, format!("/v1/jobs/{id}/bundle")),
            (
                Method::GET,
                format!("/v1/jobs/{id}/attestation?format=in-toto"),
            ),
            (Method::GET, format!("/v1/jobs/{id}/events/stream")),
            (Method::POST, format!("/v1/jobs/{id}/cancel")),
        ] {
            assert_eq!(
                status_as(app.clone(), &reviewer, method.clone(), &path).await,
                StatusCode::NOT_FOUND,
                "{method} {path} must be not-found for a non-owner"
            );
        }
        // Non-vacuity: the reviewer's token is good — it can submit its own job.
        let (status, _) = submit_as(app.clone(), &reviewer, None).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        // And the non-owner's cancel attempt changed nothing: the owner still
        // sees the job in a non-cancelled state.
        let req = Request::builder()
            .uri(format!("/v1/jobs/{id}"))
            .header(header::AUTHORIZATION, format!("Bearer {coder}"))
            .body(Body::empty())
            .unwrap();
        let body = read_json(app.oneshot(req).await.unwrap().into_body()).await;
        assert_ne!(body["state"]["reason"], "cancelled by client request");
    }

    #[tokio::test]
    async fn idempotency_keys_are_scoped_to_the_principal() {
        let signer = super::spiffe_auth::Signer::new();
        let app = build_app(auth_state(&signer));
        let coder = signer.mint(CODER, AUD);
        let reviewer = signer.mint(REVIEWER, AUD);

        let (_, a1) = submit_as(app.clone(), &coder, Some("shared-key")).await;
        let (_, a2) = submit_as(app.clone(), &coder, Some("shared-key")).await;
        let (_, b1) = submit_as(app.clone(), &reviewer, Some("shared-key")).await;
        assert_eq!(
            a1["job_id"], a2["job_id"],
            "same principal, same key: replay"
        );
        assert_ne!(
            a1["job_id"], b1["job_id"],
            "a different principal with the same key must NOT be handed the first job's id"
        );
        assert_eq!(b1["state"]["owner"], REVIEWER);
    }

    /// The gRPC surface (#2442): the interceptor-verified principal is the
    /// owner of record, `Get` is not-found for anyone else, and a call with
    /// no verified principal at all is refused rather than admitted.
    mod grpc {
        use super::*;
        use nucleus_control_plane_server::auth::{principal_from_grpc, verify_jwt_svid};
        use nucleus_control_plane_server::grpc::GrpcJobService;
        use nucleus_proto::control_plane::{
            AgentDriverRef as PbDriver, InlineInput, JobIdMessage, JobSubmission,
            job_service_server::JobService,
        };

        fn submission() -> JobSubmission {
            JobSubmission {
                task: "summarize".into(),
                policy_profile: "report-extraction".into(),
                destination_in_response: true,
                agent_driver: Some(PbDriver {
                    name: "mock".into(),
                    version: String::new(),
                    config_json: String::new(),
                }),
                inline_input: Some(InlineInput {
                    content_json: r#"{"raw":"hello"}"#.into(),
                }),
            }
        }

        #[tokio::test]
        async fn get_is_not_found_for_a_non_owner_and_refused_without_a_principal() {
            let signer = super::super::spiffe_auth::Signer::new();
            let state = auth_state(&signer);
            let cfg = state.spiffe_auth.clone().expect("auth enabled");
            let coder = verify_jwt_svid(&signer.mint(CODER, AUD), &cfg).unwrap();
            let reviewer = verify_jwt_svid(&signer.mint(REVIEWER, AUD), &cfg).unwrap();
            let svc = GrpcJobService::new(state);

            let mut submit = tonic::Request::new(submission());
            submit.extensions_mut().insert(coder.clone());
            let id = svc.submit(submit).await.unwrap().into_inner().job_id;

            let mut as_reviewer = tonic::Request::new(JobIdMessage { job_id: id.clone() });
            as_reviewer.extensions_mut().insert(reviewer);
            assert_eq!(
                svc.get(as_reviewer).await.unwrap_err().code(),
                tonic::Code::NotFound,
                "another principal's job is NOT FOUND, never PERMISSION_DENIED"
            );

            let mut as_coder = tonic::Request::new(JobIdMessage { job_id: id.clone() });
            as_coder.extensions_mut().insert(coder);
            assert_eq!(svc.get(as_coder).await.unwrap().into_inner().job_id, id);

            // Mounted without the interceptor (no principal on the call): refused.
            let bare = tonic::Request::new(JobIdMessage { job_id: id });
            assert_eq!(
                svc.get(bare).await.unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
            let bare_submit = tonic::Request::new(submission());
            assert_eq!(
                svc.submit(bare_submit).await.unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
        }

        #[test]
        fn the_interceptor_verifies_the_same_bearer_token_rest_does() {
            let signer = super::super::spiffe_auth::Signer::new();
            let state = auth_state(&signer);
            let cfg = state.spiffe_auth.clone().expect("auth enabled");

            let none = tonic::Request::new(());
            assert_eq!(
                principal_from_grpc(&none, Some(&cfg)).unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
            let mut basic = tonic::Request::new(());
            basic
                .metadata_mut()
                .insert("authorization", "Basic abc".parse().unwrap());
            assert_eq!(
                principal_from_grpc(&basic, Some(&cfg)).unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
            let mut wrong_aud = tonic::Request::new(());
            let bad = format!("Bearer {}", signer.mint(CODER, "https://other/api"));
            wrong_aud
                .metadata_mut()
                .insert("authorization", bad.parse().unwrap());
            assert_eq!(
                principal_from_grpc(&wrong_aud, Some(&cfg))
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            let mut good = tonic::Request::new(());
            let ok = format!("Bearer {}", signer.mint(CODER, AUD));
            good.metadata_mut()
                .insert("authorization", ok.parse().unwrap());
            let p = principal_from_grpc(&good, Some(&cfg)).unwrap();
            assert_eq!(p.sub(), CODER);
            assert!(p.authenticated());
            assert_eq!(p.trust_domain().as_deref(), Some("test.nucleus.local"));
            assert!(p.owns(CODER) && !p.owns(REVIEWER));

            // Auth disabled (insecure-dev only): the sentinel, which owns only
            // sentinel-owned jobs — stated, not accidental.
            let sentinel = principal_from_grpc(&none, None).unwrap();
            assert!(!sentinel.authenticated());
            assert!(sentinel.owns("<unauthenticated>") && !sentinel.owns(CODER));
            assert_eq!(sentinel.trust_domain(), None);
        }
    }
}
