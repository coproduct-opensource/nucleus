//! Tests for `approval`. Every `VerifiedApproval` here is minted through one
//! of the two real verifiers, from a request or bundle signed for real: there
//! is no test-only constructor, so a test cannot pass by skipping the check it
//! exists to exercise.

use super::*;
use axum::http::HeaderValue;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};

const SKEW: Duration = Duration::from_secs(30);

fn fresh_key() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).unwrap();
    bytes
}

// Reuse a value explicitly only when the test compares the same request.
fn fresh_nonce() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn approver() -> SigningKey {
    SigningKey::from_bytes(&fresh_key())
}

fn verifier_for(key: &SigningKey) -> auth::ApprovalVerifier {
    auth::ApprovalVerifier::from_hex_list(&hex::encode(key.verifying_key().to_bytes()), SKEW, None)
        .unwrap()
}

fn approve_body(operation: &str, count: usize, expires: Option<u64>, nonce: &str) -> Vec<u8> {
    let mut v = serde_json::json!({"operation": operation, "count": count, "nonce": nonce});
    if let Some(exp) = expires {
        v["expires_at_unix"] = serde_json::json!(exp);
    }
    serde_json::to_vec(&v).unwrap()
}

/// Headers carrying `sign("{ts}.{actor}.{body}")` — the framing the node's
/// signed proxy uses when drand is off.
fn signed_headers(sign: impl Fn(&[u8]) -> String, body: &[u8]) -> HeaderMap {
    let ts = now_unix().to_string();
    let mut message = format!("{ts}.approver.").into_bytes();
    message.extend_from_slice(body);
    let mut headers = HeaderMap::new();
    headers.insert("x-nucleus-timestamp", HeaderValue::from_str(&ts).unwrap());
    headers.insert("x-nucleus-actor", HeaderValue::from_static("approver"));
    headers.insert(
        "x-nucleus-signature",
        HeaderValue::from_str(&sign(&message)).unwrap(),
    );
    headers
}

fn ed25519_headers(key: &SigningKey, body: &[u8]) -> HeaderMap {
    signed_headers(|m| hex::encode(key.sign(m).to_bytes()), body)
}

fn mint_with(
    headers: &HeaderMap,
    body: &[u8],
    key: &SigningKey,
    nonces: &ApprovalNonceCache,
) -> Result<VerifiedApproval, ApiError> {
    let verifier = verifier_for(key);
    VerifiedApproval::verify_request(headers, body, ApprovalKeys(&verifier), nonces, now_unix())
}

fn mint(key: &SigningKey, body: &[u8]) -> Result<VerifiedApproval, ApiError> {
    mint_with(
        &ed25519_headers(key, body),
        body,
        key,
        &ApprovalNonceCache::default(),
    )
}

#[test]
fn test_rate_limiter_allows_burst() {
    let limiter = ApprovalRateLimiter::new(5, 1);
    // Should allow burst of 5
    for i in 0..5 {
        assert!(limiter.try_acquire(), "request {} should be allowed", i);
    }
    // 6th should be rejected
    assert!(!limiter.try_acquire(), "request 6 should be rate limited");
}

#[test]
fn test_rate_limiter_default_config() {
    let limiter = ApprovalRateLimiter::default();
    // Default is 20 burst, 10/sec refill
    for i in 0..20 {
        assert!(limiter.try_acquire(), "request {} should be allowed", i);
    }
    assert!(!limiter.try_acquire(), "request 21 should be rate limited");
}

#[test]
fn test_nonce_cache_rejects_replay() {
    let cache = ApprovalNonceCache::default();
    let now = 1000;
    let expiry = 2000;

    // First use should succeed
    let nonce = fresh_nonce();
    assert!(cache.check_and_insert(&nonce, expiry, now));
    // Replay should fail
    assert!(!cache.check_and_insert(&nonce, expiry, now));
    // Different nonce should succeed
    assert!(cache.check_and_insert(&fresh_nonce(), expiry, now));
}

#[test]
fn test_nonce_cache_expires_old_entries() {
    let cache = ApprovalNonceCache::default();
    let now = 1000;
    let expiry = 1500;

    let nonce = fresh_nonce();
    assert!(cache.check_and_insert(&nonce, expiry, now));

    // Time passes, entry expires
    let later = 2000;
    // Old nonce was cleaned up, so this should succeed
    assert!(cache.check_and_insert(&nonce, 3000, later));
}

#[test]
fn test_approval_registry_consume() {
    let registry = ApprovalRegistry::default();

    // Approve 2 uses, signed for real.
    let body = approve_body("read /etc/passwd", 2, None, &fresh_nonce());
    registry.approve(mint(&approver(), &body).unwrap());

    // Should consume successfully twice
    assert!(registry.consume("read /etc/passwd"));
    assert!(registry.consume("read /etc/passwd"));
    // Third should fail
    assert!(!registry.consume("read /etc/passwd"));
}

// ── Approval Bundle Tests ──────────────────────────────────────────

/// A pod spec the proxy parses, distinct per `name`. A bundle is bound to a
/// spec's canonical hash, so a test spec has to be a spec (#3395).
fn pod_spec(name: &str) -> String {
    format!(
        "apiVersion: nucleus/v1\nkind: Pod\nmetadata:\n  name: {name}\nspec:\n  work_dir: .\n  \
         policy:\n    type: profile\n    name: codegen\n"
    )
}

/// The hash a bundle for `spec_contents` carries: the canonical v3 manifest hash.
fn manifest_hash_of(spec_contents: &str) -> ManifestHash {
    let spec: PodSpec = nucleus_yaml::from_str(spec_contents).unwrap();
    spec.manifest_hash().unwrap()
}

fn make_test_key() -> (Vec<u8>, nucleus_identity::did::JsonWebKey) {
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let key_pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let pub_bytes = key_pair.public_key().as_ref();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    let jwk = nucleus_identity::did::JsonWebKey::ec_p256(&x, &y);
    (pkcs8.as_ref().to_vec(), jwk)
}

#[test]
fn test_approval_bundle_populates_registry() {
    let (pkcs8, jwk) = make_test_key();
    let spec = "apiVersion: nucleus/v1\nkind: Pod\nspec:\n  policy: { type: profile, name: default }\n  work_dir: .";
    let manifest_hash = manifest_hash_of(spec).into_string();

    let jws =
        nucleus_identity::approval_bundle::ApprovalBundleBuilder::new("spiffe://test/human/alice")
            .approve_operation("write_files")
            .approve_operation("run_bash")
            .manifest_hash(&manifest_hash)
            .ttl_seconds(3600)
            .build(&pkcs8)
            .unwrap();

    let registry = ApprovalRegistry::default();
    let result = verify_and_load_approval_bundle(&jws, spec, &registry, std::slice::from_ref(&jwk));

    assert!(result.is_ok(), "verify_and_load failed: {:?}", result);
    assert!(
        registry.consume("write_files"),
        "write_files should be approved"
    );
    assert!(registry.consume("run_bash"), "run_bash should be approved");
    assert!(
        !registry.consume("web_fetch"),
        "web_fetch should NOT be approved"
    );
}

#[test]
fn test_approval_bundle_wrong_manifest() {
    let (pkcs8, jwk) = make_test_key();
    let manifest_hash = manifest_hash_of(&pod_spec("different-manifest")).into_string();

    let jws =
        nucleus_identity::approval_bundle::ApprovalBundleBuilder::new("spiffe://test/human/bob")
            .approve_operation("read_files")
            .manifest_hash(&manifest_hash)
            .ttl_seconds(3600)
            .build(&pkcs8)
            .unwrap();

    let registry = ApprovalRegistry::default();
    let result = verify_and_load_approval_bundle(
        &jws,
        &pod_spec("actual-manifest"),
        &registry,
        std::slice::from_ref(&jwk),
    );
    assert!(result.is_err(), "should fail with manifest hash mismatch");
}

#[test]
fn test_approval_bundle_max_uses() {
    let (pkcs8, jwk) = make_test_key();
    let spec = &pod_spec("limited-use");
    let manifest_hash = manifest_hash_of(spec).into_string();

    let jws =
        nucleus_identity::approval_bundle::ApprovalBundleBuilder::new("spiffe://test/human/carol")
            .approve_operation("write_files")
            .manifest_hash(&manifest_hash)
            .max_uses(2)
            .ttl_seconds(3600)
            .build(&pkcs8)
            .unwrap();

    let registry = ApprovalRegistry::default();
    verify_and_load_approval_bundle(&jws, spec, &registry, std::slice::from_ref(&jwk)).unwrap();

    // Should only allow 2 uses
    assert!(registry.consume("write_files"));
    assert!(registry.consume("write_files"));
    assert!(
        !registry.consume("write_files"),
        "third use should be denied"
    );
}

#[test]
fn test_approval_bundle_invalid_jws() {
    let (_pkcs8, jwk) = make_test_key();
    let registry = ApprovalRegistry::default();
    // A trusted key IS configured, so this exercises the invalid-JWS rejection
    // (not the fail-closed-empty path).
    let result = verify_and_load_approval_bundle(
        "not.a.valid.jws",
        &pod_spec("invalid-jws"),
        &registry,
        std::slice::from_ref(&jwk),
    );
    assert!(result.is_err());
}

/// SECURITY (approval-gate bypass): the approval bundle must be verified against a
/// PINNED trusted approver key, never the key embedded in the JWS header. Old code
/// passed `&header.jwk` (attacker-controlled) as the expected key → any
/// self-signed bundle verified → the human-approval gate was bypassable. RED on
/// that code; GREEN now (pinned-key + fail-closed).
#[test]
fn approval_bundle_requires_pinned_trusted_key_not_header_self_trust() {
    use nucleus_identity::approval_bundle::ApprovalBundleBuilder;

    let spec = &pod_spec("self-trust");
    let manifest_hash = manifest_hash_of(spec).into_string();

    // Attacker signs a bundle approving a dangerous op with THEIR OWN key.
    let (attacker_key, attacker_jwk) = make_test_key();
    let jws = ApprovalBundleBuilder::new("spiffe://attacker/evil")
        .approve_operation("run_bash")
        .manifest_hash(&manifest_hash)
        .ttl_seconds(3600)
        .build(&attacker_key)
        .unwrap();

    // (1) Fail-closed: no trusted approver key configured ⇒ refuse.
    let approvals = ApprovalRegistry::default();
    let err = verify_and_load_approval_bundle(&jws, spec, &approvals, &[]).unwrap_err();
    assert!(
        format!("{err}").contains("no trusted approver keys"),
        "empty trusted set must refuse fail-closed, got: {err}"
    );

    // (2) THE FIX: attacker's self-signed bundle REJECTED when the pinned trusted
    // approver is a DIFFERENT (legit) key. Old self-trust code ACCEPTED it.
    let (_legit_key, legit_jwk) = make_test_key();
    let approvals = ApprovalRegistry::default();
    assert!(
        verify_and_load_approval_bundle(&jws, spec, &approvals, std::slice::from_ref(&legit_jwk))
            .is_err(),
        "a bundle signed by a non-trusted key must be rejected (no header self-trust)"
    );
    assert!(
        !approvals.consume("run_bash"),
        "the attacker's operation must NOT be registered"
    );

    // (3) No false-negative: a bundle whose signer IS the pinned trusted approver verifies.
    let approvals = ApprovalRegistry::default();
    assert!(
        verify_and_load_approval_bundle(
            &jws,
            spec,
            &approvals,
            std::slice::from_ref(&attacker_jwk)
        )
        .is_ok(),
        "a bundle from the configured trusted approver must verify"
    );
    assert!(
        approvals.consume("run_bash"),
        "the trusted-signed operation must be registered"
    );
}

// ── The mint: VerifiedApproval::verify_request ──────────────────────────────

/// No signature headers at all: nothing mints, whatever the body says.
#[test]
fn a_request_without_a_signature_mints_nothing() {
    let body = approve_body("run_bash", 1, None, &fresh_nonce());
    let err = mint_with(
        &HeaderMap::new(),
        &body,
        &approver(),
        &ApprovalNonceCache::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, ApiError::Auth(AuthError::MissingHeader(_))),
        "an unsigned approval must be refused as unauthenticated, got {err:?}"
    );
}

/// A signature over one body does not cover another.
#[test]
fn a_tampered_body_mints_nothing() {
    let key = approver();
    let nonce = fresh_nonce();
    let signed = approve_body("read_files", 1, None, &nonce);
    let tampered = approve_body("run_bash", 1, None, &nonce);
    let err = mint_with(
        &ed25519_headers(&key, &signed),
        &tampered,
        &key,
        &ApprovalNonceCache::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, ApiError::Auth(AuthError::InvalidSignature)),
        "got {err:?}"
    );
}

/// A signature from a key that is not configured mints nothing.
#[test]
fn a_signature_from_another_key_mints_nothing() {
    let configured = approver();
    let stranger = approver();
    let body = approve_body("run_bash", 1, None, &fresh_nonce());
    let err = mint_with(
        &ed25519_headers(&stranger, &body),
        &body,
        &configured,
        &ApprovalNonceCache::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, ApiError::Auth(AuthError::InvalidSignature)),
        "got {err:?}"
    );
}

/// The signature is checked BEFORE the nonce is burned. Otherwise anyone who
/// can see a nonce in flight could pre-spend it with an unsigned request and
/// the real approval would then be refused as a replay.
#[test]
fn an_unsigned_request_burns_no_nonce() {
    let key = approver();
    let nonces = ApprovalNonceCache::default();
    let nonce = fresh_nonce();
    let body = approve_body("run_bash", 1, None, &nonce);

    assert!(mint_with(&HeaderMap::new(), &body, &key, &nonces).is_err());
    let forged = approve_body("run_bash", 5, None, &nonce);
    assert!(mint_with(&ed25519_headers(&key, &body), &forged, &key, &nonces).is_err());

    let _minted = mint_with(&ed25519_headers(&key, &body), &body, &key, &nonces)
        .expect("the signed request must still mint: the refused ones burned nothing");
}

#[test]
fn a_replayed_nonce_mints_nothing() {
    let key = approver();
    let nonces = ApprovalNonceCache::default();
    let body = approve_body("run_bash", 1, None, &fresh_nonce());
    let headers = ed25519_headers(&key, &body);

    let _minted = mint_with(&headers, &body, &key, &nonces).expect("first use mints");
    let err = mint_with(&headers, &body, &key, &nonces).unwrap_err();
    assert!(err.to_string().contains("replayed"), "got {err}");
}

/// A short-lived approval still keeps its nonce for as long as the signed
/// bytes verify. Keeping it only until the approval's own expiry let the
/// same request be replayed inside the timestamp window once the nonce was
/// purged.
#[test]
fn a_short_lived_approval_keeps_its_nonce_for_the_signature_window() {
    let key = approver();
    let nonces = ApprovalNonceCache::default();
    let now = now_unix();
    let nonce = fresh_nonce();
    let body = approve_body("run_bash", 1, Some(now + 1), &nonce);
    let _minted = mint_with(&ed25519_headers(&key, &body), &body, &key, &nonces).expect("mints");

    let later = now + SKEW.as_secs();
    assert!(
        !nonces.check_and_insert(&nonce, later + 1, later),
        "the nonce must outlive the approval while the signature is still acceptable"
    );
}

#[test]
fn zero_count_is_refused() {
    let key = approver();
    let nonces = ApprovalNonceCache::default();
    let nonce = fresh_nonce();
    let body = approve_body("run_bash", 0, None, &nonce);
    let err = mint_with(&ed25519_headers(&key, &body), &body, &key, &nonces).unwrap_err();
    assert!(err.to_string().contains("at least 1"), "got {err}");
    assert!(
        nonces.check_and_insert(&nonce, now_unix() + 60, now_unix()),
        "a refused count burns no nonce"
    );
}

#[test]
fn expiry_is_clamped_to_ttl() {
    let key = approver();
    let now = now_unix();
    let far = approve_body("run_bash", 1, Some(now + 86_400), &fresh_nonce());
    let v = mint(&key, &far).unwrap();
    assert!(
        v.expires_at_unix <= now_unix() + MAX_APPROVAL_TTL_SECS
            && v.expires_at_unix >= now + MAX_APPROVAL_TTL_SECS,
        "a day-long request is clamped to the TTL, got {}",
        v.expires_at_unix
    );

    let unset = approve_body("run_bash", 1, None, &fresh_nonce());
    let v = mint(&key, &unset).unwrap();
    assert!(v.expires_at_unix >= now + MAX_APPROVAL_TTL_SECS);

    let past = approve_body("run_bash", 1, Some(now - 10), &fresh_nonce());
    let err = mint(&key, &past).unwrap_err();
    assert!(err.to_string().contains("in the past"), "got {err}");
}

/// **The deleted HMAC approval tier, driven to refusal at the mint.** An
/// approval signed the way the legacy tier's clients signed it — the same
/// headers and framing, MAC'd with a shared approval key — mints nothing,
/// burns no nonce, and leaves the registry empty. Until 2026-11-21 a proxy
/// with no approver keys minted exactly this request (the deleted
/// `hmac_signs_only_where_no_keys_are_configured` pinned that it did).
#[test]
fn an_hmac_signed_approval_is_refused() {
    let key = approver();
    let shared = fresh_key();
    let nonce = fresh_nonce();
    let body = approve_body("run_bash", 1, None, &nonce);
    let headers = signed_headers(|m| auth::sign_message(&shared, m), &body);
    let nonces = ApprovalNonceCache::default();

    let err = mint_with(&headers, &body, &key, &nonces).unwrap_err();
    assert!(
        matches!(err, ApiError::Auth(AuthError::InvalidSignature)),
        "got {err:?}"
    );
    assert!(
        nonces.check_and_insert(&nonce, now_unix() + 60, now_unix()),
        "a refused HMAC approval burns no nonce"
    );
    let registry = ApprovalRegistry::default();
    if let Ok(v) = mint_with(&headers, &body, &key, &ApprovalNonceCache::default()) {
        registry.approve(v);
    }
    assert!(!registry.is_granted("run_bash"));
}

/// The bypass, end to end at the layer that decides it. A caller holding an
/// SVID asks `/v1/approve` for a grant with no signature. The tier is the
/// approval tier — the certificate does not stand in for a person — and the
/// mint refuses, so the registry has nothing to hold.
#[test]
fn an_svid_without_a_signature_grants_nothing() {
    for host in [false, true] {
        let tier = auth::select_auth_tier(true, true, host, false);
        assert_eq!(
            tier,
            auth::AuthTier::ApprovalEd25519Drand,
            "an SVID on /v1/approve selected {tier:?}"
        );
    }
    let registry = ApprovalRegistry::default();
    let body = approve_body("run_bash", 1, None, &fresh_nonce());
    if let Ok(v) = mint_with(
        &HeaderMap::new(),
        &body,
        &approver(),
        &ApprovalNonceCache::default(),
    ) {
        registry.approve(v);
    }
    assert!(!registry.is_granted("run_bash"));
}

// ── The mint: VerifiedApproval::verify_bundle ───────────────────────────────

fn bundle(ops: &[&str], max_uses: Option<u32>, key: &[u8], spec: &str) -> String {
    let manifest_hash = manifest_hash_of(spec).into_string();
    let mut b = nucleus_identity::approval_bundle::ApprovalBundleBuilder::new(
        "spiffe://test/human/approver",
    )
    .manifest_hash(&manifest_hash)
    .ttl_seconds(3600);
    for op in ops {
        b = b.approve_operation(*op);
    }
    if let Some(n) = max_uses {
        b = b.max_uses(n);
    }
    b.build(key).unwrap()
}

#[test]
fn an_untrusted_bundle_key_mints_nothing() {
    let spec = &pod_spec("untrusted");
    let hash = manifest_hash_of(spec);
    let (signer, _signer_jwk) = make_test_key();
    let (_other, other_jwk) = make_test_key();
    let jws = bundle(&["run_bash"], None, &signer, spec);

    assert!(VerifiedApproval::verify_bundle(&jws, &hash, &[]).is_err());
    assert!(
        VerifiedApproval::verify_bundle(&jws, &hash, std::slice::from_ref(&other_jwk)).is_err()
    );
}

#[test]
fn bundle_mints_one_approval_per_operation() {
    let spec = &pod_spec("per-op");
    let hash = manifest_hash_of(spec);
    let (signer, jwk) = make_test_key();

    let jws = bundle(&["write_files", "run_bash"], None, &signer, spec);
    let minted = VerifiedApproval::verify_bundle(&jws, &hash, std::slice::from_ref(&jwk)).unwrap();
    let mut ops: Vec<&str> = minted.iter().map(|v| v.operation.as_str()).collect();
    ops.sort_unstable();
    assert_eq!(ops, ["run_bash", "write_files"]);
    assert!(
        minted.iter().all(|v| v.count == ApprovalCount::UntilExpiry),
        "no max_uses is the bundle format's until-expiry, said as such"
    );

    let jws = bundle(&["write_files"], Some(2), &signer, spec);
    let minted = VerifiedApproval::verify_bundle(&jws, &hash, std::slice::from_ref(&jwk)).unwrap();
    assert_eq!(minted.len(), 1);
    assert_eq!(
        minted[0].count,
        ApprovalCount::Bounded(NonZeroUsize::new(2).unwrap())
    );
}

#[test]
fn a_zero_use_bundle_is_refused() {
    let spec = &pod_spec("zero");
    let hash = manifest_hash_of(spec);
    let (signer, jwk) = make_test_key();
    let jws = bundle(&["run_bash"], Some(0), &signer, spec);
    assert!(VerifiedApproval::verify_bundle(&jws, &hash, std::slice::from_ref(&jwk)).is_err());
}

/// `UntilExpiry` used to be `usize::MAX`, and the registry added counts with
/// `+=`. Two bundles naming one operation overflowed it — a panic in a debug
/// build, a wrap to a tiny count in release.
#[test]
fn until_expiry_is_never_spent_and_never_overflows() {
    let spec = &pod_spec("until-expiry");
    let (signer, jwk) = make_test_key();
    let jws = bundle(&["run_bash"], None, &signer, spec);
    let registry = ApprovalRegistry::default();
    verify_and_load_approval_bundle(&jws, spec, &registry, std::slice::from_ref(&jwk)).unwrap();
    verify_and_load_approval_bundle(&jws, spec, &registry, std::slice::from_ref(&jwk)).unwrap();
    for _ in 0..100 {
        assert!(registry.consume("run_bash"));
    }
}

// ── #3395: a bundle binds the spec's canonical v3 manifest hash ─────────────

/// One pod spec, as the node might write it.
const SPEC_A: &str = "apiVersion: nucleus/v1
kind: Pod
metadata:
  name: approval-binding
  labels:
    team: platform
spec:
  work_dir: .
  timeout_seconds: 600
  policy:
    type: profile
    name: codegen
  network:
    dns_allow:
      - example.org
";

/// The same spec, spelled differently: reordered keys, other quoting, flow
/// mappings, a comment. Every difference is one RFC 8785 normalizes away.
const SPEC_A_RESPELLED: &str = "# written by another YAML emitter
kind: Pod
apiVersion: 'nucleus/v1'
spec: {timeout_seconds: 600, work_dir: \".\", policy: {name: codegen, type: profile}, \
network: {dns_allow: [\"example.org\"]}}
metadata: {labels: {team: \"platform\"}, name: approval-binding}
";

fn canonical_hash(spec_contents: &str) -> String {
    let spec: nucleus_spec::PodSpec = nucleus_yaml::from_str(spec_contents).unwrap();
    spec.manifest_hash().unwrap().into_string()
}

fn bundle_for_hash(hash: &str, key: &[u8]) -> String {
    nucleus_identity::approval_bundle::ApprovalBundleBuilder::new("spiffe://test/human/approver")
        .manifest_hash(hash)
        .approve_operation("run_bash")
        .ttl_seconds(3600)
        .build(key)
        .unwrap()
}

/// THE PROPERTY. An approval names what the spec means: it verifies for the
/// spec however it is spelled, and for no spec that means something else —
/// even one whose bytes differ from it by a single character. Red on the
/// YAML-bytes binding, which refused the respelled spec (so a minter had to
/// reproduce the node's YAML writer byte for byte).
#[test]
fn an_approval_binds_the_spec_meaning_not_its_bytes() {
    let (signer, jwk) = make_test_key();
    let jws = bundle_for_hash(&canonical_hash(SPEC_A), &signer);
    assert_eq!(canonical_hash(SPEC_A), canonical_hash(SPEC_A_RESPELLED));

    // Same meaning, any spelling: verifies.
    for (what, contents) in [("as minted", SPEC_A), ("respelled", SPEC_A_RESPELLED)] {
        let registry = ApprovalRegistry::default();
        verify_and_load_approval_bundle(&jws, contents, &registry, std::slice::from_ref(&jwk))
            .unwrap_or_else(|e| panic!("{what}: the approved spec must verify: {e}"));
        assert!(registry.consume("run_bash"), "{what}: run_bash approved");
    }

    // Another meaning, however small the byte difference: refused, nothing
    // registered.
    for (what, contents) in [
        ("timeout", SPEC_A.replace("600", "601")),
        ("policy", SPEC_A.replace("name: codegen", "name: research")),
        ("egress", SPEC_A.replace("example.org", "example.com")),
        ("label", SPEC_A.replace("team: platform", "team: platforn")),
    ] {
        assert_ne!(canonical_hash(&contents), canonical_hash(SPEC_A), "{what}");
        let registry = ApprovalRegistry::default();
        assert!(
            verify_and_load_approval_bundle(&jws, &contents, &registry, std::slice::from_ref(&jwk))
                .is_err(),
            "{what}: an approval for spec A verified for a different spec"
        );
        assert!(!registry.consume("run_bash"), "{what}: nothing registered");
    }
}

/// A bundle bound to the spec file's bytes — the binding of a guest that
/// predates `CanonicalManifestApproval` — is refused, by name, and never
/// accepted as a fallback. Red on the YAML-bytes binding, which accepted it.
#[test]
fn a_bundle_bound_to_the_spec_bytes_is_refused_by_name() {
    let (signer, jwk) = make_test_key();
    let jws = bundle_for_hash(&compute_manifest_hash(SPEC_A.as_bytes()), &signer);
    let registry = ApprovalRegistry::default();
    let refusal =
        verify_and_load_approval_bundle(&jws, SPEC_A, &registry, std::slice::from_ref(&jwk))
            .expect_err("a spec-bytes bundle must not verify on this guest")
            .to_string();
    for needle in [
        "LegacySpecBytes",
        "CanonicalManifestApproval",
        "#3395",
        canonical_hash(SPEC_A).as_str(),
    ] {
        assert!(
            refusal.contains(needle),
            "{needle:?} missing from: {refusal}"
        );
    }
    assert!(!registry.consume("run_bash"), "nothing registered");

    // The name is only for a trusted signer's bundle: an untrusted one is
    // refused as untrusted, and the refusal says nothing about its binding.
    let (_other, other_jwk) = make_test_key();
    let refusal =
        verify_and_load_approval_bundle(&jws, SPEC_A, &registry, std::slice::from_ref(&other_jwk))
            .expect_err("untrusted signer")
            .to_string();
    assert!(!refusal.contains("LegacySpecBytes"), "{refusal}");
}

#[path = "grant_replay_tests.rs"]
mod grant_replay;

/// A grant that lapsed unspent must not cap a fresh grant for the same
/// operation. `approve` merged the new expiry with `min` into whatever entry
/// was still in the map, and an expired entry is only purged when its key is
/// next checked, so the fresh grant inherited a deadline already in the past
/// and the next check refused an operation the approver had just approved.
#[test]
fn a_lapsed_grant_does_not_cap_a_fresh_one() {
    let registry = ApprovalRegistry::default();
    let op = "write repo/src/lib.rs";

    let lapsed_at = now_unix() + 1;
    let key = approver();
    let body = approve_body(op, 1, Some(lapsed_at), &fresh_nonce());
    registry.approve(mint(&key, &body).unwrap());
    // Wait on the clock, not the registry: asking the registry would purge
    // the lapsed entry and hide the defect.
    while now_unix() <= lapsed_at {
        std::thread::sleep(Duration::from_millis(100));
    }

    let body = approve_body(op, 1, Some(now_unix() + 60), &fresh_nonce());
    registry.approve(mint(&key, &body).unwrap());

    assert!(
        registry.is_granted(op),
        "the fresh grant is live despite the lapsed one before it"
    );
    assert!(registry.consume(op), "the fresh grant can be spent");
    assert!(
        !registry.consume(op),
        "the lapsed grant's use was not carried into the fresh one"
    );
}
