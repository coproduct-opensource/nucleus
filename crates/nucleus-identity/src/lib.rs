//! SPIFFE-based workload identity for Firecracker VMs.
//!
//! This crate provides SPIFFE identity management for nucleus pods running
//! in Firecracker VMs. It enables mTLS authentication for both in-node and
//! cross-cluster networking.
//!
//! # Components
//!
//! - [`identity`] - SPIFFE ID types and parsing
//! - [`session`] - Ephemeral session identity for AI agent conversations
//! - [`attestation`] - Launch attestation for VM integrity verification
//! - [`csr`] - CSR generation using P-256 ECDSA
//! - [`certificate`] - X.509 certificate handling
//! - [`manager`] - SecretManager for multi-identity cert caching and rotation
//! - [`verifier`] - SPIFFE-aware mTLS verification
//! - [`node_tls`] - The TLS client configuration every node-facing client uses
//! - [`ca`] - CA client trait and implementations (self-signed, SPIRE)
//! - [`workload_api`] - Workload API server for VMs
//! - [`did`] - W3C DID Document types for did:web method
//! - [`did_binding`] - SPIFFE-DID binding proof types
//! - [`did_crypto`] - JWS ES256 signing/verification and EC key extraction
//! - [`did_builder`] - Higher-level DID document and binding proof builders
//! - [`did_resolver`] - DID resolution trait and in-memory resolver
//! - [`webfinger`] - WebFinger discovery protocol (RFC 7033)
//! - [`dpop`] - OAuth2 DPoP proof-of-possession tokens (RFC 9449)
//! - [`approval_bundle`] - Signed preflight approval bundles (JWS ES256)

pub mod approval_bundle;
pub mod assurance;
pub mod attestation;
pub mod ca;
pub mod certificate;
#[cfg(feature = "experimental-composite-svid")]
pub mod composite;
pub mod cross_agent;
pub mod csr;
pub mod did;
pub mod did_binding;
pub mod did_builder;
pub mod did_crypto;
pub mod did_resolver;
pub mod dpop;
pub mod identity;
pub mod ifc_extension;
pub mod launch_quote;
pub mod manager;
pub mod mtls;
pub mod node_tls;
pub mod oid;
pub mod pod_files;
pub mod session;
pub mod spiffe_workload_api;
pub mod tls;
#[cfg(feature = "tpm-devid")]
pub mod tpm_devid;
pub mod verifier;
pub mod wallet;
pub mod webfinger;
pub mod workload_api;

pub use approval_bundle::{
    ApprovalBundleBuilder, ApprovalBundleClaims, ApprovalBundleHeader, ApprovalBundleVerifier,
};
pub use assurance::{
    AssuranceLevel, AttestedSubject, Claim, SelfMeasuredBackend, SvidAttestationBackend,
    VerifiedAttestation,
};
pub use attestation::{
    AttestationRequirements, LaunchAttestation, PeerLaunch, SvidProfile, UnmeasuredTier,
    VerifiedLaunch, admit_peer_launch, extract_isolation_profile, extract_launch_attestation,
    extract_unmeasured_launch, verify_attested_svid,
};
pub use ca::{CaClient, MeasuredClaims, SelfSignedCa};
#[cfg(feature = "spire")]
pub use ca::{DEFAULT_SPIRE_SOCKET, SPIFFE_ENDPOINT_ENV, SpireCaClient, auto_detect_ca};
pub use certificate::{
    TrustBundle, WorkloadCertificate, spiffe_uri_from_csr_der, spiffe_uri_from_parsed_svid,
    spiffe_uri_from_svid,
};
pub use cross_agent::{CrossAgentExchange, CrossAgentReceipt, join_cross_agent};
pub use csr::{CertSign, CsrOptions};
pub use did::{DidDocument, JsonWebKey, ServiceEndpoint, VerificationMethod, did_web_to_url};
pub use did_binding::{BindingProof, BindingVerification, SpiffeDidBinding};
pub use did_builder::{
    SvidMaterial, build_binding, build_did_document, extract_svid_material, verify_binding,
    verify_svid_chain,
};
pub use did_crypto::{
    cert_fingerprint, chain_from_base64url, chain_to_base64url, extract_ec_p256_jwk,
    jws_sign_es256, jws_verify_es256,
};
#[cfg(feature = "resolver")]
pub use did_resolver::HttpDidResolver;
pub use did_resolver::{CachingDidResolver, DidResolver, InMemoryDidResolver};
pub use dpop::{DpopClaims, DpopHeader, DpopProofBuilder, DpopVerifier};
pub use identity::Identity;
pub use ifc_extension::{
    ExtensionError, NUCLEUS_IFC_OID, OID_NUCLEUS_IFC_BYTES, OID_NUCLEUS_IFC_TUPLE,
    decode_ifc_extension, default_peer_label, encode_ifc_extension, extract_peer_ifc,
};
pub use launch_quote::{
    Appraised, LaunchQuotePolicy, LaunchQuoter, LaunchRoot, LaunchRooting,
    extract_launch_quote_digest, launch_nonce,
};
pub use manager::{Launch, SecretManager};
pub use session::{SessionId, SessionIdentity};
pub use tls::{TlsClientConfig, TlsServerConfig};
pub use verifier::{IdentityVerifier, TrustDomainVerifier};
pub use wallet::{InMemoryWalletRegistry, WalletAddress, WalletMapping};
pub use webfinger::{
    WebFingerLink, WebFingerResource, WebFingerResponse, parse_webfinger_resource,
};
pub use workload_api::VmRegistry;

/// Errors that can occur in nucleus-identity operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid SPIFFE URI format.
    #[error("invalid SPIFFE URI: {0}")]
    InvalidSpiffeUri(String),

    /// Certificate parsing error.
    #[error("certificate error: {0}")]
    Certificate(String),

    /// CSR generation error.
    #[error("CSR generation failed: {0}")]
    CsrGeneration(String),

    /// CA signing error.
    #[error("CA signing failed: {0}")]
    CaSigning(String),

    /// Certificate not found in cache.
    #[error("certificate not found for identity: {0}")]
    CertificateNotFound(String),

    /// Certificate expired.
    #[error("certificate expired")]
    CertificateExpired,

    /// Trust domain mismatch.
    #[error("trust domain mismatch: expected {expected}, got {actual}")]
    TrustDomainMismatch { expected: String, actual: String },

    /// Identity verification failed.
    #[error("identity verification failed: {0}")]
    VerificationFailed(String),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Internal error.
    #[error("internal error: {0}")]
    Internal(String),

    /// Operation not supported by this implementation.
    #[error("not supported: {0}")]
    NotSupported(String),
}

/// Result type for nucleus-identity operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Check the expected reason without formatting an accepted identity or
/// copying a verifier diagnostic (which may contain evidence) into CI.
#[cfg(test)]
#[track_caller]
fn assert_refused<T>(result: Result<T>, expected: &'static str) {
    let Err(error) = result else {
        panic!("unexpected acceptance, expected refusal for {expected}");
    };
    let message = error.to_string();
    assert!(
        message.contains(expected),
        "missing refusal reason {expected}"
    );
    assert!(
        !message.starts_with("spiffe://"),
        "refusal returned an identity"
    );
}
