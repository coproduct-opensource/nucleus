//! TLS configuration for mTLS Workload API.
//!
//! This module provides TLS server and client configuration builders using
//! workload certificates from the identity system. The TLS layer wraps Unix
//! socket connections with mutual TLS authentication.
//!
//! # Security Model
//!
//! - Both server and client must present valid SPIFFE certificates
//! - Certificates are validated against the trust bundle
//! - Trust domain enforcement prevents cross-domain connections
//! - Attestation extensions can be verified for VM integrity
//!
//! # Example
//!
//! ```ignore
//! use nucleus_identity::tls::{TlsServerConfig, TlsClientConfig};
//! use nucleus_identity::{WorkloadCertificate, TrustBundle};
//!
//! // Server configuration
//! let server_config = TlsServerConfig::new(
//!     server_cert,
//!     trust_bundle,
//! ).build().unwrap();
//!
//! // Client configuration
//! let client_config = TlsClientConfig::new(
//!     client_cert,
//!     trust_bundle,
//! ).build().unwrap();
//! ```

use crate::certificate::{TrustBundle, WorkloadCertificate};
use crate::{Error, Result};
use nucleus_tls_provider::ring_provider;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Builds a rustls root store from a trust bundle's roots.
///
/// Shared by [`TlsServerConfig::build`] and [`TlsClientConfig::build`], and
/// exported so a caller that needs a raw verifier built from primitives
/// (e.g. tonic's `Endpoint::tls_config_with_verifier`, which has no public
/// hook for a pre-built `ClientConfig`) can construct a
/// [`SpiffeServerCertVerifier`] without duplicating this conversion.
pub fn root_store_from_trust_bundle(trust_bundle: &TrustBundle) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for root in trust_bundle.roots() {
        let cert_der = root.der();
        roots
            .add(CertificateDer::from(cert_der.to_vec()))
            .map_err(|e| Error::Certificate(format!("failed to add root cert: {}", e)))?;
    }
    Ok(roots)
}

/// Builder for TLS server configuration.
///
/// Creates a `rustls::ServerConfig` that requires client certificates,
/// enabling mutual TLS authentication.
pub struct TlsServerConfig {
    server_cert: WorkloadCertificate,
    trust_bundle: TrustBundle,
}

impl TlsServerConfig {
    /// Creates a new TLS server config builder.
    ///
    /// # Arguments
    ///
    /// * `server_cert` - The server's workload certificate
    /// * `trust_bundle` - Trust bundle containing allowed root CAs
    pub fn new(server_cert: WorkloadCertificate, trust_bundle: TrustBundle) -> Self {
        Self {
            server_cert,
            trust_bundle,
        }
    }

    /// Builds the TLS server configuration.
    ///
    /// The resulting configuration:
    /// - Requires client certificates (mutual TLS)
    /// - Validates client certs against the trust bundle
    /// - Uses the server's workload certificate
    pub fn build(self) -> Result<ServerConfig> {
        // Install ring as the crypto provider
        let _ = ring_provider().install_default();

        // Require client certs, and admit each one's launch at the handshake.
        let client_verifier = LaunchCheckingClientVerifier::new(&self.trust_bundle)?;

        // Parse server certificate chain
        let cert_chain = parse_cert_chain(&self.server_cert.chain_pem())?;
        let private_key = parse_private_key(self.server_cert.private_key_pem())?;

        // Build server config
        let config = nucleus_tls_provider::configured(ServerConfig::builder_with_provider)
            .map_err(|e| Error::Certificate(e.to_string()))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| Error::Certificate(format!("failed to build server config: {}", e)))?;

        Ok(config)
    }

    /// Builds a TLS acceptor for use with tokio-rustls.
    pub fn build_acceptor(self) -> Result<TlsAcceptor> {
        let config = self.build()?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// Like [`Self::build`], but the server certificate is resolved per handshake
    /// from `resolver` instead of being baked into the config.
    ///
    /// `build` uses `with_single_cert`, which copies the certificate into the
    /// `ServerConfig` once. A long-lived listener built that way keeps presenting
    /// that copy for the life of the process, so a certificate with a TTL shorter
    /// than the process outlives its own validity and every client then fails the
    /// handshake against an expired peer (#2722). Resolving per handshake means a
    /// rotation is picked up by the very next connection, with no acceptor rebuild
    /// and no disturbance to connections already established.
    pub fn build_with_resolver(
        self,
        resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    ) -> Result<ServerConfig> {
        let _ = ring_provider().install_default();
        let client_verifier = LaunchCheckingClientVerifier::new(&self.trust_bundle)?;
        Ok(
            nucleus_tls_provider::configured(ServerConfig::builder_with_provider)
                .map_err(|e| Error::Certificate(e.to_string()))?
                .with_client_cert_verifier(client_verifier)
                .with_cert_resolver(resolver),
        )
    }
}

/// The client-certificate verifier of every mTLS acceptor [`TlsServerConfig`]
/// builds: the chain to the trust bundle, then the peer's launch
/// ([`crate::admit_peer_launch`], ADR 0016 D4), both inside the handshake.
///
/// # Why at the handshake
///
/// A per-request check runs after the connection exists and after routing, and
/// puts one decider in each router (D4's runner-up). Here a peer whose launch
/// does not verify never completes the handshake, so no route of any listener
/// built through [`TlsServerConfig`] sees it: an eval-cell SVID with no verified
/// launch, a standard SVID whose launch does not verify, or a leaf whose launch
/// statements cannot be read. A leaf that states no launch (a node, an
/// operator) is admitted, as the chain alone admitted it before.
///
/// The census `nucleus-node/src/acceptor_census_tests.rs` holds every acceptor in the workspace
/// to this verifier, or to a named exception.
#[derive(Debug)]
pub struct LaunchCheckingClientVerifier {
    chain: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    trust_bundle: TrustBundle,
}

impl LaunchCheckingClientVerifier {
    /// The verifier for clients issued under `trust_bundle`.
    ///
    /// # Errors
    ///
    /// A root in the bundle does not load, or rustls refuses the verifier.
    pub fn new(trust_bundle: &TrustBundle) -> Result<Arc<Self>> {
        let roots = root_store_from_trust_bundle(trust_bundle)?;
        let chain = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            nucleus_tls_provider::installed_provider()
                .map_err(|e| Error::Certificate(e.to_string()))?,
        )
        .build()
        .map_err(|e| Error::Certificate(format!("failed to build client verifier: {}", e)))?;
        Ok(Arc::new(Self {
            chain,
            trust_bundle: trust_bundle.clone(),
        }))
    }
}

impl rustls::server::danger::ClientCertVerifier for LaunchCheckingClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.chain.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.chain.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.chain.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verified = self
            .chain
            .verify_client_cert(end_entity, intermediates, now)?;
        let intermediates: Vec<&[u8]> = intermediates.iter().map(|c| c.as_ref()).collect();
        crate::admit_peer_launch(end_entity.as_ref(), &intermediates, &self.trust_bundle)
            .map_err(|e| rustls::Error::General(format!("peer launch refused: {e}")))?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

/// A server certificate that can be replaced while the listener is running.
///
/// Implements [`rustls::server::ResolvesServerCert`], so rustls asks it for the
/// certificate on every handshake rather than holding one from startup. Swapping
/// the stored key is therefore all a rotation needs — see
/// [`TlsServerConfig::build_with_resolver`] for why that matters.
///
/// The lock is only ever held long enough to clone an `Arc`, never across a
/// handshake or any await.
#[derive(Debug)]
pub struct RotatingServerCert {
    current: std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>,
}

impl RotatingServerCert {
    /// Builds a resolver that starts out serving `cert`.
    pub fn new(cert: &WorkloadCertificate) -> Result<Self> {
        Ok(Self {
            current: std::sync::RwLock::new(Self::certified_key(cert)?),
        })
    }

    /// Serves `cert` from the next handshake onward.
    ///
    /// Existing connections keep the certificate they negotiated with, which is
    /// what makes this safe to call under load: TLS binds the certificate at
    /// handshake time, so replacing it cannot disturb a session in progress.
    pub fn replace(&self, cert: &WorkloadCertificate) -> Result<()> {
        let key = Self::certified_key(cert)?;
        let mut slot = self
            .current
            .write()
            .map_err(|_| Error::Certificate("rotating certificate lock poisoned".to_string()))?;
        *slot = key;
        Ok(())
    }

    fn certified_key(cert: &WorkloadCertificate) -> Result<Arc<rustls::sign::CertifiedKey>> {
        let chain = parse_cert_chain(&cert.chain_pem())?;
        let key = parse_private_key(cert.private_key_pem())?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| Error::Certificate(format!("unsupported private key: {}", e)))?;
        Ok(Arc::new(rustls::sign::CertifiedKey::new(
            chain,
            signing_key,
        )))
    }
}

impl rustls::server::ResolvesServerCert for RotatingServerCert {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // A poisoned lock here would mean a panic while rotating. Failing the
        // handshake is the right direction: serving is not more important than
        // serving something known-good.
        Some(self.current.read().ok()?.clone())
    }
}

/// Builder for TLS client configuration.
///
/// Creates a `rustls::ClientConfig` that presents a client certificate,
/// enabling mutual TLS authentication.
pub struct TlsClientConfig {
    client_cert: WorkloadCertificate,
    trust_bundle: TrustBundle,
    trust_domain: Option<String>,
}

impl TlsClientConfig {
    /// Creates a new TLS client config builder.
    ///
    /// # Arguments
    ///
    /// * `client_cert` - The client's workload certificate
    /// * `trust_bundle` - Trust bundle containing allowed root CAs
    pub fn new(client_cert: WorkloadCertificate, trust_bundle: TrustBundle) -> Self {
        Self {
            client_cert,
            trust_bundle,
            trust_domain: None,
        }
    }

    /// Sets the trust domain for SPIFFE verification.
    ///
    /// When set, the client will accept server certificates that contain a
    /// SPIFFE URI with this trust domain, rather than requiring DNS name matching.
    pub fn with_spiffe_trust_domain(mut self, trust_domain: impl Into<String>) -> Self {
        self.trust_domain = Some(trust_domain.into());
        self
    }

    /// Builds the TLS client configuration.
    ///
    /// The resulting configuration:
    /// - Presents the client certificate
    /// - Validates server certs against the trust bundle
    pub fn build(self) -> Result<ClientConfig> {
        // Install ring as the crypto provider
        let _ = ring_provider().install_default();

        let roots = root_store_from_trust_bundle(&self.trust_bundle)?;

        // Parse client certificate chain
        let cert_chain = parse_cert_chain(&self.client_cert.chain_pem())?;
        let private_key = parse_private_key(self.client_cert.private_key_pem())?;

        let builder = nucleus_tls_provider::configured(ClientConfig::builder_with_provider)
            .map_err(|e| Error::Certificate(e.to_string()))?;
        // Build client config with appropriate server verifier
        let config = if let Some(trust_domain) = self.trust_domain {
            // Use SPIFFE-aware verifier
            let verifier = SpiffeServerCertVerifier::new(Arc::new(roots), trust_domain);
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_client_auth_cert(cert_chain, private_key)
                .map_err(|e| Error::Certificate(format!("failed to build client config: {}", e)))?
        } else {
            // Use standard certificate verification
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(cert_chain, private_key)
                .map_err(|e| Error::Certificate(format!("failed to build client config: {}", e)))?
        };

        Ok(config)
    }

    /// Builds a TLS connector for use with tokio-rustls.
    pub fn build_connector(self) -> Result<TlsConnector> {
        let config = self.build()?;
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

/// Server name for workload API connections.
///
/// Since we're using Unix sockets with mTLS, the server name is derived from
/// the trust domain (e.g., "nucleus.local").
pub fn server_name_from_trust_domain(trust_domain: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(trust_domain.to_string())
        .map_err(|e| Error::Certificate(format!("invalid server name '{}': {}", trust_domain, e)))
}

/// SPIFFE-aware server certificate verifier.
///
/// This verifier implements proper certificate chain validation for SPIFFE workload
/// identities. Unlike standard TLS verification which validates against DNS names,
/// this verifier:
///
/// 1. Validates the certificate chain against the trust bundle using webpki
/// 2. Verifies the certificate contains a SPIFFE URI SAN for the expected trust domain
/// 3. Checks certificate validity period
///
/// This enables mTLS between workloads using SPIFFE identities without requiring
/// DNS infrastructure or certificate authority support for DNS name validation.
///
/// Public (not just used internally by [`TlsClientConfig`]) so callers that
/// need a raw `rustls`/`tokio-rustls` `ServerCertVerifier` — e.g. tonic's
/// `Endpoint::tls_config_with_verifier`, which has no way to accept a
/// pre-built `TlsClientConfig` — can build one from these same primitives
/// instead of reimplementing SPIFFE verification. Two divergent verifiers is
/// the defect this whole identity layer exists to avoid.
#[derive(Debug)]
pub struct SpiffeServerCertVerifier {
    roots: Arc<RootCertStore>,
    trust_domain: String,
}

impl SpiffeServerCertVerifier {
    pub fn new(roots: Arc<RootCertStore>, trust_domain: String) -> Self {
        Self {
            roots,
            trust_domain,
        }
    }

    /// Extracts the SPIFFE URI from an SVID, if it is in the expected trust
    /// domain.
    ///
    /// Two rules, kept apart on purpose. `spiffe_uri_from_svid` decides whether
    /// this is a well-formed SVID at all — exactly one URI SAN, not a CA, no
    /// signing key usage. The trust-domain prefix is then a policy question
    /// about whether we accept *this* SVID. The local SAN loop this replaced
    /// conflated them: it took the first SAN matching the prefix, so a
    /// certificate carrying both a foreign identity and one of ours passed as
    /// ours.
    fn extract_spiffe_uri(&self, cert_der: &[u8]) -> Option<String> {
        let uri = crate::certificate::spiffe_uri_from_svid(cert_der).ok()?;
        uri.starts_with(&format!("spiffe://{}/", self.trust_domain))
            .then_some(uri)
    }
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        // Step 1: Parse the end-entity certificate for webpki verification
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;

        // Step 2: Convert rustls TrustAnchors to webpki TrustAnchors
        // The RootCertStore.roots field contains TrustAnchor<'static> with public fields
        use rustls::pki_types::{Der, TrustAnchor};
        let anchors: Vec<TrustAnchor> = self
            .roots
            .roots
            .iter()
            .map(|ta| TrustAnchor {
                subject: Der::from_slice(ta.subject.as_ref()),
                subject_public_key_info: Der::from_slice(ta.subject_public_key_info.as_ref()),
                name_constraints: ta
                    .name_constraints
                    .as_ref()
                    .map(|nc| Der::from_slice(nc.as_ref())),
            })
            .collect();

        // Step 3: Convert intermediates to the format webpki expects
        let intermediate_certs: Vec<CertificateDer<'_>> = intermediates.to_vec();

        // Step 4: Build the verification time
        let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now.as_secs()));

        // Step 5: Define supported signature algorithms for SPIFFE (P-256 and P-384 ECDSA)
        let sig_algs: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm] = &[
            webpki::ring::ECDSA_P256_SHA256,
            webpki::ring::ECDSA_P256_SHA384,
            webpki::ring::ECDSA_P384_SHA256,
            webpki::ring::ECDSA_P384_SHA384,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512,
            webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        ];

        // Step 6: Verify the certificate chain using webpki
        // This validates:
        // - Chain builds to a trust anchor
        // - All certificates are within validity period
        // - Signatures are valid
        // - Extended Key Usage includes serverAuth
        cert.verify_for_usage(
            sig_algs,
            &anchors,
            &intermediate_certs,
            time,
            webpki::KeyUsage::server_auth(),
            None, // No revocation checking (would need OCSP/CRL infrastructure)
            None, // No custom path verification callback
        )
        .map_err(|e| {
            tracing::debug!("webpki chain verification failed: {:?}", e);
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        })?;

        // Step 7: Verify SPIFFE URI in the certificate matches our trust domain
        // This is the SPIFFE-specific check that replaces DNS name verification
        let spiffe_uri = self
            .extract_spiffe_uri(end_entity.as_ref())
            .ok_or_else(|| {
                tracing::debug!(
                    "certificate missing SPIFFE URI for trust domain: {}",
                    self.trust_domain
                );
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                )
            })?;

        tracing::debug!("verified SPIFFE identity: {}", spiffe_uri);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Parses a PEM-encoded certificate chain into DER certificates.
fn parse_cert_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    let mut current = String::new();
    let mut in_cert = false;

    for line in pem.lines() {
        if line.contains("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            current.clear();
            current.push_str(line);
            current.push('\n');
        } else if line.contains("-----END CERTIFICATE-----") {
            current.push_str(line);
            current.push('\n');
            in_cert = false;

            let der = pem_to_der(&current)?;
            certs.push(CertificateDer::from(der));
        } else if in_cert {
            current.push_str(line);
            current.push('\n');
        }
    }

    if certs.is_empty() {
        return Err(Error::Certificate(
            "no certificates found in PEM".to_string(),
        ));
    }

    Ok(certs)
}

/// Parses a PEM-encoded private key into DER format.
fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let der = pem_to_der(pem)?;

    // Try PKCS#8 format first (BEGIN PRIVATE KEY)
    if pem.contains("BEGIN PRIVATE KEY") {
        return Ok(PrivateKeyDer::Pkcs8(der.into()));
    }

    // Try EC private key format (BEGIN EC PRIVATE KEY)
    if pem.contains("BEGIN EC PRIVATE KEY") {
        return Ok(PrivateKeyDer::Sec1(der.into()));
    }

    // Default to PKCS#8
    Ok(PrivateKeyDer::Pkcs8(der.into()))
}

/// Converts PEM to DER bytes.
fn pem_to_der(pem_str: &str) -> Result<Vec<u8>> {
    let parsed =
        pem::parse(pem_str).map_err(|e| Error::Certificate(format!("failed to parse PEM: {e}")))?;
    Ok(parsed.into_contents())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::CaClient;
    use crate::{CsrOptions, Identity, SelfSignedCa};
    use std::time::Duration;

    fn create_test_cert() -> (WorkloadCertificate, TrustBundle) {
        let ca = SelfSignedCa::new("nucleus.local").unwrap();
        let identity = Identity::new("nucleus.local", "default", "test-service");
        let cert_sign = CsrOptions::new(identity.to_spiffe_uri())
            .generate()
            .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let cert = rt
            .block_on(async {
                ca.sign_csr(
                    cert_sign.csr(),
                    cert_sign.private_key(),
                    &identity,
                    Duration::from_secs(3600),
                )
                .await
            })
            .unwrap();

        let bundle = ca.trust_bundle().clone();
        (cert, bundle)
    }

    #[test]
    fn test_server_config_build() {
        let (cert, bundle) = create_test_cert();
        let config = TlsServerConfig::new(cert, bundle).build();
        assert!(config.is_ok());
    }

    #[test]
    fn test_client_config_build() {
        let (cert, bundle) = create_test_cert();
        let config = TlsClientConfig::new(cert, bundle).build();
        assert!(config.is_ok());
    }

    #[test]
    fn test_server_name_from_trust_domain() {
        let name = server_name_from_trust_domain("nucleus.local");
        assert!(name.is_ok());
    }

    #[test]
    fn test_parse_cert_chain() {
        let (cert, _) = create_test_cert();
        let chain = parse_cert_chain(&cert.chain_pem());
        assert!(chain.is_ok());
        assert!(!chain.unwrap().is_empty());
    }

    #[test]
    fn test_parse_private_key() {
        let (cert, _) = create_test_cert();
        let key = parse_private_key(cert.private_key_pem());
        assert!(key.is_ok());
    }
}

#[cfg(test)]
#[path = "handshake_launch_tests.rs"]
mod handshake_launch_tests;
