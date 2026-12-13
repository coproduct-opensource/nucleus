//! In-memory mutual TLS experiment. No listener, global provider or production resolver.
use super::{
    SigningKey,
    chain::{
        Intermediate, Validity,
        distribution::{Publisher, Subscriber},
    },
    hybrid::Hybrid,
};
use crate::Identity;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    DistinguishedName, Error, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    sign::{CertifiedKey, Signer, SingleCertAndKey},
};
use std::{fmt, sync::Arc};

// Private use only. draft-ietf-tls-composite-mldsa-00 does not assign this value.
const SCHEME: SignatureScheme = SignatureScheme::Unknown(0xfe54);
const INVALID: Error = Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
struct Key(Arc<SigningKey>);
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Composite test key")
    }
}
impl rustls::sign::SigningKey for Key {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0xfe)
    }
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if !offered.contains(&SCHEME) {
            return None;
        }
        Some(Box::new(Key(self.0.clone())))
    }
}
impl Signer for Key {
    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.sign(message, b"").map_err(|_| INVALID)
    }
}

struct Peer {
    trust: Subscriber,
    expected: Identity,
    issuer: Vec<u8>,
}
impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pinned SPIFFE peer")
    }
}
impl Peer {
    fn validate(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let [issuer] = chain else { return Err(INVALID) };
        if issuer.as_ref() != self.issuer {
            return Err(INVALID);
        }
        self.trust
            .verify_chain(
                issuer,
                leaf,
                &self.expected,
                now.as_secs().try_into().map_err(|_| INVALID)?,
            )
            .map(|_| ())
            .map_err(|_| INVALID)
    }
}
macro_rules! signatures {
    () => {
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SCHEME]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(INVALID)
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            leaf: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            if sig.scheme != SCHEME {
                return Err(INVALID);
            }
            let now = UnixTime::now().as_secs().try_into().map_err(|_| INVALID)?;
            let verified = self
                .trust
                .verify_chain(&self.issuer, leaf, &self.expected, now)
                .map_err(|_| INVALID)?;
            verified
                .key
                .verify_strict(msg, b"", sig.signature())
                .map_err(|_| Error::InvalidCertificate(CertificateError::BadSignature))?;
            Ok(HandshakeSignatureValid::assertion())
        }
    };
}
impl ServerCertVerifier for Peer {
    signatures!();
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if name.to_str() != "server.example.org" || !ocsp.is_empty() {
            return Err(INVALID);
        }
        self.validate(leaf, chain, now)?;
        Ok(ServerCertVerified::assertion())
    }
}
impl ClientCertVerifier for Peer {
    signatures!();
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.validate(leaf, chain, now)?;
        Ok(ClientCertVerified::assertion())
    }
}

fn credentials(
    ca: &mut Intermediate,
    id: &Identity,
    valid: Validity,
    substitute: bool,
) -> ResultOf<Arc<SingleCertAndKey>> {
    let key = SigningKey::generate()?;
    let leaf = ca.issue(&key.workload_csr(id)?, id, valid)?;
    let signer = if substitute {
        SigningKey::generate()?
    } else {
        key
    };
    let certified = CertifiedKey::new(
        vec![leaf.into(), ca.certificate().to_vec().into()],
        Arc::new(Key(Arc::new(signer))),
    );
    Ok(Arc::new(SingleCertAndKey::from(Arc::new(certified))))
}

#[derive(PartialEq, Eq)]
enum Case {
    Valid,
    WrongClient,
    WrongServer,
    SubstituteSigner,
    ClassicalOnly,
}
fn connect(case: Case) -> ResultOf<(Publisher, Connection, Connection)> {
    let now = i64::try_from(UnixTime::now().as_secs())?;
    let mut roots = Publisher::new("example.org", Validity::new(now - 5, now + 3600)?)?;
    let mut ca = roots.intermediate(Validity::new(now - 5, now + 1800)?)?;
    let valid = Validity::new(now - 5, now + 600)?;
    let id = |name| Identity::new("example.org", "ns", name);
    let client = credentials(&mut ca, &id("client"), valid, false)?;
    let server = credentials(
        &mut ca,
        &id("server"),
        valid,
        case == Case::SubstituteSigner,
    )?;
    let peer = |name| {
        Arc::new(Peer {
            trust: roots.subscribe(),
            issuer: ca.certificate().to_vec(),
            expected: id(name),
        })
    };
    let mut provider = nucleus_tls_provider::ring_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![&Hybrid];
    let versions = &[&rustls::version::TLS13];
    let mut cc = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(peer(if case == Case::WrongServer {
            "other"
        } else {
            "server"
        }))
        .with_client_cert_resolver(client);
    cc.resumption = rustls::client::Resumption::disabled();
    if case == Case::ClassicalOnly {
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP384R1];
    }
    let mut sc = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(peer(if case == Case::WrongClient {
            "other"
        } else {
            "client"
        }))
        .with_cert_resolver(server);
    sc.send_tls13_tickets = 0;
    Ok((
        roots,
        ClientConnection::new(Arc::new(cc), "server.example.org".try_into()?)?.into(),
        ServerConnection::new(Arc::new(sc))?.into(),
    ))
}
fn pump(sender: &mut Connection, receiver: &mut Connection) -> ResultOf<()> {
    let mut wire = Vec::new();
    while sender.wants_write() {
        sender.write_tls(&mut wire)?;
    }
    let mut input = wire.as_slice();
    while !input.is_empty() {
        if receiver.read_tls(&mut input)? == 0 {
            return Err("stalled read".into());
        }
        receiver.process_new_packets()?;
    }
    Ok(())
}
fn handshake(mut client: Connection, mut server: Connection) -> ResultOf<()> {
    for _ in 0..8 {
        pump(&mut client, &mut server)?;
        pump(&mut server, &mut client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            for side in [&client, &server] {
                assert_eq!(
                    side.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(
                    side.negotiated_key_exchange_group().unwrap().name(),
                    rustls::NamedGroup::Unknown(0x11ed)
                );
                assert_eq!(
                    side.negotiated_cipher_suite().unwrap().suite(),
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                );
                assert_eq!(side.peer_certificates().unwrap().len(), 2);
            }
            return Ok(());
        }
    }
    Err("stalled handshake".into())
}
#[test]
fn authenticated_hybrid_tls() -> ResultOf<()> {
    let (_roots, client, server) = connect(Case::Valid)?;
    handshake(client, server)
}
#[test]
fn reject_substitution_and_downgrade() -> ResultOf<()> {
    for (case, expected) in [
        (Case::WrongServer, INVALID),
        (Case::WrongClient, INVALID),
        (
            Case::SubstituteSigner,
            Error::InvalidCertificate(CertificateError::BadSignature),
        ),
        (
            Case::ClassicalOnly,
            Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon),
        ),
    ] {
        let (_roots, client, server) = connect(case)?;
        let err = handshake(client, server).unwrap_err();
        assert_eq!(err.downcast_ref::<Error>(), Some(&expected));
    }
    Ok(())
}

#[test]
fn disconnected_publisher_fails_closed() -> ResultOf<()> {
    let (roots, client, server) = connect(Case::Valid)?;
    drop(roots);
    let err = handshake(client, server).unwrap_err();
    assert_eq!(err.downcast_ref::<Error>(), Some(&INVALID));
    Ok(())
}

#[test]
#[ignore = "diagnostic timing run with fresh keys and no session resumption"]
fn measure_handshake() -> ResultOf<()> {
    let mut times = Vec::new();
    for n in 0..55 {
        let (_roots, client, server) = connect(Case::Valid)?;
        let start = std::time::Instant::now();
        handshake(client, server)?;
        if n >= 5 {
            times.push(start.elapsed());
        }
    }
    times.sort_unstable();
    eprintln!("n={} p50={:?} p95={:?}", times.len(), times[24], times[47]);
    Ok(())
}
