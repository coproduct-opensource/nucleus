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
mod transcript;

// Private use only. draft-ietf-tls-composite-mldsa-00 does not assign this value.
const SCHEME: SignatureScheme = SignatureScheme::Unknown(0xfe54);
const INVALID: Error = Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    StripMlDsa,
    StripP521,
    ReplaceMlDsa,
    ReplaceP521,
    ReplaceBoth,
    TrailingByte,
}

#[derive(Clone)]
struct Key(Arc<SigningKey>, Option<Fault>);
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
        Some(Box::new(self.clone()))
    }
}
impl Signer for Key {
    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = self.0.sign(message, b"").map_err(|_| INVALID)?;
        let Some(fault) = self.1 else {
            return Ok(signature);
        };
        let (pq, ec) = signature.split_at(super::PQ_SIG);
        match fault {
            Fault::StripMlDsa => Ok(ec.to_vec()),
            Fault::StripP521 => Ok(pq.to_vec()),
            Fault::TrailingByte => Ok([signature.as_slice(), &[0]].concat()),
            Fault::ReplaceBoth => SigningKey::generate()
                .and_then(|key| key.sign(message, b""))
                .map_err(|_| INVALID),
            Fault::ReplaceMlDsa | Fault::ReplaceP521 => {
                // Both halves sign the same transcript. Only one belongs to
                // the certified key, and each still has its native encoding.
                let other = SigningKey::generate()
                    .and_then(|key| key.sign(message, b""))
                    .map_err(|_| INVALID)?;
                let (other_pq, other_ec) = other.split_at(super::PQ_SIG);
                Ok(if fault == Fault::ReplaceMlDsa {
                    [other_pq, ec].concat()
                } else {
                    [pq, other_ec].concat()
                })
            }
        }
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
    fault: Option<Fault>,
) -> ResultOf<Arc<SingleCertAndKey>> {
    let key = SigningKey::generate()?;
    let leaf = ca.issue(&key.workload_csr(id)?, id, valid)?;
    let certified = CertifiedKey::new(
        vec![leaf.into(), ca.certificate().to_vec().into()],
        Arc::new(Key(Arc::new(key), fault)),
    );
    Ok(Arc::new(SingleCertAndKey::from(Arc::new(certified))))
}

#[derive(PartialEq, Eq)]
enum Case {
    Valid,
    Transcript,
    RetryTranscript,
    WrongClient,
    WrongServer,
    ClientProof(Fault),
    ServerProof(Fault),
    ClassicalOnly,
}
struct Configs {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}
fn configure(case: Case) -> ResultOf<(Publisher, Configs)> {
    let now = i64::try_from(UnixTime::now().as_secs())?;
    let mut roots = Publisher::new("example.org", Validity::new(now - 5, now + 3600)?)?;
    let mut ca = roots.intermediate(Validity::new(now - 5, now + 1800)?)?;
    let valid = Validity::new(now - 5, now + 600)?;
    let id = |name| Identity::new("example.org", "ns", name);
    let (client_fault, server_fault) = match case {
        Case::ClientProof(fault) => (Some(fault), None),
        Case::ServerProof(fault) => (None, Some(fault)),
        _ => (None, None),
    };
    let client = credentials(&mut ca, &id("client"), valid, client_fault)?;
    let server = credentials(&mut ca, &id("server"), valid, server_fault)?;
    let peer = |name| {
        Arc::new(Peer {
            trust: roots.subscribe(),
            issuer: ca.certificate().to_vec(),
            expected: id(name),
        })
    };
    let mut provider = nucleus_tls_provider::ring_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
    if matches!(case, Case::Transcript | Case::RetryTranscript) {
        provider.cipher_suites = vec![transcript::suite()];
    }
    provider.kx_groups = vec![&Hybrid];
    let versions = &[&rustls::version::TLS13];
    let mut client_provider = provider.clone();
    if case == Case::RetryTranscript {
        // Trigger a retry with a first share the hybrid-only server cannot select.
        client_provider
            .kx_groups
            .insert(0, rustls::crypto::ring::kx_group::X25519);
    }
    let mut cc = ClientConfig::builder_with_provider(Arc::new(client_provider))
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
    if matches!(case, Case::Transcript | Case::RetryTranscript) {
        cc.max_fragment_size = Some(1024);
        sc.max_fragment_size = Some(1024);
    }
    Ok((
        roots,
        Configs {
            client: Arc::new(cc),
            server: Arc::new(sc),
        },
    ))
}
impl Configs {
    fn connections(&self) -> ResultOf<(Connection, Connection)> {
        Ok((
            ClientConnection::new(self.client.clone(), "server.example.org".try_into()?)?.into(),
            ServerConnection::new(self.server.clone())?.into(),
        ))
    }
}
fn connect(case: Case) -> ResultOf<(Publisher, Connection, Connection)> {
    let (roots, configs) = configure(case)?;
    let (client, server) = configs.connections()?;
    Ok((roots, client, server))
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
fn handshake(client: Connection, server: Connection) -> ResultOf<()> {
    establish(client, server).map(|_| ())
}

fn establish(mut client: Connection, mut server: Connection) -> ResultOf<(Connection, Connection)> {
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
            return Ok((client, server));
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
            Case::ServerProof(Fault::ReplaceBoth),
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
fn both_peers_require_both_certificate_verify_components() -> ResultOf<()> {
    let expected = Error::InvalidCertificate(CertificateError::BadSignature);
    for fault in [
        Fault::StripMlDsa,
        Fault::StripP521,
        Fault::ReplaceMlDsa,
        Fault::ReplaceP521,
        Fault::TrailingByte,
    ] {
        for (role, case) in [
            ("client", Case::ClientProof(fault)),
            ("server", Case::ServerProof(fault)),
        ] {
            let (_roots, client, server) = connect(case)?;
            let err = handshake(client, server).expect_err("accepted incomplete composite proof");
            assert_eq!(
                err.downcast_ref::<Error>(),
                Some(&expected),
                "{role} {fault:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn root_cutover_during_mutual_authentication() -> ResultOf<()> {
    for verify_client in [false, true] {
        for overlap in [0, 300] {
            let (mut roots, mut client, mut server) = connect(Case::Valid)?;
            pump(&mut client, &mut server)?;
            assert!(server.wants_write());
            assert!(client.peer_certificates().is_none());
            // The server flight is buffered. Optionally let the client accept it
            // and buffer its own proof before retiring their common anchor.
            if verify_client {
                pump(&mut server, &mut client)?;
                assert!(client.wants_write());
                assert!(client.peer_certificates().is_some());
                assert!(server.peer_certificates().is_none());
            }
            let now = i64::try_from(UnixTime::now().as_secs())?;
            roots.rotate(now, now + overlap, now + 3600)?;
            if overlap > 0 {
                handshake(client, server)?;
            } else {
                let result = if verify_client {
                    pump(&mut client, &mut server)
                } else {
                    pump(&mut server, &mut client)
                };
                let err = result.expect_err("accepted a peer after immediate root retirement");
                assert_eq!(err.downcast_ref::<Error>(), Some(&INVALID));
            }
        }
    }
    Ok(())
}

#[test]
fn root_retirement_does_not_reauthenticate_an_established_session() -> ResultOf<()> {
    fn deliver(from: &mut Connection, to: &mut Connection, data: &[u8]) -> ResultOf<()> {
        use std::io::{Read, Write};
        from.writer().write_all(data)?;
        pump(from, to)?;
        let mut received = vec![0; data.len()];
        to.reader().read_exact(&mut received)?;
        assert_eq!(received, data);
        Ok(())
    }

    let (mut roots, configs) = configure(Case::Valid)?;
    let (client, server) = configs.connections()?;
    let (mut client, mut server) = establish(client, server)?;
    deliver(&mut client, &mut server, b"before retirement")?;

    let now = i64::try_from(UnixTime::now().as_secs())?;
    roots.rotate(now, now, now + 3600)?;
    let (fresh_client, fresh_server) = configs.connections()?;
    let err = handshake(fresh_client, fresh_server)
        .expect_err("new handshake accepted credentials under the retired root");
    assert_eq!(err.downcast_ref::<Error>(), Some(&INVALID));

    // A TLS KeyUpdate changes traffic secrets without checking the certificate
    // chain again. This documents the need for a separate session policy.
    client.refresh_traffic_keys()?;
    deliver(&mut client, &mut server, b"after retirement")?;
    deliver(&mut server, &mut client, b"reply after retirement")?;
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

// Include the initial hybrid key share. Neither case permits session resumption.
fn measure_connections(mut sample: impl FnMut() -> ResultOf<()>) -> ResultOf<()> {
    use std::time::Instant;
    for _ in 0..5 {
        sample()?;
    }
    let mut times = Vec::with_capacity(250);
    let begin = Instant::now();
    for _ in 0..250 {
        let start = Instant::now();
        sample()?;
        times.push(start.elapsed());
    }
    let rate = times.len() as f64 / begin.elapsed().as_secs_f64();
    times.sort_unstable();
    let percentile = |p: usize| times[(times.len() * p).div_ceil(100) - 1];
    eprintln!(
        "n={} p50={:?} p95={:?} connections/s={rate:.3}",
        times.len(),
        percentile(50),
        percentile(95)
    );
    Ok(())
}

#[test]
#[ignore = "release benchmark with existing credentials and fresh connections"]
fn measure_reused_credentials() -> ResultOf<()> {
    let (_roots, configs) = configure(Case::Valid)?;
    measure_connections(|| {
        let (client, server) = configs.connections()?;
        handshake(client, server)
    })
}

#[test]
#[ignore = "release benchmark including a new issuer hierarchy for each connection"]
fn measure_fresh_credentials() -> ResultOf<()> {
    measure_connections(|| {
        let (_roots, client, server) = connect(Case::Valid)?;
        handshake(client, server)
    })
}

// Separate mixed-signer handshakes, with a fresh BC key for each role.
// The fixture contains no private material. See COMPOSITE.md for scope.
#[test]
fn bouncy_castle_certificate_verify_inputs() -> ResultOf<()> {
    use super::PublicKey;
    use base64::{Engine, engine::general_purpose::STANDARD};
    let cases: serde_json::Value = serde_json::from_str(include_str!("../bc187-tls.json"))?;
    for (role, opposite) in [("client", "server"), ("server", "client")] {
        let decode = |field: &str| STANDARD.decode(cases[role][field].as_str().unwrap());
        let id = |name| Identity::new("example.org", "ns", name);
        let csr = decode("csr")?;
        let key = PublicKey::verify_workload_csr(&csr, &id(role))?;
        assert!(PublicKey::verify_workload_csr(&csr, &id(opposite)).is_err());
        let message = decode("message")?;
        let prefix = |name: &str| format!("{}TLS 1.3, {name} CertificateVerify\0", " ".repeat(64));
        let hash = message.strip_prefix(prefix(role).as_bytes()).unwrap();
        assert_eq!(hash.len(), 48);
        let sig = decode("signature")?;
        key.verify_strict(&message, b"", &sig)?;
        let reflected = [prefix(opposite).as_bytes(), hash].concat();
        assert!(key.verify_strict(&reflected, b"", &sig).is_err());
        let mut changed = message.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(key.verify_strict(&changed, b"", &sig).is_err());
        for index in [0, sig.len() - 1] {
            let mut altered = sig.clone();
            altered[index] ^= 1;
            assert!(key.verify_strict(&message, b"", &altered).is_err());
        }
    }
    Ok(())
}

mod inbound {
    use super::*;
    use crate::composite::inbound::Inbound;
    use std::io::{ErrorKind, Write};

    fn feed(sender: &mut Connection, receiver: &mut Inbound, data: &[u8]) -> ResultOf<()> {
        sender.writer().write_all(data)?;
        let mut wire = Vec::new();
        while sender.wants_write() {
            sender.write_tls(&mut wire)?;
        }
        let mut input = wire.as_slice();
        while !input.is_empty() {
            if receiver.read_tls(&mut input)? == 0 {
                return Err("stalled input".into());
            }
        }
        Ok(())
    }

    fn now() -> ResultOf<i64> {
        Ok(i64::try_from(UnixTime::now().as_secs())?)
    }

    #[test]
    fn bind_requires_a_complete_handshake_and_no_queued_writes() -> ResultOf<()> {
        let (roots, configs) = configure(Case::Valid)?;
        let peer = Identity::new("example.org", "ns", "client");
        let (_, pending) = configs.connections()?;
        assert!(Inbound::bind(pending, roots.subscribe(), peer.clone(), now()?).is_err());
        let (client, server) = configs.connections()?;
        let (_, mut ready) = establish(client, server)?;
        ready.writer().write_all(b"queued before binding")?;
        assert!(Inbound::bind(ready, roots.subscribe(), peer, now()?).is_err());
        Ok(())
    }

    #[test]
    fn buffered_records_obey_retirement_in_both_directions() -> ResultOf<()> {
        for receiving_client in [true, false] {
            let (mut roots, client, server) = connect(Case::Valid)?;
            let (client, server) = establish(client, server)?;
            let (mut tx, rx, name) = if receiving_client {
                (server, client, "server")
            } else {
                (client, server, "client")
            };
            let peer = Identity::new("example.org", "ns", name);
            let at = now()?;
            let mut rx = Inbound::bind(rx, roots.subscribe(), peer.clone(), at)?;
            assert_eq!(
                rx.receive(|_| None).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            tx.refresh_traffic_keys()?;
            feed(&mut tx, &mut rx, b"overlap")?;
            roots.rotate(at, at + 30, at + 3600)?;
            let data = rx.receive(|id| (id == &peer).then_some(at + 29))?;
            assert_eq!(data.as_slice(), b"overlap");
            feed(&mut tx, &mut rx, b"at deadline")?;
            assert_eq!(
                rx.receive(|_| Some(at + 30)).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(
                rx.receive(|_| Some(at + 29)).unwrap_err().kind(),
                ErrorKind::NotConnected
            );
        }
        Ok(())
    }

    #[test]
    fn rotation_during_authorization_blocks_buffered_data() -> ResultOf<()> {
        let (mut roots, client, server) = connect(Case::Valid)?;
        let (mut tx, rx) = establish(client, server)?;
        let peer = Identity::new("example.org", "ns", "client");
        let at = now()?;
        let mut rx = Inbound::bind(rx, roots.subscribe(), peer, at)?;
        feed(&mut tx, &mut rx, b"buffered")?;
        let result = rx.receive(|_| {
            roots
                .rotate(at, at, at + 3600)
                .expect("immediate retirement");
            Some(at)
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        Ok(())
    }

    #[test]
    fn require_peer_live_issuer_time_and_fresh_authorization() -> ResultOf<()> {
        let (roots, configs) = configure(Case::Valid)?;
        let pair = || {
            let (client, server) = configs.connections()?;
            establish(client, server)
        };
        let (_, rx) = pair()?;
        let wrong = Identity::new("example.org", "ns", "other");
        assert!(Inbound::bind(rx, roots.subscribe(), wrong, now()?).is_err());
        let peer = Identity::new("example.org", "ns", "client");
        let buffered = || -> ResultOf<Inbound> {
            let (mut tx, rx) = pair()?;
            let mut rx = Inbound::bind(rx, roots.subscribe(), peer.clone(), now()?)?;
            feed(&mut tx, &mut rx, b"pending")?;
            Ok(rx)
        };
        let mut denied = buffered()?;
        let mut stale = buffered()?;
        let mut expired = buffered()?;
        let at = now()?;
        assert_eq!(
            denied.receive(|_| None).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        roots.subscribe().bundle(at + 1)?;
        assert_eq!(
            stale.receive(|_| Some(at)).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            expired.receive(|_| Some(at + 600)).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );

        let (publisher, client, server) = connect(Case::Valid)?;
        let (mut tx, rx) = establish(client, server)?;
        let mut rx = Inbound::bind(rx, publisher.subscribe(), peer, now()?)?;
        feed(&mut tx, &mut rx, b"pending")?;
        drop(publisher);
        let at = now()?;
        assert_eq!(
            rx.receive(|_| Some(at)).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        Ok(())
    }
}
