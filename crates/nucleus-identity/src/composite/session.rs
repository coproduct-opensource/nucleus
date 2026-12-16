//! Opt-in sessions for experimental mutual TLS. This profile uses a private
//! signature scheme and a shared, explicitly supplied intermediate. No production
//! registration. The caller supplies trusted identities and a bounded transport.
use super::{
    Error, SigningKey,
    chain::distribution::Subscriber,
    hybrid::Hybrid,
    mutual::{Key, Peer},
};
use crate::Identity;
use rustls::{
    ClientConfig, ClientConnection, ServerConfig, ServerConnection,
    pki_types::UnixTime,
    sign::{CertifiedKey, SingleCertAndKey},
};
use rustls::{Connection, HandshakeKind, ProtocolVersion};
use std::io::{self, Read, Write};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Local credentials for a single experimental trust domain.
pub struct Credentials {
    pub identity: Identity,
    pub key: Arc<SigningKey>,
    pub leaf: Vec<u8>,
    /// Both endpoints must present this exact intermediate.
    pub issuer: Vec<u8>,
}

pub enum Role {
    Client,
    Server,
}

fn now() -> io::Result<i64> {
    UnixTime::now()
        .as_secs()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Own the connection so application data cannot bypass a fresh decision.
/// On denial or a protocol error the connection is discarded. Use one
/// instance per authenticated stream. Callers must serialize any subsequent
/// application effects with their own policy and revocation mechanism.
pub struct Session {
    connection: Option<Connection>,
    trust: Subscriber,
    peer: Identity,
}

const MAX_CHUNK: usize = 16 * 1024;

impl Session {
    /// Run a full TLS 1.3 handshake on a blocking stream. Set transport timeouts
    /// before calling. On error discard the transport. Only SPIFFE authenticates
    /// the peer. The fixed rustls placeholder name is never sent as SNI.
    pub fn authenticate(
        io: &mut (impl Read + Write),
        role: Role,
        local: Credentials,
        trust: Subscriber,
        peer: Identity,
    ) -> io::Result<Self> {
        let invalid = io::ErrorKind::InvalidData;
        let own = trust
            .verify_chain(&local.issuer, &local.leaf, &local.identity, now()?)
            .map_err(|_| invalid)?;
        if own.key.encode() != local.key.public_key().encode() {
            return Err(invalid.into());
        }
        let verifier = Arc::new(Peer {
            trust: trust.clone(),
            expected: peer.clone(),
            issuer: local.issuer.clone(),
        });
        let key = Key(
            local.key,
            #[cfg(test)]
            None,
        );
        let certified =
            CertifiedKey::new(vec![local.leaf.into(), local.issuer.into()], Arc::new(key));
        let resolver = Arc::new(SingleCertAndKey::from(Arc::new(certified)));
        let mut provider = nucleus_tls_provider::ring_provider();
        provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
        provider.kx_groups = vec![&Hybrid];
        let versions = &[&rustls::version::TLS13];
        let mut connection: Connection = match role {
            Role::Client => {
                let mut cc = ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(versions)
                    .map_err(|_| invalid)?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_client_cert_resolver(resolver);
                cc.resumption = rustls::client::Resumption::disabled();
                cc.enable_sni = false;
                let name = super::mutual::PLACEHOLDER.try_into().map_err(|_| invalid)?;
                ClientConnection::new(Arc::new(cc), name)
                    .map_err(|_| invalid)?
                    .into()
            }
            Role::Server => {
                let mut sc = ServerConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(versions)
                    .map_err(|_| invalid)?
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(resolver);
                sc.send_tls13_tickets = 0;
                ServerConnection::new(Arc::new(sc))
                    .map_err(|_| invalid)?
                    .into()
            }
        };
        connection.complete_io(io)?;
        Self::bind(connection, trust, peer, now()?).map_err(|_| invalid.into())
    }

    /// Bind after a full handshake with all pending writes flushed. Supply trusted Unix seconds.
    pub(super) fn bind(
        connection: Connection,
        trust: Subscriber,
        peer: Identity,
        now: i64,
    ) -> Result<Self, Error> {
        if connection.is_handshaking()
            || connection.wants_write()
            || !matches!(
                connection.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
            || connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || connection.negotiated_cipher_suite().map(|s| s.suite())
                != Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
            || connection.negotiated_key_exchange_group().map(|g| g.name())
                != Some(rustls::NamedGroup::from(0x11ed_u16))
        {
            return Err(Error::Profile);
        }
        Self::check(&connection, &trust, &peer, now)?;
        Ok(Self {
            connection: Some(connection),
            trust,
            peer,
        })
    }

    fn check(
        connection: &Connection,
        trust: &Subscriber,
        peer: &Identity,
        now: i64,
    ) -> Result<(), Error> {
        let Some([leaf, issuer]) = connection.peer_certificates() else {
            return Err(Error::Profile);
        };
        crate::attestation::admit_composite_peer_launch(trust, issuer, leaf, peer, now)
            .map_err(|_| Error::Profile)
    }

    /// Feed encrypted records. No plaintext is returned here.
    pub fn read_tls(&mut self, input: &mut dyn Read) -> io::Result<usize> {
        let connection = self
            .connection
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected)?;
        let n = connection.read_tls(input)?;
        if let Err(err) = connection.process_new_packets() {
            self.connection = None;
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }
        Ok(n)
    }

    /// Drain encrypted protocol replies, including traffic key updates.
    pub fn write_tls(&mut self, output: &mut dyn Write) -> io::Result<usize> {
        self.connection
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected)?
            .write_tls(output)
    }

    fn admit(
        &self,
        connection: &Connection,
        authorize: impl FnOnce(&Identity) -> Option<i64>,
    ) -> io::Result<()> {
        let now = authorize(&self.peer).ok_or(io::ErrorKind::PermissionDenied)?;
        Self::check(connection, &self.trust, &self.peer, now)
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    }

    /// Send one nonempty chunk of at most 16 KiB to the same bounded blocking
    /// transport. Stage all records privately before the final policy and trust
    /// checks. A denial drops the session, leaving no queued data for write_tls.
    /// Admission covers this chunk only. A subsequent rotation cannot recall
    /// admitted bytes. On an output error discard the transport, since a prefix
    /// may have been written. The caller owns framing and transport flushing.
    pub fn send(
        &mut self,
        bytes: &[u8],
        output: &mut impl Write,
        authorize: impl FnOnce(&Identity) -> Option<i64>,
    ) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_CHUNK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut connection = self.connection.take().ok_or(io::ErrorKind::NotConnected)?;
        connection.writer().write_all(bytes)?;
        let mut records = Vec::new();
        while connection.wants_write() {
            if connection.write_tls(&mut records)? == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        if records.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.admit(&connection, authorize)?;
        output.write_all(&records)?;
        self.connection = Some(connection);
        Ok(())
    }

    /// Release at most 16 KiB per call. The policy callback supplies a fresh
    /// authorization decision and trusted Unix seconds, even for data buffered
    /// before a rotation. The final generation check in verify_chain is the
    /// admission point. No lock spans application code. Callers provide framing and
    /// message-level authorization separately.
    pub fn receive(
        &mut self,
        authorize: impl FnOnce(&Identity) -> Option<i64>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut connection = self.connection.take().ok_or(io::ErrorKind::NotConnected)?;
        let mut bytes = Zeroizing::new(vec![0; MAX_CHUNK]);
        let n = match connection.reader().read(&mut bytes) {
            Ok(n) => n,
            Err(err) => {
                if err.kind() == io::ErrorKind::WouldBlock {
                    self.connection = Some(connection);
                }
                return Err(err);
            }
        };
        bytes.truncate(n);
        if n > 0 {
            self.admit(&connection, authorize)?;
            self.connection = Some(connection);
        }
        Ok(bytes)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::composite::chain::{Validity, distribution::Publisher};
    use std::{os::unix::net::UnixStream, time::Duration};

    #[test]
    fn owned_verifiers_bind_each_role_and_recheck_buffered_plaintext()
    -> Result<(), Box<dyn std::error::Error>> {
        let id = |name| Identity::new("example.org", "ns", name);
        let at = now()?;
        let mut roots = Publisher::new("example.org", Validity::new(at - 5, at + 3600)?)?;
        let mut ca = roots.intermediate(Validity::new(at - 5, at + 1800)?)?;
        let mut issue = |identity: Identity| -> Result<Credentials, Error> {
            let key = Arc::new(SigningKey::generate()?);
            let leaf = ca.issue(
                &key.workload_csr(&identity)?,
                &identity,
                Validity::new(at - 5, at + 600)?,
            )?;
            Ok(Credentials {
                identity,
                key,
                leaf,
                issuer: ca.certificate().to_vec(),
            })
        };

        let mut wrong = issue(id("wrong"))?;
        wrong.key = Arc::new(SigningKey::generate()?);
        let mut untouched = io::Cursor::new(Vec::new());
        assert!(
            matches!(Session::authenticate(&mut untouched,Role::Client,wrong,roots.subscribe(),id("server")),Err(e) if e.kind()==io::ErrorKind::InvalidData)
        );
        assert!(untouched.into_inner().is_empty());

        for (client_peer, server_peer) in [
            ("wrong", "client"),
            ("server", "wrong"),
            ("server", "client"),
        ] {
            let (mut a, mut b) = UnixStream::pair()?;
            for socket in [&a, &b] {
                socket.set_read_timeout(Some(Duration::from_secs(5)))?;
                socket.set_write_timeout(Some(Duration::from_secs(5)))?;
            }
            let local = issue(id("server"))?;
            let client = issue(id("client"))?;
            let trust = roots.subscribe();
            let server = std::thread::spawn(move || {
                let result =
                    Session::authenticate(&mut b, Role::Server, local, trust, id(server_peer));
                result.map(|stream| (stream, b))
            });
            let client = Session::authenticate(
                &mut a,
                Role::Client,
                client,
                roots.subscribe(),
                id(client_peer),
            );
            if client_peer == "wrong" {
                assert!(client.is_err());
                drop(a);
                assert!(server.join().unwrap().is_err());
                continue;
            }
            let server = server.join().unwrap();
            if server_peer == "wrong" {
                assert!(server.is_err());
                continue;
            }
            let mut client = client?;
            let (mut server, mut b) = server?;
            client.send(b"first", &mut a, |peer| {
                (peer == &id("server")).then(|| now().unwrap())
            })?;
            server.read_tls(&mut b)?;
            let bytes = server.receive(|peer| (peer == &id("client")).then(|| now().unwrap()))?;
            assert_eq!(bytes.as_slice(), b"first");
            server.send(b"response", &mut b, |peer| {
                (peer == &id("client")).then(|| now().unwrap())
            })?;
            client.read_tls(&mut a)?;
            assert_eq!(client.receive(|_| now().ok())?.as_slice(), b"response");
            client.send(b"buffered", &mut a, |_| now().ok())?;
            server.read_tls(&mut b)?;
            let retired = now()?;
            let mut wire = Vec::new();
            let denied = client.send(b"late", &mut wire, |_| {
                roots.rotate(retired, retired, retired + 3600).unwrap();
                Some(retired)
            });
            assert_eq!(denied.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                client.write_tls(&mut wire).unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert!(wire.is_empty());
            assert_eq!(
                server.receive(|_| Some(retired)).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        Ok(())
    }
}
