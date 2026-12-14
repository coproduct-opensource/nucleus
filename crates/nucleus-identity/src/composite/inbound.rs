//! Opt-in inbound half of an already authenticated, experimental mTLS stream.
//! The trusted caller must establish mutual proof of possession using the
//! composite verifier, disable early data and resumption, and supply the
//! expected SPIFFE identity independently. A rustls Connection cannot attest
//! which verifier built it. This adapter neither creates nor registers one.

use super::{Error, chain::distribution::Subscriber};
use crate::Identity;
use rustls::{Connection, HandshakeKind, ProtocolVersion};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

/// Own the connection so application reads cannot bypass a fresh decision.
/// On denial or a protocol error the connection is discarded. Use one
/// instance per authenticated stream. Callers must serialize any subsequent
/// application effects with their own policy and revocation mechanism.
pub struct Inbound {
    connection: Option<Connection>,
    trust: Subscriber,
    peer: Identity,
}

impl Inbound {
    /// Bind after a full handshake with all pending writes flushed. Supply trusted Unix seconds.
    pub fn bind(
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
                != Some(rustls::NamedGroup::Unknown(0x11ed))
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
        trust.verify_chain(issuer, leaf, peer, now)?;
        Ok(())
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
        let mut bytes = Zeroizing::new(vec![0; 16 * 1024]);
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
            let now = authorize(&self.peer).ok_or(io::ErrorKind::PermissionDenied)?;
            Self::check(&connection, &self.trust, &self.peer, now)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            self.connection = Some(connection);
        }
        Ok(bytes)
    }
}
