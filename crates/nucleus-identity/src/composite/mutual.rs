//! Private experimental rustls profile. SPIFFE identity is pinned independently of DNS.
use super::{SigningKey, chain::distribution::Subscriber};
use crate::Identity;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureAlgorithm,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    sign::Signer,
};
use std::{fmt, sync::Arc};

// Private use only. draft-ietf-tls-composite-mldsa-00 does not assign this value.
pub(super) const PLACEHOLDER: &str = "server.example.org";
pub(super) const SCHEME: SignatureScheme = SignatureScheme::Unknown(0xfe54);
pub(super) const INVALID: Error =
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    StripMlDsa,
    StripP521,
    ReplaceMlDsa,
    ReplaceP521,
    ReplaceBoth,
    TrailingByte,
}

#[derive(Clone)]
pub(super) struct Key(
    pub(super) Arc<SigningKey>,
    #[cfg(test)] pub(super) Option<Fault>,
);
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Experimental composite key")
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
        #[cfg(not(test))]
        return Ok(signature);
        #[cfg(test)]
        {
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
}

pub(super) struct Peer {
    pub(super) trust: Subscriber,
    pub(super) expected: Identity,
    pub(super) issuer: Vec<u8>,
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
        if name.to_str() != PLACEHOLDER || !ocsp.is_empty() {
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
