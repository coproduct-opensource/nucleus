//! Experimental RFC 10073 primitives, closed chains and opt-in inbound checks.
//! No TLS provider registration or production activation.
//! A key has a single purpose. Component private keys never cross this API.
pub mod chain;
mod enrollment;
mod hybrid;
pub mod inbound;
mod mutual;
use ml_dsa::{
    Generate, Keypair, MlDsa87,
    signature::{DigestSigner, DigestVerifier},
};
use p521::ecdsa;
use sha2::{Digest, Sha512};

pub const OID: &str = "1.3.6.1.5.5.7.6.54";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P521-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const PQ_KEY: usize = 2592;
const PQ_SIG: usize = 4627;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("component key generation failed")]
    Entropy,
    #[error("composite context exceeds 255 bytes")]
    Context,
    #[error("composite key encoding rejected")]
    Key,
    #[error("composite signing component already allocated")]
    ReusedComponent,
    #[error("issuing generation retired or publisher closed")]
    RetiredIssuer,
    #[error("signing registry unavailable or inconsistent")]
    Registry,
    #[error("composite signature rejected")]
    Signature,
    #[error("unexpected certificate signature profile")]
    Profile,
}

fn representative(message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u8::try_from(context.len()).map_err(|_| Error::Context)?;
    let digest = Sha512::digest(message);
    Ok([PREFIX, LABEL, &[len], context, digest.as_slice()].concat())
}

pub struct SigningKey {
    pq: ml_dsa::SigningKey<MlDsa87>,
    ec: ecdsa::SigningKey,
}

impl SigningKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self {
            pq: ml_dsa::SigningKey::try_generate().map_err(|_| Error::Entropy)?,
            ec: ecdsa::SigningKey::try_generate().map_err(|_| Error::Entropy)?,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            pq: self.pq.verifying_key(),
            ec: *self.ec.verifying_key(),
        }
    }

    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        let input = representative(message, context)?;
        let pq = self
            .pq
            .expanded_key()
            .sign_deterministic(&input, LABEL)
            .map_err(|_| Error::Signature)?;
        let ec: ecdsa::Signature = self
            .ec
            .try_sign_digest(|h: &mut Sha512| {
                h.update(&input);
                Ok(())
            })
            .map_err(|_| Error::Signature)?;
        Ok([pq.encode().as_slice(), ec.to_der().as_bytes()].concat())
    }
}

pub struct PublicKey {
    pq: ml_dsa::VerifyingKey<MlDsa87>,
    ec: ecdsa::VerifyingKey,
}

impl PublicKey {
    /// SubjectPublicKey BIT STRING contents, excluding the unused-bits count.
    pub fn encode(&self) -> Vec<u8> {
        [
            self.pq.encode().as_slice(),
            self.ec.to_sec1_point(false).as_bytes(),
        ]
        .concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (pq, ec) = bytes.split_at_checked(PQ_KEY).ok_or(Error::Key)?;
        if ec.len() != 133 || ec.first() != Some(&4) {
            return Err(Error::Key);
        }
        Ok(Self {
            pq: ml_dsa::VerifyingKey::decode(pq.try_into().map_err(|_| Error::Key)?),
            ec: ecdsa::VerifyingKey::from_sec1_bytes(ec).map_err(|_| Error::Key)?,
        })
    }

    pub fn verify_strict(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let input = representative(message, context)?;
        let (pq, der) = signature.split_at_checked(PQ_SIG).ok_or(Error::Signature)?;
        let ec = ecdsa::Signature::from_der(der).map_err(|_| Error::Signature)?;
        if ec.to_der().as_bytes() != der {
            return Err(Error::Signature);
        }
        let pq = ml_dsa::Signature::decode(pq.try_into().map_err(|_| Error::Signature)?)
            .ok_or(Error::Signature)?;
        if !self.pq.verify_with_context(&input, LABEL, &pq) {
            return Err(Error::Signature);
        }
        self.ec
            .verify_digest(
                |h: &mut Sha512| {
                    h.update(&input);
                    Ok(())
                },
                &ec,
            )
            .map_err(|_| Error::Signature)
    }

    /// Verify the exact signed bytes with this issuer key. Path, identities,
    /// validity, extensions, and trust anchors remain the caller's responsibility.
    pub fn verify_certificate_signature(&self, der: &[u8]) -> Result<(), Error> {
        let (rest, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| Error::Profile)?;
        if !rest.is_empty()
            || cert.signature_value.unused_bits != 0
            || [&cert.signature_algorithm, &cert.tbs_certificate.signature]
                .iter()
                .any(|a| a.algorithm.to_id_string() != OID || a.parameters.is_some())
        {
            return Err(Error::Profile);
        }
        self.verify_strict(
            cert.tbs_certificate.as_ref(),
            b"",
            &cert.signature_value.data,
        )
    }
}

#[cfg(test)]
mod tests;
