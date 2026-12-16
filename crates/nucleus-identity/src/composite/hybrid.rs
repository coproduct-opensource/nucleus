//! Experimental RFC 10024 group confined to the opt-in composite profile.
use ml_kem::{
    kem::{Decapsulate, Generate, KeyExport, TryKeyInit},
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
};
use rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
        ring::kx_group::SECP384R1,
    },
};
use zeroize::Zeroize;

// Decode the wire ID so rustls versions that recognize the group compare it canonically.
fn hybrid_group() -> NamedGroup {
    NamedGroup::from(0x11ed_u16)
}
pub(super) const POINT: usize = 97;
const SHARE: usize = POINT + 1568;
const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[derive(Debug)]
pub(super) struct Hybrid;
struct Client {
    ec: Box<dyn ActiveKeyExchange>,
    kem: DecapsulationKey,
    share: Vec<u8>,
}

fn split(share: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != SHARE || share[0] != 4 {
        return Err(INVALID);
    }
    Ok(share.split_at(POINT))
}

fn combine(ec: SharedSecret, kem: &mut ml_kem::SharedKey) -> SharedSecret {
    let mut secret = Vec::with_capacity(80);
    secret.extend_from_slice(ec.secret_bytes());
    secret.extend_from_slice(kem);
    kem.as_mut_slice().zeroize();
    secret.into()
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        hybrid_group()
    }
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let ec = SECP384R1.start()?;
        let kem = DecapsulationKey::try_generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let mut share = Vec::with_capacity(SHARE);
        share.extend_from_slice(ec.pub_key());
        share.extend_from_slice(&kem.encapsulation_key().to_bytes());
        Ok(Box::new(Client { ec, kem, share }))
    }
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (point, key) = split(peer)?;
        let ek = EncapsulationKey::new_from_slice(key).map_err(|_| INVALID)?;
        let ec = SECP384R1.start_and_complete(point)?;
        let mut coins = ml_kem::B32::try_generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ciphertext, mut ss) = ek.encapsulate_deterministic(&coins);
        coins.as_mut_slice().zeroize();
        let mut pub_key = ec.pub_key;
        pub_key.extend_from_slice(&ciphertext);
        Ok(CompletedKeyExchange {
            group: hybrid_group(),
            pub_key,
            secret: combine(ec.secret, &mut ss),
        })
    }
}

impl ActiveKeyExchange for Client {
    fn group(&self) -> NamedGroup {
        hybrid_group()
    }
    fn pub_key(&self) -> &[u8] {
        &self.share
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (point, ciphertext) = split(peer)?;
        let ec = self.ec.complete(point)?;
        let mut ss = self
            .kem
            .decapsulate_slice(ciphertext)
            .map_err(|_| INVALID)?;
        Ok(combine(ec, &mut ss))
    }
}
