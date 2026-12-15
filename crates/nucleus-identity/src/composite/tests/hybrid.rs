//! Experimental RFC 10024 group for isolated TLS tests only.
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
const POINT: usize = 97;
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

#[test]
fn hybrid_only() -> Result<(), Error> {
    assert!(!Hybrid.usable_for_version(ProtocolVersion::TLSv1_2));
    let client = Hybrid.start()?;
    assert!(client.hybrid_component().is_none());
    assert_eq!(client.pub_key().len(), 1665);
    let server = Hybrid.start_and_complete(client.pub_key())?;
    assert_eq!(server.pub_key.len(), 1665);
    let key = client.complete(&server.pub_key)?;
    assert_eq!(key.secret_bytes().len(), 80);
    assert!(key.secret_bytes() == server.secret.secret_bytes());
    Ok(())
}

#[test]
fn rejects_partial_noncanonical_and_invalid_points() -> Result<(), Error> {
    let client = Hybrid.start()?;
    let mut share = client.pub_key().to_vec();
    for n in [0, 97, 1568, 1664] {
        assert!(Hybrid.start_and_complete(&share[..n]).is_err());
        assert!(Hybrid.start()?.complete(&share[..n]).is_err());
    }
    share.push(0);
    assert!(Hybrid.start_and_complete(&share).is_err());
    share.pop();
    share[POINT..].fill(255);
    assert!(Hybrid.start_and_complete(&share).is_err());
    share.copy_from_slice(client.pub_key());
    share[1..POINT].fill(0);
    assert!(Hybrid.start_and_complete(&share).is_err());
    assert!(client.complete(&share).is_err());
    Ok(())
}

#[test]
fn modified_ciphertext_cannot_preserve_session_secret() -> Result<(), Error> {
    let client = Hybrid.start()?;
    let mut server = Hybrid.start_and_complete(client.pub_key())?;
    server.pub_key[POINT] ^= 1;
    let key = client.complete(&server.pub_key)?;
    assert!(key.secret_bytes()[..48] == server.secret.secret_bytes()[..48]);
    assert!(key.secret_bytes()[48..] != server.secret.secret_bytes()[48..]);
    Ok(())
}
