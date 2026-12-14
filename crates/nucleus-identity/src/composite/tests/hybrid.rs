pub(super) use crate::composite::hybrid::Hybrid;
use crate::composite::hybrid::POINT;
use rustls::{Error, ProtocolVersion, crypto::SupportedKxGroup};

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
