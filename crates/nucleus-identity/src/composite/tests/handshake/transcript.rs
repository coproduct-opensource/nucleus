//! Rebuild RFC 8446 sections 4.4.1 and 4.4.3 from the received handshake
//! messages, without using rustls's transcript or signer inputs.
use super::{Case, Connection, Error, Identity, Publisher, ResultOf, SCHEME, UnixTime, connect};
use rustls::{
    CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, SupportedCipherSuite,
    Tls13CipherSuite,
    crypto::{cipher::*, ring::cipher_suite::TLS13_AES_256_GCM_SHA384},
};
use sha2::{Digest, Sha384};
use std::{cell::RefCell, sync::LazyLock};

// Only the synchronous test connections use this suite. Copy handshake bytes
// after authentication. No key log, application payloads or filesystem output.
thread_local! {
    static MESSAGES: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}
fn record(bytes: &[u8]) {
    MESSAGES.with_borrow_mut(|buf| buf.extend_from_slice(bytes));
}
fn base() -> &'static Tls13CipherSuite {
    TLS13_AES_256_GCM_SHA384.tls13().unwrap()
}
pub(super) fn suite() -> SupportedCipherSuite {
    static SUITE: LazyLock<Tls13CipherSuite> = LazyLock::new(|| {
        let s = base();
        Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: s.common.suite,
                hash_provider: s.common.hash_provider,
                confidentiality_limit: s.common.confidentiality_limit,
            },
            hkdf_provider: s.hkdf_provider,
            aead_alg: &Observer,
            quic: None,
        }
    });
    SupportedCipherSuite::Tls13(&SUITE)
}
struct Observer;
impl Tls13AeadAlgorithm for Observer {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        base().aead_alg.encrypter(key, iv)
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Received(base().aead_alg.decrypter(key, iv)))
    }
    fn key_len(&self) -> usize {
        base().aead_alg.key_len()
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        base().aead_alg.extract_keys(key, iv)
    }
}
struct Received(Box<dyn MessageDecrypter>);
impl MessageDecrypter for Received {
    fn decrypt<'a>(
        &mut self,
        msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let plain = self.0.decrypt(msg, seq)?;
        if plain.typ == ContentType::Handshake {
            record(plain.payload);
        }
        Ok(plain)
    }
}

fn transfer(sender: &mut Connection, receiver: &mut Connection) -> ResultOf<()> {
    let mut wire = Vec::new();
    while sender.wants_write() {
        sender.write_tls(&mut wire)?;
    }
    let mut input = wire.as_slice();
    while !input.is_empty() {
        let len = usize::from(u16::from_be_bytes([input[3], input[4]]));
        let (mut frame, rest) = input.split_at(5 + len);
        // Only the two hellos travel in clear handshake records.
        if frame[0] == u8::from(ContentType::Handshake) {
            record(&frame[5..]);
        }
        while !frame.is_empty() {
            assert_ne!(receiver.read_tls(&mut frame)?, 0);
            receiver.process_new_packets()?;
        }
        input = rest;
    }
    Ok(())
}

fn check(
    roots: &Publisher,
    receiver: &Connection,
    role: &str,
    prior: &[u8],
    body: &[u8],
) -> ResultOf<()> {
    assert_eq!(u16::from_be_bytes([body[0], body[1]]), u16::from(SCHEME));
    let signature = &body[4..];
    assert_eq!(
        usize::from(u16::from_be_bytes([body[2], body[3]])),
        signature.len()
    );
    let [leaf, ca] = receiver.peer_certificates().unwrap() else {
        return Err("unexpected chain".into());
    };
    let expected = Identity::new("example.org", "ns", role);
    let key = roots
        .subscribe()
        .verify_chain(ca, leaf, &expected, UnixTime::now().as_secs().try_into()?)?
        .key;
    let signed = |label: &str| {
        let mut input = vec![0x20; 64];
        input.extend_from_slice(format!("TLS 1.3, {label} CertificateVerify\0").as_bytes());
        input.extend_from_slice(&Sha384::digest(prior));
        input
    };
    let mut input = signed(role);
    key.verify_strict(&input, b"", signature)?;
    let other = if role == "client" { "server" } else { "client" };
    assert!(key.verify_strict(&signed(other), b"", signature).is_err());
    *input.last_mut().unwrap() ^= 1;
    assert!(key.verify_strict(&input, b"", signature).is_err());
    Ok(())
}

#[test]
fn reconstruct_mutual_certificate_verify() -> ResultOf<()> {
    MESSAGES.take();
    let (roots, mut client, mut server) = connect(Case::Transcript)?;
    transfer(&mut client, &mut server)?;
    transfer(&mut server, &mut client)?;
    transfer(&mut client, &mut server)?;
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let bytes = MESSAGES.take();
    // No resumption, HelloRetryRequest or post-handshake authentication.
    // Reassemble across record boundaries and hash complete handshake headers.
    let mut offset = 0;
    for (i, kind) in [1, 2, 8, 13, 11, 15, 20, 11, 15, 20]
        .into_iter()
        .enumerate()
    {
        let msg = &bytes[offset..];
        assert_eq!(msg[0], kind);
        let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
        let body = &msg[4..4 + len];
        if i == 5 {
            check(&roots, &client, "server", &bytes[..offset], body)?;
        } else if i == 8 {
            check(&roots, &server, "client", &bytes[..offset], body)?;
        }
        offset += 4 + len;
    }
    assert_eq!(offset, bytes.len());
    Ok(())
}
