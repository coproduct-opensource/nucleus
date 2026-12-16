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
        // Only hello messages travel in clear handshake records.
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

#[path = "components.rs"]
mod components;

fn check(
    external: bool,
    roots: &Publisher,
    receiver: &Connection,
    role: &str,
    prior: &[u8],
    unrewritten: Option<&[u8]>,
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
    let signed = |label: &str, transcript: &[u8]| {
        let mut input = vec![0x20; 64];
        input.extend_from_slice(format!("TLS 1.3, {label} CertificateVerify\0").as_bytes());
        input.extend_from_slice(&Sha384::digest(transcript));
        input
    };
    let mut input = signed(role, prior);
    key.verify_strict(&input, b"", signature)?;
    if let Some(raw) = unrewritten {
        assert!(
            key.verify_strict(&signed(role, raw), b"", signature)
                .is_err()
        );
    }
    let other = if role == "client" { "server" } else { "client" };
    assert!(
        key.verify_strict(&signed(other, prior), b"", signature)
            .is_err()
    );
    if external {
        let mut changed = input.clone();
        *changed.last_mut().unwrap() ^= 1;
        let reflected = signed(other, prior);
        let raw = unrewritten.map(|t| signed(role, t));
        let mut invalid = vec![reflected.as_slice(), changed.as_slice()];
        if let Some(bytes) = raw.as_deref() {
            invalid.push(bytes);
        }
        let (_, cert) = x509_parser::parse_x509_certificate(leaf)?;
        components::check(
            &cert.public_key().subject_public_key.data,
            &input,
            signature,
            &invalid,
        )?;
    }
    *input.last_mut().unwrap() ^= 1;
    assert!(key.verify_strict(&input, b"", signature).is_err());
    Ok(())
}

#[test]
fn reconstruct_mutual_certificate_verify() -> ResultOf<()> {
    reconstruct(false, false)?;
    reconstruct(true, false)
}

#[test]
#[ignore = "requires OpenSSL with ML-DSA-87 and context-string support"]
fn openssl_mutual_certificate_verify_components() -> ResultOf<()> {
    reconstruct(false, true)?;
    reconstruct(true, true)
}

fn reconstruct(retry: bool, external: bool) -> ResultOf<()> {
    MESSAGES.take();
    let (roots, mut client, mut server) = connect(if retry {
        Case::RetryTranscript
    } else {
        Case::Transcript
    })?;
    if retry {
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
        assert!(client.is_handshaking() && server.is_handshaking());
    }
    transfer(&mut client, &mut server)?;
    transfer(&mut server, &mut client)?;
    transfer(&mut client, &mut server)?;
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let bytes = MESSAGES.take();
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::from(0x11ed_u16)
        );
    }
    let mut offset = 0;
    let mut prior = Vec::new();
    let mut signers = [(&client, "server"), (&server, "client")].into_iter();
    let retry_prefix: &[u8] = if retry { &[1, 2] } else { &[] };
    for &kind in retry_prefix
        .iter()
        .chain(&[1, 2, 8, 13, 11, 15, 20, 11, 15, 20])
    {
        let msg = &bytes[offset..];
        assert_eq!(msg[0], kind);
        let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
        let handshake = &msg[..4 + len];
        if kind == 15 {
            let (peer, role) = signers.next().unwrap();
            check(
                external,
                &roots,
                peer,
                role,
                &prior,
                retry.then_some(&bytes[..offset]),
                &handshake[4..],
            )?;
        }
        if retry && offset == 0 {
            // RFC 8446 §4.4.1 message_hash includes the ClientHello header.
            prior.extend_from_slice(&[254, 0, 0, 48]);
            prior.extend_from_slice(&Sha384::digest(handshake));
        } else {
            prior.extend_from_slice(handshake);
        }
        offset += handshake.len();
    }
    assert!(signers.next().is_none());
    assert_eq!(offset, bytes.len());
    Ok(())
}
