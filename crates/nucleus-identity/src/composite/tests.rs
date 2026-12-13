use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

// Public fields only, from the RFC 10073 [TestVectors] reference,
// lamps-wg/draft-composite-sigs at f0627ab, src/testvectors.json.
#[test]
fn ietf_vector_and_certificate() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("rfc10073.json")).unwrap();
    let decode = |key: &str| {
        STANDARD
            .decode(fixture.pointer(key).unwrap().as_str().unwrap())
            .unwrap()
    };
    let key_bytes = decode("/vector/pk");
    let key = PublicKey::decode(&key_bytes).unwrap();
    assert_eq!(key.encode(), key_bytes);
    let m = decode("/m");
    let ctx = decode("/ctx");
    let sig = decode("/vector/s");
    key.verify_strict(&m, b"", &sig).unwrap();
    key.verify_strict(&m, &ctx, &decode("/vector/sWithContext"))
        .unwrap();
    assert!(key.verify_strict(&m, &ctx, &sig).is_err());
    let mut cert = decode("/vector/x5c");
    key.verify_certificate_signature(&cert).unwrap();
    // Mutate only the unsigned outer AlgorithmIdentifier. The original TBS
    // still verifies mathematically, so the profile check must reject it.
    let mut wrong = cert.clone();
    let oid = [0x06, 8, 0x2b, 6, 1, 5, 5, 7, 6, 54];
    let offset = wrong.windows(oid.len()).rposition(|w| w == oid).unwrap();
    wrong[offset + oid.len() - 1] = 53;
    assert!(matches!(
        key.verify_certificate_signature(&wrong),
        Err(Error::Profile)
    ));
    cert.push(0);
    assert!(key.verify_certificate_signature(&cert).is_err());
}

#[test]
fn component_substitution_and_stripping() {
    let a = SigningKey::generate().unwrap();
    let b = SigningKey::generate().unwrap();
    let key = a.public_key();
    let m = b"binding";
    let sig = a.sign(m, b"").unwrap();
    let other = b.sign(m, b"").unwrap();
    key.verify_strict(m, b"", &sig).unwrap();
    let ctx = [1; 255];
    key.verify_strict(m, &ctx, &a.sign(m, &ctx).unwrap())
        .unwrap();
    let mut substituted = key.encode();
    substituted[..PQ_KEY].copy_from_slice(&b.public_key().encode()[..PQ_KEY]);
    assert!(
        PublicKey::decode(&substituted)
            .unwrap()
            .verify_strict(m, b"", &sig)
            .is_err()
    );
    let (pq, ec) = sig.split_at(PQ_SIG);
    let (pq2, ec2) = other.split_at(PQ_SIG);
    assert!(key.verify_strict(m, b"", pq).is_err());
    assert!(key.verify_strict(m, b"", ec).is_err());
    assert!(key.verify_strict(m, b"", &[pq, ec2].concat()).is_err());
    assert!(key.verify_strict(m, b"", &[pq2, ec].concat()).is_err());
    assert!(
        key.verify_strict(m, b"", &[sig.as_slice(), &[0]].concat())
            .is_err()
    );
    assert!(key.verify_strict(b"changed", b"", &sig).is_err());
    assert!(a.sign(m, &[0; 256]).is_err());
    assert!(PublicKey::decode(&key.encode()[..PQ_KEY]).is_err());
}

// Public-only reverse interop fixture. BC generated a fresh composite pair,
// requested a critical URI SAN (empty subject), and signed the ASCII message
// using its native composite Signature provider with the default empty context.
#[test]
fn bouncy_castle_csr_and_signature() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("bc187.json")).unwrap();
    let decode = |field: &str| STANDARD.decode(fixture[field].as_str().unwrap()).unwrap();
    let id = crate::Identity::new("example.org", "ns", "worker");
    let csr = decode("csr");
    let key = PublicKey::verify_workload_csr(&csr, &id).unwrap();
    let sig = decode("signature");
    key.verify_strict(b"interop", b"", &sig).unwrap();
    assert!(key.verify_strict(b"interop!", b"", &sig).is_err());
    assert!(key.verify_strict(b"interop", b"other", &sig).is_err());
    let mut issuer =
        chain::Root::generate("example.org", chain::Validity::new(10, 1000).unwrap()).unwrap();
    let mut ca = issuer
        .intermediate(chain::Validity::new(20, 900).unwrap())
        .unwrap();
    let leaf = ca
        .issue(&csr, &id, chain::Validity::new(30, 600).unwrap())
        .unwrap();
    let accepted = issuer
        .anchor()
        .verify_chain(ca.certificate(), &leaf, &id, 31)
        .unwrap();
    assert_eq!(accepted.encode(), key.encode());
}

mod handshake;
mod hybrid;
#[cfg(unix)]
mod openssl;
