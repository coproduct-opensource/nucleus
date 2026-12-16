//! Cross-check both component signatures with OpenSSL 3.5+.
//! This exercises primitives, not native composite path building or TLS.
//! All private keys stay in memory. Only public material reaches the CLI.
use nucleus_identity::{
    Identity,
    composite::{
        SigningKey,
        chain::{Root, Validity},
    },
};
use sha2::{Digest, Sha512};
use std::{fs, process::Command};
use x509_parser::parse_x509_certificate;
use yasna::models::ObjectIdentifier;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn spki(key: &[u8], oids: &[&[u64]]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|s| {
            s.next().write_sequence(|alg| {
                for arcs in oids {
                    alg.next().write_oid(&ObjectIdentifier::from_slice(arcs));
                }
            });
            s.next().write_bitvec_bytes(key, key.len() * 8);
        })
    })
}

fn check(issuer: &[u8], der: &[u8]) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, ca) = parse_x509_certificate(issuer)?;
    let (_, cert) = parse_x509_certificate(der)?;
    let (pq, ec) = ca.public_key().subject_public_key.data.split_at(2592);
    let (pq_sig, ec_sig) = cert.signature_value.data.split_at(4627);
    const LABEL: &str = "COMPSIG-MLDSA87-ECDSA-P521-SHA512";
    let mut input = b"CompositeAlgorithmSignatures2025".to_vec();
    input.extend_from_slice(LABEL.as_bytes());
    input.push(0);
    input.extend_from_slice(&Sha512::digest(cert.tbs_certificate.as_ref()));
    fs::write(dir.path().join("input"), &input)?;
    let context = format!("context-string:{LABEL}");
    for (public, signature, flags) in [
        (
            spki(pq, &[&[2, 16, 840, 1, 101, 3, 4, 3, 19]]),
            pq_sig,
            ["-pkeyopt", context.as_str()],
        ),
        (
            spki(ec, &[&[1, 2, 840, 10045, 2, 1], &[1, 3, 132, 0, 35]]),
            ec_sig,
            ["-digest", "sha512"],
        ),
    ] {
        fs::write(dir.path().join("public.der"), public)?;
        fs::write(dir.path().join("sig"), signature)?;
        let verify = || {
            Command::new("openssl")
                .current_dir(dir.path())
                .args([
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    "public.der",
                    "-keyform",
                    "DER",
                    "-rawin",
                    "-in",
                    "input",
                    "-sigfile",
                    "sig",
                ])
                .args(flags)
                .output()
        };
        let positive = verify()?;
        if !positive.status.success() {
            return Err(format!("verification failed: {positive:?}").into());
        }
        let mut altered = signature.to_vec();
        *altered.last_mut().ok_or("empty signature")? ^= 1;
        fs::write(dir.path().join("sig"), altered)?;
        if verify()?.status.success() {
            return Err("accepted altered signature".into());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let window = Validity::new(now, now + 3600)?;
    let mut root = Root::generate("example.org", window)?;
    let anchor = root.anchor();
    let mut ca = root.intermediate(window)?;
    let id = Identity::new("example.org", "ns", "worker");
    let csr = SigningKey::generate()?.workload_csr(&id)?;
    let leaf = ca.issue(&csr, &id, window)?;
    anchor.verify_chain(ca.certificate(), &leaf, &id, now)?;
    check(anchor.certificate(), anchor.certificate())?;
    check(anchor.certificate(), ca.certificate())?;
    check(ca.certificate(), &leaf)?;
    println!("OpenSSL accepted six component signatures and rejected all six altered signatures.");
    Ok(())
}
