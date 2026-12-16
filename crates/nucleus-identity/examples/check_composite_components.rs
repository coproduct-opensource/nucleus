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
#[path = "../src/composite/tests/handshake/components.rs"]
mod components;
use x509_parser::parse_x509_certificate;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn check(issuer: &[u8], der: &[u8]) -> Result<()> {
    let (_, ca) = parse_x509_certificate(issuer)?;
    let (_, cert) = parse_x509_certificate(der)?;
    components::check(
        &ca.public_key().subject_public_key.data,
        cert.tbs_certificate.as_ref(),
        &cert.signature_value.data,
        &[],
    )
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
