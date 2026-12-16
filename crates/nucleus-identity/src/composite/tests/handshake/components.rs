use sha2::{Digest, Sha512};
use std::{fs, process::Command};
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

const LABEL: &str = "COMPSIG-MLDSA87-ECDSA-P521-SHA512";
fn input(message: &[u8]) -> Vec<u8> {
    let mut input = b"CompositeAlgorithmSignatures2025".to_vec();
    input.extend_from_slice(LABEL.as_bytes());
    input.push(0);
    input.extend_from_slice(&Sha512::digest(message));
    input
}
pub fn check(key: &[u8], message: &[u8], sig: &[u8], invalid: &[&[u8]]) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (pq, ec) = key.split_at_checked(2592).ok_or("short public key")?;
    let (pq_sig, ec_sig) = sig.split_at_checked(4627).ok_or("short signature")?;
    let exe = std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into());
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
            Command::new(&exe)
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
        fs::write(dir.path().join("input"), input(message))?;
        let positive = verify()?;
        if !positive.status.success() {
            return Err(format!("verification failed: {positive:?}").into());
        }
        let mut altered = signature.to_vec();
        *altered.last_mut().ok_or("empty signature")? ^= 1;
        fs::write(dir.path().join("sig"), altered)?;
        let reject = || -> Result<()> {
            let out = verify()?;
            if out.status.code() != Some(1)
                || !out.stdout.starts_with(b"Signature Verification Failure")
            {
                return Err(format!("expected explicit signature rejection: {out:?}").into());
            }
            Ok(())
        };
        reject()?;
        fs::write(dir.path().join("sig"), signature)?;
        for wrong in invalid {
            fs::write(dir.path().join("input"), input(wrong))?;
            reject()?;
        }
    }
    Ok(())
}
