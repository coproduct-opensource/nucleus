//! Five warmups and fifty single-threaded full, immediate root rotations by default.
//! Pass `--durable` on Unix with experimental-durable-svid to include registry writes.
//! Synthetic Unix timestamps isolate the operation from wall-clock changes.
//! Each iteration also mints a new intermediate, key and workload CSR, issues
//! the certificate, verifies the path and compares the returned public key.
use nucleus_identity::{
    Identity,
    composite::{
        SigningKey,
        chain::{Validity, distribution::Publisher},
    },
};
use std::time::Instant;
fn report(label: &str, mut values: Vec<u128>) {
    values.sort();
    let n = values.len();
    println!(
        "{label} n={n} p50={} p95={} max={}",
        values[n.div_ceil(2) - 1],
        values[(n * 95).div_ceil(100) - 1],
        values[n - 1]
    );
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let durable = args.next_if(|arg| arg == "--durable").is_some();
    let samples = args.next().as_deref().unwrap_or("50").parse::<u32>()?;
    // The last intermediate must expire before the fixed root expiry.
    if !(1..=3900).contains(&samples) || args.next().is_some() {
        return Err("usage: benchmark_composite_rotation [--durable] [1..3900]".into());
    }
    let validity = Validity::new(10, 5000)?;
    if durable {
        #[cfg(all(unix, feature = "experimental-durable-svid"))]
        {
            use nucleus_identity::composite::chain::registry::SigningRegistry;
            use std::os::unix::fs::MetadataExt;
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("registry.redb");
            let history = SigningRegistry::initialize(&path, "example.org")?;
            let id = history.id();
            measure(Publisher::with_registry(history, validity)?, samples)?;
            // All publisher handles have dropped. Recovery is outside the rotation clock.
            let metadata = path.metadata()?;
            let start = Instant::now();
            let reopened = SigningRegistry::open(&path, "example.org", id)?;
            let elapsed = start.elapsed().as_micros();
            assert_eq!(reopened.id(), id);
            println!(
                "registry_bytes={} allocated_bytes={} reopen_us={elapsed}",
                metadata.len(),
                metadata.blocks() * 512
            );
            return Ok(());
        }
        #[cfg(not(all(unix, feature = "experimental-durable-svid")))]
        return Err("--durable requires Unix and experimental-durable-svid".into());
    }
    measure(Publisher::new("example.org", validity)?, samples)
}

fn measure(mut p: Publisher, samples: u32) -> Result<(), Box<dyn std::error::Error>> {
    let s = p.subscribe();
    let id = Identity::new("example.org", "ns", "worker");
    let (mut issued, mut verified, mut sizes, mut roots, mut rotated) =
        (vec![], vec![], vec![], vec![], vec![]);
    for t in 100..105 + i64::from(samples) {
        let begin = Instant::now();
        p.rotate(t, t, 5000)?;
        let root = begin.elapsed().as_micros();
        let mut ca = p.intermediate(Validity::new(t, t + 900)?)?;
        let key = SigningKey::generate()?;
        let csr = key.workload_csr(&id)?;
        let start = Instant::now();
        let leaf = ca.issue(&csr, &id, Validity::new(t, t + 300)?)?;
        let issue = start.elapsed().as_micros();
        let start = Instant::now();
        let result = s.verify_chain(ca.certificate(), &leaf, &id, t)?;
        let verify = start.elapsed().as_micros();
        assert_eq!(result.key.encode(), key.public_key().encode());
        let elapsed = begin.elapsed().as_micros();
        if t >= 105 {
            roots.push(root);
            issued.push(issue);
            verified.push(verify);
            sizes.push(leaf.len() as u128);
            rotated.push(elapsed);
        }
    }
    println!(
        "complete_rollovers_per_s={:.3}",
        f64::from(samples) * 1_000_000.0 / rotated.iter().sum::<u128>() as f64
    );
    report("root_rotation_us", roots);
    report("leaf_issuance_us", issued);
    report("verify_us", verified);
    report("leaf_bytes", sizes);
    report("complete_rollover_us", rotated);
    Ok(())
}
