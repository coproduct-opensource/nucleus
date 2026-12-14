#![cfg(all(unix, feature = "experimental-composite-svid"))]

// The child owns the signing keys, clock, expected identity and live subscriber.
// Only public bundle copies cross the inherited socket. JSON is a test fixture.
use nucleus_identity::{
    Identity,
    composite::{
        SigningKey,
        chain::{
            Validity,
            distribution::{Bundle, Publisher, VerifiedBy},
        },
    },
};
use std::{
    io::{self, Read, Write},
    os::fd::{AsFd, OwnedFd},
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    time::Duration,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn send(mut to: impl Write, b: &Bundle) -> TestResult {
    let bytes = serde_json::to_vec(&(b.generation, &b.trust_domain, b.refresh_by, &b.der))?;
    to.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    to.write_all(&bytes)?;
    Ok(())
}

fn receive(mut from: impl Read) -> TestResult<Bundle> {
    let mut len = [0; 4];
    from.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    assert!(len <= 256 * 1024);
    let mut bytes = vec![0; len];
    from.read_exact(&mut bytes)?;
    let (generation, trust_domain, refresh_by, der) = serde_json::from_slice(&bytes)?;
    Ok(Bundle {
        generation,
        trust_domain,
        refresh_by,
        der,
    })
}

fn verifier() -> TestResult {
    let socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let id = Identity::new("example.org", "ns", "worker");
    let valid = Validity::new(100, 800)?;
    let mut roots = Publisher::new("example.org", Validity::new(10, 1000)?)?;
    let sub = roots.subscribe();
    let mut old = roots.intermediate(valid)?;
    let before = old.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, valid)?;
    roots.rotate(100, 200, 1200)?;
    let mut ca = roots.intermediate(valid)?;
    let leaf = ca.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, valid)?;
    let check = |b: &Bundle, now| sub.verify_with_bundle(b, ca.certificate(), &leaf, &id, now);

    send(&socket, &sub.bundle(199)?)?;
    let overlap = receive(&socket)?;
    assert_eq!(
        sub.verify_with_bundle(&overlap, old.certificate(), &before, &id, 199)?
            .by,
        VerifiedBy::Retiring { until: 200 }
    );
    assert_eq!(check(&overlap, 199)?.by, VerifiedBy::Current);

    // The only observation at the deadline is a rejected stale copy.
    assert!(check(&receive(&socket)?, 200).is_err());
    assert!(check(&overlap, 199).is_err());
    send(&socket, &sub.bundle(200)?)?;
    for _ in 0..4 {
        assert!(check(&receive(&socket)?, 200).is_err());
    }
    let current = receive(&socket)?;
    assert_eq!(check(&current, 200)?.by, VerifiedBy::Current);
    assert!(
        sub.verify_with_bundle(&current, old.certificate(), &before, &id, 200)
            .is_err()
    );
    assert!(
        sub.verify_with_bundle(&current, ca.certificate(), &before, &id, 200)
            .is_err()
    );
    drop(roots);
    assert!(check(&current, 200).is_err());
    Ok(())
}

fn cache(mut socket: UnixStream) -> TestResult {
    let mut stale = receive(&socket)?;
    send(&mut socket, &stale)?;
    send(&mut socket, &stale)?;
    let mut current = receive(&socket)?;
    assert_eq!(current.generation, stale.generation);
    assert!(stale.der.starts_with(&current.der) && stale.der.len() > current.der.len());
    stale.refresh_by = current.refresh_by;
    send(&mut socket, &stale)?;
    current.generation -= 1;
    send(&mut socket, &current)?;
    current.generation += 1;
    current.trust_domain.push('x');
    send(&mut socket, &current)?;
    current.trust_domain.pop();
    current.refresh_by += 1;
    send(&mut socket, &current)?;
    current.refresh_by -= 1;
    send(socket, &current)
}

#[test]
fn stale_bundle_across_processes() -> TestResult {
    const CHILD: &str = "NUCLEUS_TEST_BUNDLE_VERIFIER";
    if std::env::var_os(CHILD).is_some() {
        return verifier();
    }
    let (client, server) = UnixStream::pair()?;
    for stream in [&client, &server] {
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.set_write_timeout(Some(Duration::from_secs(20)))?;
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "stale_bundle_across_processes", "--nocapture"])
        .env(CHILD, "1")
        .stdin(Stdio::from(OwnedFd::from(server)))
        .spawn()?;
    let result = cache(client);
    assert!(child.wait()?.success());
    result
}

#[test]
fn failed_cache_refresh_fences_idle_readers_across_later_rotations() -> TestResult {
    let id = Identity::new("example.org", "ns", "worker");
    let validity = Validity::new(100, 800)?;
    let mut roots = Publisher::new("example.org", Validity::new(10, 1000)?)?;
    let idle = roots.subscribe();
    let source = roots.subscribe();
    let mut old = roots.intermediate(validity)?;
    let first = old.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, validity)?;
    roots.rotate(100, 200, 1200)?;
    let mut second = roots.intermediate(validity)?;
    let next = second.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, validity)?;
    let overlap = source.bundle(199)?;
    let (cache, rx) = tokio::sync::watch::channel(source.bundle(199)?);
    let reader = roots.subscribe_with_cache(rx);
    let check_old = |now| reader.verify_chain(old.certificate(), &first, &id, now);
    let check_next = |now| reader.verify_chain(second.certificate(), &next, &id, now);
    assert_eq!(check_old(199)?.by, VerifiedBy::Retiring { until: 200 });
    assert_eq!(check_next(199)?.by, VerifiedBy::Current);

    // No successful read observes the deadline. Even a different subscriber
    // with the original exact snapshot must reject a backdated decision.
    assert!(check_next(200).is_err());
    assert!(
        idle.verify_with_bundle(&overlap, old.certificate(), &first, &id, 199)
            .is_err()
    );
    cache.send_replace(source.bundle(200)?);
    assert_eq!(check_next(200)?.by, VerifiedBy::Current);
    assert!(check_old(200).is_err());

    // The next overlap can admit only its immediate predecessor.
    roots.rotate(200, 300, 1400)?;
    assert!(check_next(200).is_err());
    cache.send_replace(source.bundle(200)?);
    assert_eq!(check_next(200)?.by, VerifiedBy::Retiring { until: 300 });
    assert!(check_old(200).is_err());

    roots.rotate(300, 300, 1600)?;
    cache.send_replace(source.bundle(300)?);
    assert!(check_old(300).is_err());
    assert!(check_next(300).is_err());
    let current = Validity::new(300, 800)?;
    let mut ca = roots.intermediate(current)?;
    let leaf = ca.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, current)?;
    assert_eq!(
        reader.verify_chain(ca.certificate(), &leaf, &id, 300)?.by,
        VerifiedBy::Current
    );
    Ok(())
}
