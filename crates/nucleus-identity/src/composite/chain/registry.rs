//! Optional, single-host signing history. The caller owns a trusted, stable
//! directory and pins the registry ID outside it. Never roll back or clone
//! the database. This layer cannot detect restoration of an older valid file.
use super::{Error, Identity};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("svid-v2");
const GENERATION: TableDefinition<&str, u64> = TableDefinition::new("publisher-generation-v2");
const USED: TableDefinition<&[u8], ()> = TableDefinition::new("signing-components-v1");

fn storage<T, E>(result: Result<T, E>) -> Result<T, Error> {
    result.map_err(|_| Error::Registry)
}

/// Ownership of one local signing history. Only the publisher can share
/// it internally. A caller cannot fork the lineage by cloning the handle.
///
/// ```compile_fail,E0599
/// use nucleus_identity::composite::chain::registry::SigningRegistry;
/// fn fork(registry: SigningRegistry) {
///     let _second = registry.clone();
/// }
/// ```
pub struct SigningRegistry {
    db: Database,
    domain: String,
    id: [u8; 32],
}

impl SigningRegistry {
    /// Explicit bootstrap. Existing files, including incomplete ones, cannot be reused.
    pub fn initialize(path: &Path, domain: &str) -> Result<Self, Error> {
        Identity::node(domain).map_err(|_| Error::Profile)?;
        let mut id = [0; 32];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| Error::Entropy)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = storage(File::open(parent))?;
        let file = storage(
            OpenOptions::new()
                .mode(0o600)
                .read(true)
                .write(true)
                .create_new(true)
                .open(path),
        )?;
        let db = storage(
            Database::builder()
                .set_concurrency_mode(redb::ConcurrencyMode::ExclusiveWriter)
                .create_with_backend(redb::backends::FileBackend::new(file)),
        )?;
        let tx = transaction(&db)?;
        {
            let mut meta = storage(tx.open_table(META))?;
            storage(meta.insert("domain", domain.as_bytes()))?;
            storage(meta.insert("id", id.as_slice()))?;
            storage(tx.open_table(USED))?;
            storage(storage(tx.open_table(GENERATION))?.insert("last", 0))?;
        }
        storage(tx.commit())?;
        storage(dir.sync_all())?;
        Ok(Self {
            db,
            domain: domain.to_owned(),
            id,
        })
    }

    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    pub(super) fn domain(&self) -> &str {
        &self.domain
    }

    /// Never create an empty history on recovery.
    pub fn open(path: &Path, domain: &str, id: [u8; 32]) -> Result<Self, Error> {
        Identity::node(domain).map_err(|_| Error::Profile)?;
        let db = storage(
            Database::builder()
                .set_concurrency_mode(redb::ConcurrencyMode::ExclusiveWriter)
                .open(path),
        )?;
        {
            let read = storage(db.begin_read())?;
            let meta = storage(read.open_table(META))?;
            for (key, expected) in [("domain", domain.as_bytes()), ("id", id.as_slice())] {
                if storage(meta.get(key))?.ok_or(Error::Registry)?.value() != expected {
                    return Err(Error::Registry);
                }
            }
            storage(read.open_table(USED))?;
            let generations = storage(read.open_table(GENERATION))?;
            storage(generations.get("last"))?.ok_or(Error::Registry)?;
        }
        Ok(Self {
            db,
            domain: domain.to_owned(),
            id,
        })
    }

    // Reserve before announcing a new anchor. A lost commit reply may leave
    // a gap, but the same registry must never issue that number again.
    pub(super) fn reserve_root(
        &self,
        pq: [u8; 64],
        ec: [u8; 64],
        previous: Option<u64>,
    ) -> Result<u64, Error> {
        let tx = transaction(&self.db)?;
        Self::insert_pair(&tx, pq, ec)?;
        let next = {
            let mut generations = storage(tx.open_table(GENERATION))?;
            let last = storage(generations.get("last"))?
                .ok_or(Error::Registry)?
                .value();
            if previous.is_some_and(|expected| expected != last) {
                return Err(Error::Registry);
            }
            let next = last.checked_add(1).ok_or(Error::Registry)?;
            storage(generations.insert("last", next))?;
            next
        };
        storage(tx.commit())?;
        Ok(next)
    }

    pub(super) fn reserve(&self, pq: [u8; 64], ec: [u8; 64]) -> Result<(), Error> {
        let tx = transaction(&self.db)?;
        Self::insert_pair(&tx, pq, ec)?;
        storage(tx.commit())
    }

    fn insert_pair(tx: &redb::WriteTransaction, pq: [u8; 64], ec: [u8; 64]) -> Result<(), Error> {
        {
            let mut used = storage(tx.open_table(USED))?;
            for key in [pq, ec] {
                if storage(used.insert(key.as_slice(), ()))?.is_some() {
                    // Dropping this transaction also cancels the first insertion.
                    return Err(Error::ReusedComponent);
                }
            }
        }
        Ok(())
    }
}

fn transaction(db: &Database) -> Result<redb::WriteTransaction, Error> {
    let mut tx = storage(db.begin_write())?;
    storage(tx.set_durability(Durability::Immediate))?;
    tx.set_two_phase_commit(true);
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::{
        SigningKey,
        chain::{Validity, distribution::Publisher},
    };
    const DOMAIN: &str = "example.org";

    #[test]
    fn reopen_requires_existing_pinned_registry() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("registry");
        assert!(SigningRegistry::open(&path, DOMAIN, [0; 32]).is_err());
        assert!(!path.exists());
        let registry = SigningRegistry::initialize(&path, DOMAIN)?;
        let id = registry.id();
        drop(registry);
        assert!(SigningRegistry::initialize(&path, DOMAIN).is_err());
        assert!(SigningRegistry::open(&path, "other.org", id).is_err());
        let mut wrong = id;
        wrong[0] ^= 1;
        assert!(SigningRegistry::open(&path, DOMAIN, wrong).is_err());
        SigningRegistry::open(&path, DOMAIN, id)?;
        Ok(())
    }

    #[test]
    fn restarted_publisher_rejects_either_half_without_burning_fresh_half() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("registry");
        let registry = SigningRegistry::initialize(&path, DOMAIN)?;
        let pin = registry.id();
        let id = Identity::new(DOMAIN, "ns", "worker");
        let window = Validity::new(120, 800)?;
        let original = SigningKey::generate()?;
        let csr = original.workload_csr(&id)?;
        {
            let mut p = Publisher::with_registry(registry, Validity::new(10, 900)?)?;
            let mut retired = p.intermediate(window)?;
            p.rotate(100, 100, 1000)?;
            assert!(matches!(
                retired.issue(&csr, &id, window),
                Err(Error::RetiredIssuer)
            ));
            p.intermediate(window)?.issue(&csr, &id, window)?;
        }
        let recovered = SigningRegistry::open(&path, DOMAIN, pin)?;
        let p = Publisher::with_registry(recovered, Validity::new(110, 1000)?)?;
        check_recovered_issuer(p, original, csr, id, window)
    }

    fn run_exit_child(dir: &Path, marker: &str, pin: [u8; 32], test: &str) -> Result<(), Error> {
        let child = storage(
            std::process::Command::new(storage(std::env::current_exe())?)
                .arg("--exact")
                .arg(format!("composite::chain::registry::tests::{test}"))
                .env(marker, hex::encode(pin))
                .current_dir(dir)
                .output(),
        )?;
        assert_eq!(child.status.code(), Some(73), "{child:?}");
        Ok(())
    }

    #[test]
    fn issued_chain_does_not_survive_publisher_exit_during_overlap() -> Result<(), Error> {
        use crate::composite::chain::distribution::VerifiedBy;
        use std::fs;
        use std::io::Write;
        const CHILD: &str = "SVID_ISSUER_EXIT_FIXTURE";
        let id = Identity::new(DOMAIN, "ns", "worker");
        let window = Validity::new(120, 800)?;
        if let Ok(encoded) = std::env::var(CHILD) {
            let pin = storage(storage(hex::decode(encoded))?.try_into())?;
            let r = SigningRegistry::open(Path::new("history"), DOMAIN, pin)?;
            let mut p = Publisher::with_registry(r, Validity::new(10, 900)?)?;
            let subscriber = p.subscribe();
            let mut ca = p.intermediate(window)?;
            let leaf = ca.issue(&storage(fs::read("request"))?, &id, window)?;
            storage(storage(File::create_new("issuer"))?.write_all(ca.certificate()))?;
            storage(storage(File::create_new("leaf"))?.write_all(&leaf))?;
            let issuer = storage(fs::read("issuer"))?;
            let leaf = storage(fs::read("leaf"))?;
            p.rotate(125, 150, 1000)?;
            let verified = subscriber.verify_chain(&issuer, &leaf, &id, 130)?;
            assert_eq!(verified.generation, 2);
            assert_eq!(verified.by, VerifiedBy::Retiring { until: 150 });
            // Skip Drop while the issuer and the publisher are both live.
            std::process::exit(73);
        }

        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let pin = SigningRegistry::initialize(&path, DOMAIN)?.id();
        let original = SigningKey::generate()?;
        let csr = original.workload_csr(&id)?;
        storage(fs::write(tmp.path().join("request"), &csr))?;
        run_exit_child(
            tmp.path(),
            CHILD,
            pin,
            "issued_chain_does_not_survive_publisher_exit_during_overlap",
        )?;
        let r = SigningRegistry::open(&path, DOMAIN, pin)?;
        let p = Publisher::with_registry(r, Validity::new(110, 1000)?)?;
        let subscriber = p.subscribe();
        // At the same logical instant, the new generation has no retiring root.
        assert_eq!(subscriber.bundle(130)?.generation, 3);
        let issuer = storage(fs::read(tmp.path().join("issuer")))?;
        let leaf = storage(fs::read(tmp.path().join("leaf")))?;
        assert!(subscriber.verify_chain(&issuer, &leaf, &id, 130).is_err());
        check_recovered_issuer(p, original, csr, id, window)
    }

    fn check_recovered_issuer(
        mut p: Publisher,
        mut original: SigningKey,
        csr: Vec<u8>,
        id: Identity,
        window: Validity,
    ) -> Result<(), Error> {
        let mut ca = p.intermediate(window)?;
        assert!(matches!(
            ca.issue(&csr, &id, window),
            Err(Error::ReusedComponent)
        ));
        let mut fresh = SigningKey::generate()?;
        std::mem::swap(&mut original.ec, &mut fresh.ec);
        for pair in [&original, &fresh] {
            assert!(matches!(
                ca.issue(&pair.workload_csr(&id)?, &id, window),
                Err(Error::ReusedComponent)
            ));
        }
        std::mem::swap(&mut original.ec, &mut fresh.ec);
        let leaf = ca.issue(&fresh.workload_csr(&id)?, &id, window)?;
        p.subscribe()
            .verify_chain(ca.certificate(), &leaf, &id, 130)?;
        Ok(())
    }

    #[test]
    fn concurrent_reservations_serialize() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let r = SigningRegistry::initialize(&tmp.path().join("registry"), DOMAIN)?;
        let barrier = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                r.reserve([1; 64], [2; 64])
            });
            barrier.wait();
            let b = r.reserve([3; 64], [2; 64]);
            (a.join(), b)
        });
        let unused = match (a, b) {
            (Ok(Ok(())), Err(Error::ReusedComponent)) => 3,
            (Ok(Err(Error::ReusedComponent)), Ok(())) => 1,
            _ => return Err(Error::Registry),
        };
        r.reserve([unused; 64], [4; 64])
    }

    #[test]
    fn publisher_retains_exclusive_writer_until_last_issuer_drops() -> Result<(), Error> {
        const CHILD: &str = "SVID_WRITER_FIXTURE";
        if let Ok(encoded) = std::env::var(CHILD) {
            let pin = storage(storage(hex::decode(encoded))?.try_into())?;
            let registry = SigningRegistry::open(Path::new("history"), DOMAIN, pin);
            std::process::exit(match registry {
                Ok(opened) => {
                    drop(opened);
                    71
                }
                Err(Error::Registry) => 72,
                Err(_) => 73,
            });
        }
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let registry = SigningRegistry::initialize(&path, DOMAIN)?;
        let pin = registry.id();
        let probe = || -> Result<Option<i32>, Error> {
            let mut cmd = std::process::Command::new(storage(std::env::current_exe())?);
            cmd.args([
                "--exact",
                concat!(
                    "composite::chain::registry::tests::",
                    "publisher_retains_exclusive_writer_until_last_issuer_drops"
                ),
            ])
            .env(CHILD, hex::encode(pin))
            .current_dir(tmp.path());
            Ok(storage(cmd.output())?.status.code())
        };
        let mut publisher = Publisher::with_registry(registry, Validity::new(10, 900)?)?;
        assert!(matches!(
            SigningRegistry::open(&path, DOMAIN, pin),
            Err(Error::Registry)
        ));
        assert_eq!(probe()?, Some(72));
        let issuer = publisher.intermediate(Validity::new(20, 800)?)?;
        publisher.rotate(100, 110, 1000)?;
        drop(publisher);
        assert_eq!(probe()?, Some(72));
        drop(issuer);
        assert_eq!(probe()?, Some(71));
        let recovered = SigningRegistry::open(&path, DOMAIN, pin)?;
        assert_eq!(probe()?, Some(72));
        drop(recovered);
        assert_eq!(probe()?, Some(71));
        Ok(())
    }

    #[test]
    fn only_one_root_can_claim_the_next_generation() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let r = SigningRegistry::initialize(&path, DOMAIN)?;
        let pin = r.id();
        assert_eq!(r.reserve_root([1; 64], [2; 64], None)?, 1);
        let barrier = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                r.reserve_root([3; 64], [4; 64], Some(1))
            });
            barrier.wait();
            let b = r.reserve_root([5; 64], [6; 64], Some(1));
            (a.join(), b)
        });
        let (winner, loser) = match (a, b) {
            (Ok(Ok(2)), Err(Error::Registry)) => (3, 5),
            (Ok(Err(Error::Registry)), Ok(2)) => (5, 3),
            _ => return Err(Error::Registry),
        };
        drop(r);
        let r = SigningRegistry::open(&path, DOMAIN, pin)?;
        assert!(matches!(
            r.reserve_root([loser; 64], [winner + 1; 64], Some(2)),
            Err(Error::ReusedComponent)
        ));
        assert_eq!(r.reserve_root([loser; 64], [loser + 1; 64], Some(2))?, 3);
        Ok(())
    }

    #[test]
    fn generations_survive_rotation_and_restart() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let r = SigningRegistry::initialize(&path, DOMAIN)?;
        let pin = r.id();
        let mut p = Publisher::with_registry(r, Validity::new(10, 900)?)?;
        let first = p.subscribe();
        assert_eq!(first.bundle(10)?.generation, 1);
        p.rotate(100, 110, 1000)?;
        assert_eq!(first.bundle(100)?.generation, 2);
        drop(p);
        let r = SigningRegistry::open(&path, DOMAIN, pin)?;
        let mut p = Publisher::with_registry(r, Validity::new(101, 900)?)?;
        let second = p.subscribe();
        assert!(first.bundle(101).is_err());
        assert_eq!(second.bundle(101)?.generation, 3);
        p.rotate(120, 130, 1000)?;
        assert_eq!(second.bundle(120)?.generation, 4);
        Ok(())
    }

    #[test]
    fn exhausted_rotation_keeps_the_last_published_bundle() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let r = SigningRegistry::initialize(&tmp.path().join("history"), DOMAIN)?;
        let tx = transaction(&r.db)?;
        storage(storage(tx.open_table(GENERATION))?.insert("last", u64::MAX - 1))?;
        storage(tx.commit())?;
        let mut publisher = Publisher::with_registry(r, Validity::new(10, 900)?)?;
        let subscriber = publisher.subscribe();
        let before = subscriber.bundle(50)?;
        assert_eq!(before.generation, u64::MAX);
        assert!(matches!(
            publisher.rotate(100, 110, 1000),
            Err(Error::Registry)
        ));
        let after = subscriber.bundle(100)?;
        assert_eq!(before.generation, after.generation);
        assert_eq!(before.der, after.der);
        Ok(())
    }

    #[test]
    fn stale_missing_and_exhausted_counters_fail_closed() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let r = SigningRegistry::initialize(&path, DOMAIN)?;
        let pin = r.id();
        assert_eq!(r.reserve_root([1; 64], [2; 64], None)?, 1);
        assert!(matches!(
            r.reserve_root([3; 64], [4; 64], Some(0)),
            Err(Error::Registry)
        ));
        assert!(matches!(
            r.reserve_root([3; 64], [2; 64], Some(1)),
            Err(Error::ReusedComponent)
        ));
        assert_eq!(r.reserve_root([3; 64], [4; 64], Some(1))?, 2);
        let tx = transaction(&r.db)?;
        storage(storage(tx.open_table(GENERATION))?.insert("last", u64::MAX))?;
        storage(tx.commit())?;
        assert!(matches!(
            r.reserve_root([5; 64], [6; 64], None),
            Err(Error::Registry)
        ));
        r.reserve([5; 64], [6; 64])?;
        let tx = transaction(&r.db)?;
        storage(storage(tx.open_table(GENERATION))?.remove("last"))?;
        storage(tx.commit())?;
        drop(r);
        assert!(matches!(
            SigningRegistry::open(&path, DOMAIN, pin),
            Err(Error::Registry)
        ));
        Ok(())
    }

    #[test]
    fn committed_before_exit() -> Result<(), Error> {
        const CHILD: &str = "SVID_REGISTRY_EXIT_FIXTURE";
        if let Ok(encoded) = std::env::var(CHILD) {
            // Exit after commit without running Drop or issuing a certificate.
            let pin = storage(storage(hex::decode(encoded))?.try_into())?;
            let r = SigningRegistry::open(Path::new("history"), DOMAIN, pin)?;
            assert_eq!(r.reserve_root([1; 64], [2; 64], None)?, 1);
            std::process::exit(73);
        }
        let tmp = storage(tempfile::tempdir())?;
        let pin = SigningRegistry::initialize(&tmp.path().join("history"), DOMAIN)?.id();
        run_exit_child(tmp.path(), CHILD, pin, "committed_before_exit")?;
        let r = SigningRegistry::open(&tmp.path().join("history"), DOMAIN, pin)?;
        assert_eq!(r.reserve_root([5; 64], [6; 64], None)?, 2);
        assert!(matches!(
            r.reserve([1; 64], [3; 64]),
            Err(Error::ReusedComponent)
        ));
        assert!(matches!(
            r.reserve([4; 64], [2; 64]),
            Err(Error::ReusedComponent)
        ));
        r.reserve([4; 64], [3; 64])
    }
}
