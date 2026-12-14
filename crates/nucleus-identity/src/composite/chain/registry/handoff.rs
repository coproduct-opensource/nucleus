//! Single-use handoff for planned shutdown. One trusted, independently
//! protected file per handoff. Never copy, replace or restore that file.
use super::{
    Database, Error, SigningRegistry, TableDefinition, create_store, storage, transaction,
};
use crate::composite::chain::{Validity, distribution::Publisher};
use std::path::Path;

const PIN: TableDefinition<&str, &[u8]> = TableDefinition::new("shutdown-pin-v1");

impl Publisher {
    /// Consume the sole remaining writer and record a fresh external pin.
    /// Existing files, including previously consumed pins, are never reused.
    pub fn shutdown_to(self, pin: &Path) -> Result<(), Error> {
        let registry = self.into_registry()?;
        let digest = registry.checkpoint()?;
        let (db, directory) = create_store(pin)?;
        let tx = transaction(&db)?;
        storage(storage(tx.open_table(PIN))?.insert("pending", digest.as_slice()))?;
        storage(tx.commit())?;
        storage(directory.sync_all())?;
        drop(registry);
        Ok(())
    }

    /// Validate the registry and consume the external pin before allocating
    /// a root. Failure after commit requires independent recovery review.
    pub fn resume_from(
        path: &Path,
        domain: &str,
        id: [u8; 32],
        pin: &Path,
        validity: Validity,
    ) -> Result<Self, Error> {
        Self::with_registry(claim(path, domain, id, pin)?, validity)
    }
}

fn claim(path: &Path, domain: &str, id: [u8; 32], pin: &Path) -> Result<SigningRegistry, Error> {
    let db = storage(
        Database::builder()
            .set_concurrency_mode(redb::ConcurrencyMode::ExclusiveWriter)
            .open(pin),
    )?;
    let tx = transaction(&db)?;
    // A mismatched snapshot aborts the transaction, restoring the pending pin.
    let digest = {
        let mut table = storage(tx.open_table(PIN))?;
        let value = storage(table.remove("pending"))?.ok_or(Error::Registry)?;
        storage(value.value().try_into())?
    };
    let registry = SigningRegistry::open_checkpoint(path, domain, id, digest)?;
    storage(tx.commit())?;
    Ok(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const DOMAIN: &str = "example.org";

    fn prepare(dir: &Path) -> Result<[u8; 32], Error> {
        let history = SigningRegistry::initialize(&dir.join("history"), DOMAIN)?;
        let id = history.id();
        Publisher::with_registry(history, Validity::new(10, 900)?)?
            .shutdown_to(&dir.join("pin"))?;
        Ok(id)
    }

    #[test]
    fn mismatch_preserves_pin_and_success_prevents_replay() -> Result<(), Error> {
        let dir = storage(tempfile::tempdir())?;
        let id = prepare(dir.path())?;
        let history = dir.path().join("history");
        let pin = dir.path().join("pin");
        let copy = dir.path().join("copy");
        storage(fs::copy(&history, &copy))?;
        let validity = Validity::new(10, 900)?;
        let mut wrong = id;
        wrong[0] ^= 1;
        assert!(Publisher::resume_from(&history, DOMAIN, wrong, &pin, validity).is_err());
        let resumed = Publisher::resume_from(&history, DOMAIN, id, &pin, validity)?;
        assert_eq!(resumed.subscribe().bundle(10)?.generation, 2);
        // An identical copy of the original registry still matches the digest.
        // Only durable consumption prevents a second claim against that copy.
        assert!(Publisher::resume_from(&copy, DOMAIN, id, &pin, validity).is_err());
        assert!(resumed.shutdown_to(&pin).is_err());
        assert!(Publisher::resume_from(&history, DOMAIN, id, &pin, validity).is_err());
        Ok(())
    }

    #[test]
    fn one_pin_serializes_claims_from_identical_snapshots() -> Result<(), Error> {
        let dir = storage(tempfile::tempdir())?;
        let id = prepare(dir.path())?;
        let pin = dir.path().join("pin");
        let history = dir.path().join("history");
        let copy = dir.path().join("copy");
        storage(fs::copy(&history, &copy))?;
        let barrier = std::sync::Barrier::new(2);
        let attempt = |path: &Path| {
            barrier.wait();
            claim(path, DOMAIN, id, &pin).is_ok()
        };
        std::thread::scope(|scope| {
            let other = scope.spawn(|| attempt(&copy));
            assert_ne!(attempt(&history), other.join().expect("claim thread"));
        });
        assert!(claim(&history, DOMAIN, id, &pin).is_err());
        Ok(())
    }

    #[test]
    fn lost_reply_consumes_pin_before_root_allocation() -> Result<(), Error> {
        const CHILD: &str = "SVID_HANDOFF_EXIT_FIXTURE";
        if let Ok(encoded) = std::env::var(CHILD) {
            let id = storage(storage(hex::decode(encoded))?.try_into())?;
            let _claimed = claim(Path::new("history"), DOMAIN, id, Path::new("pin"))?;
            std::process::exit(73);
        }
        let dir = storage(tempfile::tempdir())?;
        let id = prepare(dir.path())?;
        let history = dir.path().join("history");
        let before = SigningRegistry::open(&history, DOMAIN, id)?.checkpoint()?;
        let child = storage(std::process::Command::new(storage(std::env::current_exe())?)
            .args(["--exact", "composite::chain::registry::handoff::tests::lost_reply_consumes_pin_before_root_allocation"])
            .env(CHILD, hex::encode(id))
            .current_dir(dir.path())
            .output())?;
        assert_eq!(child.status.code(), Some(73));
        let pin = dir.path().join("pin");
        drop(SigningRegistry::open_checkpoint(
            &history, DOMAIN, id, before,
        )?);
        assert!(claim(&history, DOMAIN, id, &pin).is_err());
        use redb::{ReadableDatabase, ReadableTable};
        let db = storage(Database::open(&pin))?;
        let read = storage(db.begin_read())?;
        let pins = storage(read.open_table(PIN))?;
        assert!(storage(pins.get("pending"))?.is_none());
        Ok(())
    }
}
