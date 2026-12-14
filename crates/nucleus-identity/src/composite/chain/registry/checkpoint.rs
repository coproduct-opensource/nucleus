//! Exact logical signing history for a planned shutdown. The expected digest
//! must come from trusted storage independent of the database being opened.
use super::{Error, GENERATION, SigningRegistry, USED, storage};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use sha2::{Digest, Sha512};
use std::path::Path;

impl SigningRegistry {
    /// Match a separately pinned shutdown checkpoint before permitting issuance.
    /// Reject divergence in either direction, including a newer local database.
    /// Never retry with the ID-only opener on mismatch.
    pub fn open_checkpoint(
        path: &Path,
        domain: &str,
        id: [u8; 32],
        expected: [u8; 64],
    ) -> Result<Self, Error> {
        let registry = Self::open(path, domain, id)?;
        if registry.checkpoint()? != expected {
            return Err(Error::Registry);
        }
        Ok(registry)
    }

    pub(in crate::composite::chain) fn checkpoint(&self) -> Result<[u8; 64], Error> {
        let read = storage(self.db.begin_read())?;
        let generations = storage(read.open_table(GENERATION))?;
        let last = storage(generations.get("last"))?
            .ok_or(Error::Registry)?
            .value();
        let used = storage(read.open_table(USED))?;
        let count = storage(used.len())?;
        if !count.is_multiple_of(2) {
            return Err(Error::Registry);
        }
        // All integers are big-endian u64. Fingerprints are fixed-width and
        // ordered by redb's byte-string key order, independent of page layout.
        let mut hash = Sha512::new();
        hash.update(b"nucleus-svid-v2/shutdown-checkpoint/v1\0");
        hash.update(self.id);
        hash.update((self.domain.len() as u64).to_be_bytes());
        hash.update(self.domain.as_bytes());
        hash.update(last.to_be_bytes());
        hash.update(count.to_be_bytes());
        for entry in storage(used.iter())? {
            let (key, _) = storage(entry)?;
            let bytes: &[u8; 64] = storage(key.value().try_into())?;
            hash.update(bytes);
        }
        Ok(hash.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::chain::{Validity, distribution::Publisher};

    const DOMAIN: &str = "example.org";

    #[test]
    fn checkpoint_rejects_restored_and_divergent_signing_history() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let path = tmp.path().join("history");
        let old = tmp.path().join("old");
        let fork = tmp.path().join("fork");
        let registry = SigningRegistry::initialize(&path, DOMAIN)?;
        let id = registry.id();
        let validity = Validity::new(10, 900)?;
        let publisher = Publisher::with_registry(registry, validity)?;
        let first = publisher.shutdown_checkpoint()?;
        storage(std::fs::copy(&path, &old))?;
        storage(std::fs::copy(&path, &fork))?;

        // Same ID, generation and count, different signing components.
        let advance = |file: &Path| {
            let registry = SigningRegistry::open_checkpoint(file, DOMAIN, id, first)?;
            Publisher::with_registry(registry, validity)?.shutdown_checkpoint()
        };
        let second = advance(&path)?;
        let other = advance(&fork)?;
        assert_ne!(second, other);
        for (file, expected) in [(&old, second), (&fork, second), (&path, first)] {
            assert!(matches!(
                SigningRegistry::open_checkpoint(file, DOMAIN, id, expected),
                Err(Error::Registry)
            ));
        }
        let verified = SigningRegistry::open_checkpoint(&path, DOMAIN, id, second)?;
        let publisher = Publisher::with_registry(verified, validity)?;
        assert_eq!(publisher.subscribe().bundle(10)?.generation, 3);
        Ok(())
    }

    #[test]
    fn checkpoint_binds_generation_and_non_root_reservations() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let registry = SigningRegistry::initialize(&tmp.path().join("history"), DOMAIN)?;
        let empty = registry.checkpoint()?;
        registry.reserve([1; 64], [2; 64])?;
        let reserved = registry.checkpoint()?;
        assert_ne!(empty, reserved);
        let tx = super::super::transaction(&registry.db)?;
        storage(storage(tx.open_table(GENERATION))?.insert("last", 1))?;
        storage(tx.commit())?;
        assert_ne!(reserved, registry.checkpoint()?);
        Ok(())
    }

    #[test]
    fn shutdown_requires_exclusive_durable_ownership() -> Result<(), Error> {
        let tmp = storage(tempfile::tempdir())?;
        let registry = SigningRegistry::initialize(&tmp.path().join("history"), DOMAIN)?;
        let validity = Validity::new(10, 900)?;
        let mut publisher = Publisher::with_registry(registry, validity)?;
        let issuer = publisher.intermediate(Validity::new(20, 600)?)?;
        assert!(matches!(
            publisher.shutdown_checkpoint(),
            Err(Error::Registry)
        ));
        drop(issuer);
        assert!(matches!(
            Publisher::new(DOMAIN, validity)?.shutdown_checkpoint(),
            Err(Error::Registry)
        ));
        Ok(())
    }
}
