//! One in-process publisher distributes pinned public roots to experimental
//! verifiers. Only the publisher can change the current root. Subscribers read
//! the latest complete generation on every verification, even after a long idle
//! period. The caller supplies trusted Unix seconds. There is no remote import.
use super::{Anchor, Error, Identity, Intermediate, PublicKey, Root, Validity};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};
use tokio::sync::watch;

struct Generation {
    clock: Arc<AtomicI64>,
    number: u64,
    start: i64,
    end: i64,
    current: Arc<Anchor>,
    previous: Option<(Arc<Anchor>, i64)>,
}

impl Generation {
    // Readers share a high-water mark across rotations. Clock rollback must
    // never make a retired anchor usable again. Only trusted callers supply time.
    fn observe(&self, now: i64) -> Result<(), Error> {
        if self.clock.fetch_max(now, Ordering::SeqCst) > now {
            return Err(Error::Profile);
        }
        Ok(())
    }
    fn retiring(&self, now: i64) -> Option<(&Anchor, i64)> {
        self.previous
            .as_ref()
            .and_then(|(old, end)| (now < *end).then_some((old.as_ref(), *end)))
    }

    // Both export and comparison use the same exclusive retirement boundary.
    fn bundle_tail(&self, now: i64) -> (&[u8], i64) {
        match self.retiring(now) {
            Some((old, until)) => (old.certificate(), until),
            None => (&[], self.end),
        }
    }

    fn matches_bundle(&self, copy: &Bundle, now: i64) -> bool {
        let (tail, deadline) = self.bundle_tail(now);
        copy.generation == self.number
            && copy.refresh_by == deadline
            && copy.trust_domain == self.current.domain
            && copy.der.strip_prefix(self.current.certificate()) == Some(tail)
    }
}

pub struct Publisher {
    root: Root,
    tx: watch::Sender<Arc<Generation>>,
}

#[derive(Clone)]
pub struct Subscriber {
    cache: Option<watch::Receiver<Bundle>>,
    rx: watch::Receiver<Arc<Generation>>,
}

/// Keep the generation read lock through reservation and signing. Publication
/// takes the matching write lock, so it cannot split those two operations.
pub(super) struct IssuingGeneration {
    rx: watch::Receiver<Arc<Generation>>,
    number: u64,
}

impl IssuingGeneration {
    pub(super) fn while_current<T>(
        &self,
        issue: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let current = self.rx.borrow();
        if current.number != self.number || self.rx.has_changed().is_err() {
            return Err(Error::RetiredIssuer);
        }
        let result = issue();
        drop(current);
        result
    }
}

/// Public material for the current instant. Consumers must observe the next
/// generation or refresh at the deadline, whichever comes first.
#[derive(PartialEq, Eq)]
pub struct Bundle {
    pub generation: u64,
    pub trust_domain: String,
    pub refresh_by: i64,
    /// Current DER root, followed by the retiring DER root during overlap.
    pub der: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifiedBy {
    Current,
    Retiring { until: i64 },
}

pub struct Verified {
    pub generation: u64,
    pub by: VerifiedBy,
    pub key: PublicKey,
}

impl Publisher {
    pub fn new(domain: &str, validity: Validity) -> Result<Self, Error> {
        Self::from_root(Root::generate(domain, validity)?, validity)
    }

    /// Consume the registry to start one publisher. Only its own issuing
    /// lineage can share the writer, including during a root rotation.
    #[cfg(all(unix, feature = "experimental-durable-svid"))]
    pub fn with_registry(
        registry: super::registry::SigningRegistry,
        validity: Validity,
    ) -> Result<Self, Error> {
        let domain = registry.domain().to_owned();
        Self::from_root(
            Root::with_history(
                &domain,
                validity,
                super::History::Durable(Arc::new(registry)),
                super::SigningKey::generate()?,
                None,
            )?,
            validity,
        )
    }

    fn from_root(root: Root, validity: Validity) -> Result<Self, Error> {
        let (tx, _) = watch::channel(Arc::new(Generation {
            number: root.number,
            clock: Arc::new(AtomicI64::new(validity.start)),
            start: validity.start,
            end: validity.end,
            current: Arc::new(root.anchor()),
            previous: None,
        }));
        Ok(Self { root, tx })
    }

    pub fn subscribe(&self) -> Subscriber {
        Subscriber {
            cache: None,
            rx: self.tx.subscribe(),
        }
    }

    /// Require a live cache matching this publisher at every chain decision.
    /// Refresh the cache from an ordinary subscriber. It can deny verification
    /// but cannot supply authority or extend a retiring root's lifetime.
    pub fn subscribe_with_cache(&self, cache: watch::Receiver<Bundle>) -> Subscriber {
        Subscriber {
            cache: Some(cache),
            ..self.subscribe()
        }
    }

    pub fn intermediate(&mut self, validity: Validity) -> Result<Intermediate, Error> {
        let mut ca = self.root.intermediate(validity)?;
        ca.generation = Some(IssuingGeneration {
            rx: self.tx.subscribe(),
            number: self.tx.borrow().number,
        });
        Ok(ca)
    }

    /// Generate a new independent root at cutover. Keep only the previous
    /// public anchor until the explicit deadline. Never extend its lifetime.
    pub fn rotate(&mut self, now: i64, retire_at: i64, new_end: i64) -> Result<(), Error> {
        let old = Arc::clone(&self.tx.borrow());
        if now < old.start
            || now >= old.end
            || old.retiring(now).is_some()
            || retire_at < now
            || retire_at > old.end
            || retire_at >= new_end
        {
            return Err(Error::Profile);
        }
        let validity = Validity::new(now, new_end)?;
        let key = super::SigningKey::generate()?;
        super::distinct(&key.public_key(), &old.current.key)?;
        // A reader must not advance time on the old generation between
        // checking the cutover and installing its successor. As in issuance,
        // take the channel lock before reserving in the registry.
        let mut result = Ok(());
        self.tx.send_if_modified(|slot| {
            let reservation = old.observe(now).and_then(|()| {
                Root::with_history(
                    &self.root.domain,
                    validity,
                    self.root.issuer.history.clone(),
                    key,
                    Some(old.number),
                )
            });
            let root = match reservation {
                Ok(root) => root,
                Err(error) => {
                    // Keep the observed time but do not announce a generation.
                    result = Err(error);
                    return false;
                }
            };
            let number = root.number;
            let current = Arc::new(root.anchor());
            self.root = root;
            *slot = Arc::new(Generation {
                clock: Arc::clone(&old.clock),
                number,
                start: now,
                end: new_end,
                current,
                previous: (retire_at > now).then(|| (Arc::clone(&old.current), retire_at)),
            });
            true
        });
        result
    }
}

impl Subscriber {
    fn latest(&self, now: i64) -> Result<Arc<Generation>, Error> {
        let generation = self.rx.borrow();
        generation.observe(now)?;
        if self.rx.has_changed().is_err() || now < generation.start || now >= generation.end {
            return Err(Error::Profile);
        }
        Ok(Arc::clone(&generation))
    }

    pub fn bundle(&self, now: i64) -> Result<Bundle, Error> {
        let g = self.latest(now)?;
        let (tail, refresh_by) = g.bundle_tail(now);
        Ok(Bundle {
            generation: g.number,
            trust_domain: g.current.domain.clone(),
            refresh_by,
            der: [g.current.certificate(), tail].concat(),
        })
    }

    fn check_cache(&self, g: &Generation, now: i64) -> Result<(), Error> {
        if let Some(rx) = &self.cache
            && (!g.matches_bundle(&rx.borrow(), now) || rx.has_changed().is_err())
        {
            return Err(Error::Profile);
        }
        Ok(())
    }

    /// Require a caller's copy to match the complete live bundle. During
    /// rotation the retiring root disappears without a generation change.
    /// Only publisher keys verify the chain. The copy supplies no authority.
    pub fn verify_with_bundle(
        &self,
        copy: &Bundle,
        ca: &[u8],
        leaf: &[u8],
        expected: &Identity,
        now: i64,
    ) -> Result<Verified, Error> {
        self.verify_at(Some(copy), ca, leaf, expected, now)
    }

    pub fn verify_chain(
        &self,
        ca: &[u8],
        leaf: &[u8],
        expected: &Identity,
        now: i64,
    ) -> Result<Verified, Error> {
        self.verify_at(None, ca, leaf, expected, now)
    }

    fn verify_at(
        &self,
        copy: Option<&Bundle>,
        ca: &[u8],
        leaf: &[u8],
        expected: &Identity,
        now: i64,
    ) -> Result<Verified, Error> {
        let g = self.latest(now)?;
        if copy.is_some_and(|b| !g.matches_bundle(b, now)) {
            return Err(Error::Profile);
        }
        self.check_cache(&g, now)?;
        let (by, key) = match g.current.verify_chain(ca, leaf, expected, now) {
            Ok(key) => (VerifiedBy::Current, key),
            Err(err) => {
                let (old, until) = g.retiring(now).ok_or(err)?;
                (
                    VerifiedBy::Retiring { until },
                    old.verify_chain(ca, leaf, expected, now)?,
                )
            }
        };
        // No cache lock spans signature verification. Recheck before the
        // final generation fence so a closed or stale cache cannot pass here.
        self.confirm(&g, now)?;
        Ok(Verified {
            generation: g.number,
            by,
            key,
        })
    }

    fn confirm(&self, g: &Arc<Generation>, now: i64) -> Result<(), Error> {
        self.check_cache(g, now)?;
        if !Arc::ptr_eq(g, &self.latest(now)?) {
            return Err(Error::Profile);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::SigningKey;

    #[test]
    fn confirm_requires_the_exact_live_cache_with_or_without_overlap() -> Result<(), Error> {
        let mut roots = Publisher::new("example.org", Validity::new(10, 1000)?)?;
        roots.rotate(100, 200, 1200)?;
        let source = roots.subscribe();
        for now in [199, 200] {
            let (tx, rx) = watch::channel(source.bundle(now)?);
            let reader = roots.subscribe_with_cache(rx);
            let g = reader.latest(now)?;
            reader.check_cache(&g, now)?;
            // Change the cache between the initial check and confirmation.
            let mut short = source.bundle(now)?;
            short.der.pop();
            tx.send_replace(short);
            assert!(matches!(reader.confirm(&g, now), Err(Error::Profile)));
            let mut long = source.bundle(now)?;
            long.der.push(0);
            tx.send_replace(long);
            assert!(matches!(reader.confirm(&g, now), Err(Error::Profile)));
            tx.send_replace(source.bundle(now)?);
            reader.confirm(&g, now)?;
            drop(tx);
            assert!(matches!(reader.confirm(&g, now), Err(Error::Profile)));
        }
        Ok(())
    }

    #[test]
    fn read_and_cutover_have_a_single_order() -> Result<(), Error> {
        let mut publisher = Publisher::new("example.org", Validity::new(10, 1000)?)?;
        let reader = publisher.subscribe();
        let start = std::sync::Barrier::new(2);
        let (read, cut) = std::thread::scope(|scope| {
            let read = scope.spawn(|| {
                start.wait();
                reader.bundle(200)
            });
            start.wait();
            let cut = publisher.rotate(100, 100, 1100);
            (read.join().unwrap(), cut)
        });
        let generation = read?.generation;
        match cut {
            Ok(()) => assert_eq!(generation, 2),
            Err(Error::Profile) => assert_eq!(generation, 1),
            Err(error) => return Err(error),
        }
        assert_eq!(reader.bundle(200)?.generation, generation);
        assert!(reader.bundle(199).is_err());
        Ok(())
    }

    #[cfg(all(unix, feature = "experimental-durable-svid"))]
    #[test]
    fn lost_publication_cannot_reuse_the_reserved_generation() -> Result<(), Error> {
        use super::super::registry::SigningRegistry;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("history");
        let registry = SigningRegistry::initialize(&path, "example.org")?;
        let pin = registry.id();
        let mut publisher = Publisher::with_registry(registry, Validity::new(10, 900)?)?;
        let reader = publisher.subscribe();
        // Simulate a durable commit whose acknowledgment never arrived.
        assert_eq!(
            publisher
                .root
                .issuer
                .history
                .reserve_root(&super::super::SigningKey::generate()?.public_key(), Some(1))?,
            2
        );
        for now in [100, 110] {
            assert!(matches!(
                publisher.rotate(now, now, 1000),
                Err(Error::Registry)
            ));
            assert!(!reader.rx.has_changed().unwrap());
            assert!(reader.bundle(now - 1).is_err());
            assert_eq!(reader.bundle(now)?.generation, 1);
        }
        drop(publisher);
        let registry = SigningRegistry::open(&path, "example.org", pin)?;
        let restarted = Publisher::with_registry(registry, Validity::new(120, 1000)?)?;
        assert_eq!(restarted.subscribe().bundle(120)?.generation, 3);
        Ok(())
    }

    #[test]
    fn overlap_allows_verification_but_only_the_current_issuer_can_sign() -> Result<(), Error> {
        let id = Identity::new("example.org", "ns", "worker");
        let window = Validity::new(100, 800)?;
        let mut publisher = Publisher::new("example.org", Validity::new(10, 1000)?)?;
        let mut old = publisher.intermediate(window)?;
        let mut sibling = publisher.intermediate(window)?;
        assert!(publisher.rotate(90, 1001, 1200).is_err());
        let before = old.issue(&SigningKey::generate()?.workload_csr(&id)?, &id, window)?;
        publisher.rotate(100, 200, 1200)?;
        assert_eq!(
            publisher
                .subscribe()
                .verify_chain(old.certificate(), &before, &id, 101)?
                .by,
            VerifiedBy::Retiring { until: 200 }
        );
        let fresh = SigningKey::generate()?.workload_csr(&id)?;
        for stale in [&mut old, &mut sibling] {
            assert!(matches!(
                stale.issue(&fresh, &id, window),
                Err(Error::RetiredIssuer)
            ));
        }
        let mut current = publisher.intermediate(window)?;
        current.issue(&fresh, &id, window)?;
        drop(publisher);
        let another = SigningKey::generate()?.workload_csr(&id)?;
        assert!(matches!(
            current.issue(&another, &id, window),
            Err(Error::RetiredIssuer)
        ));
        Ok(())
    }

    #[test]
    fn observing_expiry_fences_backdated_reads_and_rotation() -> Result<(), Error> {
        let mut publisher = Publisher::new("example.org", Validity::new(10, 300)?)?;
        let live = publisher.subscribe();
        let idle = live.clone();
        assert_eq!(live.bundle(299)?.generation, 1);
        assert!(matches!(live.bundle(300), Err(Error::Profile)));
        assert!(matches!(idle.bundle(299), Err(Error::Profile)));
        assert!(matches!(
            publisher.rotate(299, 300, 500),
            Err(Error::Profile)
        ));
        assert!(matches!(
            publisher.subscribe().bundle(300),
            Err(Error::Profile)
        ));

        // The same cutover is valid before any reader has observed expiry.
        let mut fresh = Publisher::new("example.org", Validity::new(10, 300)?)?;
        fresh.rotate(299, 300, 500)?;
        assert_eq!(fresh.subscribe().bundle(300)?.generation, 2);
        Ok(())
    }

    #[test]
    fn two_subscribers_and_a_bounded_rollover() -> Result<(), Error> {
        let id = Identity::new("example.org", "ns", "worker");
        let mut publisher = Publisher::new("example.org", Validity::new(10, 1000)?)?;
        let live = publisher.subscribe();
        let idle = live.clone();
        let mut ca = publisher.intermediate(Validity::new(10, 900)?)?;
        let old = ca.issue(
            &SigningKey::generate()?.workload_csr(&id)?,
            &id,
            Validity::new(20, 800)?,
        )?;
        let first = live.bundle(50)?;
        assert_eq!(
            idle.verify_chain(ca.certificate(), &old, &id, 50)?
                .generation,
            1
        );
        assert!(publisher.rotate(60, 1001, 2000).is_err());
        assert_eq!(live.bundle(60)?.der, first.der);
        publisher.rotate(100, 200, 2000)?;
        let overlap = live.bundle(100)?;
        assert_eq!(overlap.generation, 2);
        assert_eq!(overlap.refresh_by, 200);
        assert!(overlap.der.ends_with(&first.der));
        assert!(publisher.rotate(150, 180, 2100).is_err());
        let mut next = publisher.intermediate(Validity::new(100, 1000)?)?;
        let new = next.issue(
            &SigningKey::generate()?.workload_csr(&id)?,
            &id,
            Validity::new(110, 900)?,
        )?;
        assert_eq!(
            live.verify_chain(ca.certificate(), &old, &id, 199)?.by,
            VerifiedBy::Retiring { until: 200 }
        );
        assert_eq!(
            live.verify_chain(next.certificate(), &new, &id, 199)?.by,
            VerifiedBy::Current
        );
        assert!(live.verify_chain(ca.certificate(), &old, &id, 200).is_err());
        assert!(idle.verify_chain(ca.certificate(), &old, &id, 200).is_err());
        assert!(idle.verify_chain(ca.certificate(), &old, &id, 199).is_err());
        assert!(publisher.subscribe().bundle(199).is_err());
        assert_eq!(
            idle.verify_chain(next.certificate(), &new, &id, 200)?
                .generation,
            2
        );
        assert_eq!(
            idle.bundle(200)?.der.len() + first.der.len(),
            overlap.der.len()
        );
        publisher.rotate(220, 220, 3000)?;
        assert!(
            idle.verify_chain(next.certificate(), &new, &id, 220)
                .is_err()
        );
        assert_eq!(idle.bundle(220)?.generation, 3);
        drop(publisher);
        assert!(live.bundle(221).is_err());
        Ok(())
    }
}
