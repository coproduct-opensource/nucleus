//! Experimental issuer and closed, three-certificate profile.
//! Only a locally generated root establishes trust. No production CA, TLS,
//! enrollment policy, or general PKIX path building is involved.
pub mod distribution;
#[cfg(all(unix, feature = "experimental-durable-svid"))]
pub mod registry;
use super::{
    Error, PublicKey, SigningKey,
    enrollment::{algorithm, signed},
};
use crate::Identity;
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use time::OffsetDateTime;
use yasna::{
    DERWriter, Tag,
    models::{GeneralizedTime, ObjectIdentifier, UTCTime},
};

#[derive(Clone, Copy)]
pub struct Validity {
    start: i64,
    end: i64,
}
impl Validity {
    /// Unix seconds. Require a nonempty interval representable by X.509.
    pub fn new(start: i64, end: i64) -> Result<Self, Error> {
        if start >= end || start < 0 {
            return Err(Error::Profile);
        }
        date(start)?;
        date(end)?;
        Ok(Self { start, end })
    }
    fn encloses(self, child: Self) -> Result<(), Error> {
        if self.start <= child.start && child.end <= self.end {
            Ok(())
        } else {
            Err(Error::Profile)
        }
    }
}

fn date(t: i64) -> Result<Vec<u8>, Error> {
    let dt = OffsetDateTime::from_unix_timestamp(t).map_err(|_| Error::Profile)?;
    if let Some(utc) = UTCTime::from_datetime_opt(dt) {
        return Ok(yasna::construct_der(|w| w.write_utctime(&utc)));
    }
    let wide = GeneralizedTime::from_datetime_opt(dt).ok_or(Error::Profile)?;
    Ok(yasna::construct_der(|w| w.write_generalized_time(&wide)))
}

#[derive(Clone, Copy)]
enum Role<'a> {
    Root(&'a str),
    Intermediate(&'a str),
    Workload(&'a Identity),
}

fn oid(w: DERWriter<'_>, arcs: &[u64]) {
    w.write_oid(&ObjectIdentifier::from_slice(arcs));
}
fn extension(w: DERWriter<'_>, kind: u64, critical: bool, value: impl FnOnce(DERWriter<'_>)) {
    w.write_sequence(|s| {
        oid(s.next(), &[2, 5, 29, kind]);
        if critical {
            s.next().write_bool(true)
        }
        s.next().write_bytes(&yasna::construct_der(value));
    })
}
fn kid(key: &PublicKey) -> [u8; 20] {
    let mut id = [0; 20];
    id.copy_from_slice(&Sha256::digest(key.encode())[..20]);
    id
}
fn name(w: DERWriter<'_>, id: &[u8; 20]) {
    w.write_sequence(|s| {
        s.next().write_set(|set| {
            set.next().write_sequence(|cn| {
                oid(cn.next(), &[2, 5, 4, 3]);
                cn.next()
                    .write_utf8_string(&format!("Nucleus {}", hex::encode(id)));
            })
        })
    })
}

struct Profile<'a> {
    role: Role<'a>,
    serial: u64,
    validity: Validity,
    subject: &'a PublicKey,
    issuer: &'a PublicKey,
}
impl Profile<'_> {
    fn tbs(&self) -> Result<Vec<u8>, Error> {
        let (uri, depth) = match self.role {
            Role::Root(d) => (format!("spiffe://{d}"), Some(1u8)),
            Role::Intermediate(d) => (format!("spiffe://{d}"), Some(0u8)),
            Role::Workload(id) => (id.to_spiffe_uri(), None),
        };
        if self.serial == 0 || !uri.is_ascii() || uri.len() > 2048 {
            return Err(Error::Profile);
        }
        let key = self.subject.encode();
        let issuer = kid(self.issuer);
        let subject = kid(self.subject);
        let start = date(self.validity.start)?;
        let end = date(self.validity.end)?;
        Ok(yasna::construct_der(|w| {
            w.write_sequence(|s| {
                s.next().write_tagged(Tag::context(0), |v| v.write_u8(2));
                s.next().write_u64(self.serial);
                algorithm(s.next());
                name(s.next(), &issuer);
                s.next().write_sequence(|v| {
                    v.next().write_der(&start);
                    v.next().write_der(&end);
                });
                if depth.is_some() {
                    name(s.next(), &subject)
                } else {
                    s.next().write_sequence(|_| ());
                }
                s.next().write_sequence(|p| {
                    algorithm(p.next());
                    p.next().write_bitvec_bytes(&key, key.len() * 8);
                });
                s.next().write_tagged(Tag::context(3), |e| {
                    e.write_sequence(|ext| {
                        extension(ext.next(), 19, true, |w| {
                            w.write_sequence(|bc| {
                                if let Some(n) = depth {
                                    bc.next().write_bool(true);
                                    bc.next().write_u8(n);
                                }
                            })
                        });
                        extension(ext.next(), 15, true, |w| {
                            if depth.is_some() {
                                w.write_bitvec_bytes(&[4], 6)
                            } else {
                                w.write_bitvec_bytes(&[128], 1)
                            }
                        });
                        extension(ext.next(), 14, false, |w| w.write_bytes(&subject));
                        extension(ext.next(), 35, false, |w| {
                            w.write_sequence(|a| {
                                a.next().write_tagged_implicit(Tag::context(0), |v| {
                                    v.write_bytes(&issuer)
                                });
                            })
                        });
                        extension(ext.next(), 17, true, |w| {
                            w.write_sequence(|names| {
                                names.next().write_tagged_implicit(Tag::context(6), |v| {
                                    v.write_ia5_string(&uri)
                                });
                            })
                        });
                        if depth.is_none() {
                            extension(ext.next(), 37, false, |w| {
                                w.write_sequence(|eku| {
                                    for usage in [1, 2] {
                                        oid(eku.next(), &[1, 3, 6, 1, 5, 5, 7, 3, usage]);
                                    }
                                })
                            });
                        }
                    })
                });
            })
        }))
    }
}

fn distinct(a: &PublicKey, b: &PublicKey) -> Result<(), Error> {
    if a.ec == b.ec || a.pq.encode() == b.pq.encode() {
        Err(Error::Key)
    } else {
        Ok(())
    }
}

/// Shared by one issuance lineage, including retired roots' intermediates.
/// Hash public components separately so replacing only one cannot hide reuse.
#[derive(Clone)]
enum History {
    Memory(Arc<Mutex<HashSet<[u8; 64]>>>),
    #[cfg(all(unix, feature = "experimental-durable-svid"))]
    Durable(Arc<registry::SigningRegistry>),
}

impl History {
    fn reserve_root(&self, key: &PublicKey, previous: Option<u64>) -> Result<u64, Error> {
        match self {
            Self::Memory(_) => {
                let next = previous.unwrap_or(0).checked_add(1).ok_or(Error::Profile)?;
                self.reserve(key)?;
                Ok(next)
            }
            #[cfg(all(unix, feature = "experimental-durable-svid"))]
            Self::Durable(registry) => {
                let (pq, ec) = Self::fingerprints(key);
                registry.reserve_root(pq, ec, previous)
            }
        }
    }

    fn fingerprints(key: &PublicKey) -> ([u8; 64], [u8; 64]) {
        let pq: [u8; 64] = Sha512::digest(key.pq.encode()).into();
        let ec: [u8; 64] = Sha512::digest(key.ec.to_sec1_point(false).as_bytes()).into();
        (pq, ec)
    }
    fn reserve(&self, key: &PublicKey) -> Result<(), Error> {
        let (pq, ec) = Self::fingerprints(key);
        let memory = match self {
            Self::Memory(memory) => memory,
            #[cfg(all(unix, feature = "experimental-durable-svid"))]
            Self::Durable(registry) => return registry.reserve(pq, ec),
        };
        let mut used = memory.lock().map_err(|_| Error::Profile)?;
        if pq == ec || used.contains(&pq) || used.contains(&ec) {
            return Err(Error::ReusedComponent);
        }
        used.try_reserve(2).map_err(|_| Error::Profile)?;
        used.insert(pq);
        used.insert(ec);
        Ok(())
    }
}

struct Issuer {
    history: History,
    key: SigningKey,
    serial: u64,
    validity: Validity,
}

impl Issuer {
    fn issue(
        &mut self,
        role: Role<'_>,
        subject: &PublicKey,
        validity: Validity,
    ) -> Result<Vec<u8>, Error> {
        self.validity.encloses(validity)?;
        let issuer = self.key.public_key();
        distinct(&issuer, subject)?;
        let serial = self.serial.checked_add(1).ok_or(Error::Profile)?;
        let info = Profile {
            role,
            serial,
            validity,
            subject,
            issuer: &issuer,
        }
        .tbs()?;
        // A failed signing attempt also burns the pair and serial.
        self.history.reserve(subject)?;
        self.serial = serial;
        Ok(signed(&info, &self.key.sign(&info, b"")?))
    }
}

pub struct Root {
    number: u64,
    domain: String,
    issuer: Issuer,
    cert: Vec<u8>,
}
pub struct Intermediate {
    generation: Option<distribution::IssuingGeneration>,
    domain: String,
    root: PublicKey,
    issuer: Issuer,
    cert: Vec<u8>,
}

/// Public validation material, provisioned independently of the peer.
pub struct Anchor {
    domain: String,
    key: PublicKey,
    cert: Vec<u8>,
}

impl Root {
    pub fn generate(domain: &str, validity: Validity) -> Result<Self, Error> {
        Self::with_history(
            domain,
            validity,
            History::Memory(Arc::default()),
            SigningKey::generate()?,
            None,
        )
    }
    fn with_history(
        domain: &str,
        validity: Validity,
        history: History,
        key: SigningKey,
        previous: Option<u64>,
    ) -> Result<Self, Error> {
        Identity::node(domain).map_err(|_| Error::Profile)?;
        let subject = key.public_key();
        let info = Profile {
            role: Role::Root(domain),
            serial: 1,
            validity,
            subject: &subject,
            issuer: &subject,
        }
        .tbs()?;
        // Never sign before the pair and generation have committed together.
        let number = history.reserve_root(&subject, previous)?;
        let cert = signed(&info, &key.sign(&info, b"")?);
        let issuer = Issuer {
            history,
            key,
            serial: 1,
            validity,
        };
        Ok(Self {
            number,
            domain: domain.into(),
            issuer,
            cert,
        })
    }
    pub fn anchor(&self) -> Anchor {
        Anchor {
            domain: self.domain.clone(),
            key: self.issuer.key.public_key(),
            cert: self.cert.clone(),
        }
    }
    pub fn intermediate(&mut self, validity: Validity) -> Result<Intermediate, Error> {
        let key = SigningKey::generate()?;
        let cert = self.issuer.issue(
            Role::Intermediate(&self.domain),
            &key.public_key(),
            validity,
        )?;
        Ok(Intermediate {
            generation: None,
            domain: self.domain.clone(),
            root: self.issuer.key.public_key(),
            issuer: Issuer {
                history: self.issuer.history.clone(),
                key,
                serial: 0,
                validity,
            },
            cert,
        })
    }
}

impl Intermediate {
    pub fn certificate(&self) -> &[u8] {
        &self.cert
    }
    /// The caller supplies the independently authorized identity. A CSR only
    /// proves possession of the corresponding composite key.
    pub fn issue(
        &mut self,
        csr: &[u8],
        authorized: &Identity,
        validity: Validity,
    ) -> Result<Vec<u8>, Error> {
        if authorized.trust_domain() != self.domain {
            return Err(Error::Profile);
        }
        let key = PublicKey::verify_workload_csr(csr, authorized)?;
        distinct(&self.root, &key)?;
        let mut issue = || {
            self.issuer
                .issue(Role::Workload(authorized), &key, validity)
        };
        match &self.generation {
            Some(generation) => generation.while_current(issue),
            None => issue(),
        }
    }
}

fn verify(
    der: &[u8],
    role: Role<'_>,
    issuer: &PublicKey,
    now: i64,
) -> Result<(PublicKey, Validity), Error> {
    if der.len() > 12_288 {
        return Err(Error::Profile);
    }
    let (rest, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| Error::Profile)?;
    if !rest.is_empty() {
        return Err(Error::Profile);
    }
    let validity = Validity::new(
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    )?;
    if now < validity.start || now >= validity.end {
        return Err(Error::Profile);
    }
    let serial = u64::try_from(&cert.serial).map_err(|_| Error::Profile)?;
    let key = PublicKey::decode(&cert.public_key().subject_public_key.data)?;
    let info = Profile {
        role,
        serial,
        validity,
        subject: &key,
        issuer,
    }
    .tbs()?;
    let signature = &cert.signature_value.data;
    // Exact reconstruction also rejects surplus extensions, unused bits,
    // algorithm parameters, alternate issuers and noncanonical encodings.
    if signed(&info, signature) != der {
        return Err(Error::Profile);
    }
    issuer.verify_strict(&info, b"", signature)?;
    if let Role::Workload(expected) = role {
        let uri =
            crate::certificate::spiffe_uri_from_parsed_svid(&cert).map_err(|_| Error::Profile)?;
        if uri != expected.to_spiffe_uri() {
            return Err(Error::Profile);
        }
    }
    Ok((key, validity))
}

impl Anchor {
    pub fn certificate(&self) -> &[u8] {
        &self.cert
    }
    /// Verify only this closed profile. The expected identity and clock must
    /// come from the relying party. A verified key carries no authorization.
    pub fn verify_chain(
        &self,
        intermediate: &[u8],
        leaf: &[u8],
        expected: &Identity,
        now: i64,
    ) -> Result<PublicKey, Error> {
        if self.domain != expected.trust_domain() {
            return Err(Error::Profile);
        }
        let (root, rv) = verify(&self.cert, Role::Root(&self.domain), &self.key, now)?;
        if root.encode() != self.key.encode() {
            return Err(Error::Key);
        }
        let (ca, cv) = verify(intermediate, Role::Intermediate(&self.domain), &root, now)?;
        rv.encloses(cv)?;
        distinct(&root, &ca)?;
        let (workload, wv) = verify(leaf, Role::Workload(expected), &ca, now)?;
        cv.encloses(wv)?;
        distinct(&root, &workload)?;
        distinct(&ca, &workload)?;
        Ok(workload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::parse_x509_certificate;

    #[test]
    fn only_the_authorized_workload_under_the_pinned_root() -> Result<(), Error> {
        let validity = Validity::new(1_700_000_000, 2_600_000_000)?;
        let now = 1_800_000_000;
        let short = Validity::new(now, now + 300)?;
        let mut root = Root::generate("example.org", validity)?;
        let anchor = root.anchor();
        let mut ca = root.intermediate(Validity::new(now, now + 600)?)?;
        let workload = SigningKey::generate()?;
        let id = Identity::new("example.org", "ns", "worker");
        let wrong = Identity::new("example.org", "ns", "other");
        let foreign = Identity::new("other.org", "ns", "worker");
        let csr = workload.workload_csr(&id)?;
        assert!(ca.issue(&csr, &wrong, short).is_err());
        assert!(
            ca.issue(&workload.workload_csr(&foreign)?, &foreign, short)
                .is_err()
        );
        assert!(ca.issue(&csr, &id, validity).is_err());
        assert!(
            ca.issue(&ca.issuer.key.workload_csr(&id)?, &id, short)
                .is_err()
        );
        assert!(
            ca.issue(&root.issuer.key.workload_csr(&id)?, &id, short)
                .is_err()
        );
        let leaf = ca.issue(&csr, &id, short)?;
        let intermediate = ca.certificate();
        let key = anchor.verify_chain(intermediate, &leaf, &id, now)?;
        assert_eq!(key.encode(), workload.public_key().encode());
        let (_, parsed) = parse_x509_certificate(&leaf).unwrap();
        let ku = parsed.key_usage().unwrap().unwrap();
        assert!(ku.critical && ku.value.digital_signature() && !ku.value.key_cert_sign());
        let eku = parsed.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth && eku.value.client_auth);
        assert!(parsed.subject_alternative_name().unwrap().unwrap().critical);
        for (der, depth) in [(anchor.certificate(), 1), (intermediate, 0)] {
            let (_, cert) = parse_x509_certificate(der).unwrap();
            let bc = cert.basic_constraints().unwrap().unwrap();
            assert!(bc.critical && bc.value.ca);
            assert_eq!(bc.value.path_len_constraint, Some(depth));
            let ku = cert.key_usage().unwrap().unwrap();
            assert!(ku.critical && ku.value.key_cert_sign() && !ku.value.digital_signature());
            assert!(crate::certificate::spiffe_uri_from_svid(der).is_err());
        }
        assert!(
            anchor
                .verify_chain(intermediate, &leaf, &wrong, now)
                .is_err()
        );
        assert!(
            anchor
                .verify_chain(intermediate, &leaf, &id, now - 1)
                .is_err()
        );
        assert!(
            anchor
                .verify_chain(intermediate, &leaf, &id, now + 300)
                .is_err()
        );
        assert!(anchor.verify_chain(&leaf, intermediate, &id, now).is_err());
        let other = Root::generate("example.org", validity)?.anchor();
        assert!(other.verify_chain(intermediate, &leaf, &id, now).is_err());
        let sibling = root.intermediate(validity)?;
        assert!(
            anchor
                .verify_chain(sibling.certificate(), &leaf, &id, now)
                .is_err()
        );
        for pos in [leaf.len() - 1, leaf.len() - 200] {
            let mut damaged = leaf.clone();
            damaged[pos] ^= 1;
            assert!(
                anchor
                    .verify_chain(intermediate, &damaged, &id, now)
                    .is_err()
            );
        }
        let mut trailing = leaf.clone();
        trailing.push(0);
        assert!(
            anchor
                .verify_chain(intermediate, &trailing, &id, now)
                .is_err()
        );
        let new_key = SigningKey::generate()?;
        let rotated = ca.issue(
            &new_key.workload_csr(&id)?,
            &id,
            Validity::new(now + 290, now + 590)?,
        )?;
        assert_eq!(
            anchor
                .verify_chain(ca.certificate(), &rotated, &id, now + 300)?
                .encode(),
            new_key.public_key().encode()
        );
        assert_ne!(
            parsed.serial,
            parse_x509_certificate(&rotated).unwrap().1.serial
        );
        eprintln!(
            "DER bytes: root={} intermediate={} leaf={} csr={}",
            anchor.certificate().len(),
            ca.certificate().len(),
            leaf.len(),
            csr.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn concurrent_issuers_cannot_both_certify_one_pair() -> Result<(), Error> {
        let window = Validity::new(100, 900)?;
        let mut root = Root::generate("example.org", window)?;
        let mut left = root.intermediate(window)?;
        let mut right = root.intermediate(window)?;
        let id = Identity::new("example.org", "ns", "worker");
        let csr = SigningKey::generate()?.workload_csr(&id)?;
        let ready = std::sync::Barrier::new(2);
        let issue = |ca: &mut Intermediate| {
            ready.wait();
            ca.issue(&csr, &id, window)
        };
        let pair = std::thread::scope(|s| {
            let a = s.spawn(|| issue(&mut left));
            let b = issue(&mut right);
            (a.join().unwrap(), b)
        });
        assert!(matches!(
            pair,
            (Ok(_), Err(Error::ReusedComponent)) | (Err(Error::ReusedComponent), Ok(_))
        ));
        Ok(())
    }

    #[test]
    fn issuance_remembers_both_components_across_generations() -> Result<(), Error> {
        use distribution::Publisher;

        let id = Identity::new("example.org", "ns", "worker");
        let window = Validity::new(100, 900)?;
        let mut publisher = Publisher::new("example.org", Validity::new(10, 1000)?)?;
        let mut first = publisher.intermediate(window)?;
        let mut sibling = publisher.intermediate(window)?;
        let mut original = SigningKey::generate()?;
        let csr = original.workload_csr(&id)?;
        first.issue(&csr, &id, window)?;
        let reused = |result| assert!(matches!(result, Err(Error::ReusedComponent)));
        reused(sibling.issue(&csr, &id, window));

        publisher.rotate(110, 110, 1200)?;
        publisher.rotate(120, 120, 1400)?;
        let later = Validity::new(120, 800)?;
        let mut next = publisher.intermediate(later)?;
        reused(next.issue(&csr, &id, later));
        let old_ca = first.issuer.key.workload_csr(&id)?;
        reused(next.issue(&old_ca, &id, later));

        // Both mixed CSRs have valid proofs of possession. Reject each
        // reused half without consuming the unused half of the fresh pair.
        let mut fresh = SigningKey::generate()?;
        std::mem::swap(&mut original.ec, &mut fresh.ec);
        reused(next.issue(&original.workload_csr(&id)?, &id, later));
        reused(next.issue(&fresh.workload_csr(&id)?, &id, later));
        std::mem::swap(&mut original.ec, &mut fresh.ec);
        let renewed = fresh.workload_csr(&id)?;
        let leaf = next.issue(&renewed, &id, later)?;
        publisher
            .subscribe()
            .verify_chain(next.certificate(), &leaf, &id, 130)?;
        assert!(matches!(
            first.issue(&renewed, &id, later),
            Err(Error::RetiredIssuer)
        ));
        assert!(matches!(
            first.issuer.history.reserve(&fresh.public_key()),
            Err(Error::ReusedComponent)
        ));
        Ok(())
    }

    #[test]
    fn independently_reject_either_shared_component() -> Result<(), Error> {
        let a = SigningKey::generate()?.public_key();
        let b = SigningKey::generate()?.public_key();
        let mut mixed = a.encode();
        mixed[super::super::PQ_KEY..].copy_from_slice(&b.encode()[super::super::PQ_KEY..]);
        let mixed = PublicKey::decode(&mixed)?;
        distinct(&a, &b)?;
        assert!(distinct(&a, &mixed).is_err());
        assert!(distinct(&b, &mixed).is_err());
        Ok(())
    }

    #[test]
    fn a_valid_signature_does_not_authorize_a_different_role() -> Result<(), Error> {
        let validity = Validity::new(1_700_000_000, 1_700_000_600)?;
        let mut root = Root::generate("example.org", validity)?;
        let mut ca = root.intermediate(validity)?;
        let id = Identity::new("example.org", "ns", "worker");
        let unauthorized_ca = ca.issuer.issue(
            Role::Intermediate("example.org"),
            &SigningKey::generate()?.public_key(),
            validity,
        )?;
        ca.issuer
            .key
            .public_key()
            .verify_certificate_signature(&unauthorized_ca)?;
        assert!(
            root.anchor()
                .verify_chain(ca.certificate(), &unauthorized_ca, &id, validity.start)
                .is_err()
        );
        assert!(Validity::new(5, 5).is_err());
        assert!(Validity::new(0, i64::MAX).is_err());
        Ok(())
    }
}
