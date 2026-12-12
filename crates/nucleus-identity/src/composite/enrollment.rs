//! Restricted PKCS #10 profile for workload enrollment. The expected identity
//! comes from the relying party. A request never grants issuance authority.
use super::{Error, PublicKey, SigningKey};
use crate::Identity;
use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};
use yasna::{Tag, models::ObjectIdentifier};

fn algorithm(w: yasna::DERWriter<'_>) {
    w.write_sequence(|s| {
        s.next()
            .write_oid(&ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 5, 7, 6, 54]))
    });
}

fn signed(info: &[u8], signature: &[u8]) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|s| {
            s.next().write_der(info);
            algorithm(s.next());
            s.next().write_bitvec_bytes(signature, signature.len() * 8);
        })
    })
}

fn request_info(identity: &Identity, key: &PublicKey) -> Result<Vec<u8>, Error> {
    let uri = identity.to_spiffe_uri();
    if !uri.is_ascii() || Identity::from_spiffe_uri(&uri).as_ref().ok() != Some(identity) {
        return Err(Error::Profile);
    }
    let names = yasna::construct_der(|w| {
        w.write_sequence(|s| {
            s.next()
                .write_tagged_implicit(Tag::context(6), |uri_tag| uri_tag.write_ia5_string(&uri));
        })
    });
    let key = key.encode();
    Ok(yasna::construct_der(|w| {
        w.write_sequence(|s| {
            s.next().write_u8(0);
            s.next().write_sequence(|_| ());
            s.next().write_sequence(|spki| {
                algorithm(spki.next());
                spki.next().write_bitvec_bytes(&key, key.len() * 8);
            });
            s.next()
                .write_tagged_implicit(Tag::context(0), |attributes| {
                    attributes.write_set_of(|set| {
                        set.next().write_sequence(|attr| {
                            attr.next().write_oid(&ObjectIdentifier::from_slice(&[
                                1, 2, 840, 113549, 1, 9, 14,
                            ]));
                            attr.next().write_set_of(|values| {
                                values.next().write_sequence(|extensions| {
                                    extensions.next().write_sequence(|san| {
                                        san.next().write_oid(&ObjectIdentifier::from_slice(&[
                                            2, 5, 29, 17,
                                        ]));
                                        san.next().write_bool(true);
                                        san.next().write_bytes(&names);
                                    });
                                })
                            });
                        })
                    });
                });
        })
    }))
}

impl SigningKey {
    /// Request exactly one critical URI SAN and no other extensions.
    pub fn workload_csr(&self, identity: &Identity) -> Result<Vec<u8>, Error> {
        let info = request_info(identity, &self.public_key())?;
        Ok(signed(&info, &self.sign(&info, b"")?))
    }
}

impl PublicKey {
    /// Return the proof-of-possession key only for the expected canonical
    /// request. Rebuilding the profile also excludes extra attributes, CA
    /// requests, ambiguous SANs, alternate encodings and algorithm parameters.
    pub fn verify_workload_csr(der: &[u8], expected: &Identity) -> Result<Self, Error> {
        // Fixed profile with one SPIFFE ID (at most 2048 bytes).
        if der.len() > 10_240 {
            return Err(Error::Profile);
        }
        let (rest, csr) = X509CertificationRequest::from_der(der).map_err(|_| Error::Profile)?;
        if !rest.is_empty() {
            return Err(Error::Profile);
        }
        let key = Self::decode(
            &csr.certification_request_info
                .subject_pki
                .subject_public_key
                .data,
        )?;
        let info = request_info(expected, &key)?;
        let signature = &csr.signature_value.data;
        if signed(&info, signature) != der {
            return Err(Error::Profile);
        }
        key.verify_strict(&info, b"", signature)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::{GeneralName, ParsedExtension};

    #[test]
    fn exact_workload_and_proof_of_possession() {
        let key = SigningKey::generate().unwrap();
        let id = Identity::new("example.org", "ns", "worker");
        let mut der = key.workload_csr(&id).unwrap();
        let verified = PublicKey::verify_workload_csr(&der, &id).unwrap();
        assert_eq!(verified.encode(), key.public_key().encode());
        {
            let (_, parsed) = X509CertificationRequest::from_der(&der).unwrap();
            let mut extensions = parsed.requested_extensions().unwrap();
            let Some(ParsedExtension::SubjectAlternativeName(san)) = extensions.next() else {
                panic!()
            };
            assert_eq!(
                san.general_names,
                [GeneralName::URI("spiffe://example.org/ns/ns/sa/worker")]
            );
            assert!(extensions.next().is_none());
        }
        let different = Identity::new("example.org", "ns", "other");
        assert!(PublicKey::verify_workload_csr(&der, &different).is_err());
        let end = der.last_mut().unwrap();
        *end ^= 1;
        assert!(PublicKey::verify_workload_csr(&der, &id).is_err());
    }
}
