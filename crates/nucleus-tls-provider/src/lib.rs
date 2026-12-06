// SPDX-License-Identifier: MIT
//! The shared TLS provider choice for Nucleus. Callers control when to
//! install the process default or supply a provider to a single TLS builder.

/// Construct the existing ring-backed provider with rustls's ring defaults.
/// Ring offers classical key exchange. Changing the provider requires a
/// separate interoperability and cryptography review.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    #[allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates ring for its lack of PQ key exchange; preserve the reviewed TLS selection"
    )]
    rustls::crypto::ring::default_provider()
}
