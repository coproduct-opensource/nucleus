// SPDX-License-Identifier: MIT
//! The shared TLS provider choice for Nucleus. Callers control when to
//! install the process default or supply a provider to a single TLS builder.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::unreachable,
        clippy::todo
    )
)]

/// Construct the existing ring-backed provider with rustls's ring defaults.
/// Ring offers classical key exchange. Changing the provider requires a
/// separate interoperability and cryptography review.
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    #[expect(
        deprecated,
        reason = "rustls 0.23.48 deprecates ring for its lack of PQ key exchange; preserve the reviewed TLS selection"
    )]
    rustls::crypto::ring::default_provider()
}

/// Use the provider selected at process startup. Never replace an operator's
/// provider or silently select a provider from unified Cargo features.
pub fn installed_provider() -> Result<std::sync::Arc<rustls::crypto::CryptoProvider>, rustls::Error>
{
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| rustls::Error::General("TLS provider not installed".into()))
}

/// Keep rustls's safe protocol defaults, with the concrete client or server
/// constructor visible at the call site for the acceptor census.
pub fn configured<S: rustls::ConfigSide>(
    build: impl FnOnce(
        std::sync::Arc<rustls::crypto::CryptoProvider>,
    ) -> rustls::ConfigBuilder<S, rustls::WantsVersions>,
) -> Result<rustls::ConfigBuilder<S, rustls::WantsVerifier>, rustls::Error> {
    build(installed_provider()?).with_safe_default_protocol_versions()
}

#[cfg(test)]
mod tests {
    #[test]
    fn provider_selection_is_explicit_and_preserved() {
        use rustls::crypto::CryptoProvider;
        assert!(super::installed_provider().is_err());
        assert!(CryptoProvider::get_default().is_none());
        super::ring_provider().install_default().unwrap();
        let selected = super::installed_provider().unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &selected,
            CryptoProvider::get_default().unwrap()
        ));
    }
}
