# Experimental composite X.509-SVID

The feature `experimental-composite-svid` is off by default. It has no
production trust-store, CA or TLS integration. The signature profile is
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), OID
`1.3.6.1.5.5.7.6.54`. Both ML-DSA-87 and ECDSA P-521 must verify.

## Scope and authority

The issuer accepts a canonical PKCS #10 CSR only for the independently
authorized identity supplied by its caller. A CSR proves key possession.
The application must decide who may request each SPIFFE ID. The validator
accepts a fixed three-certificate profile with one intermediate and a
separately pinned root. It reconstructs each signed certificate and checks
the entire encoding, including roles, CA depth, key usages and identities.
It deliberately rejects other encodings even when a general PKIX validator
would accept them.

The in-process publisher generates roots and owns the update channel.
Subscribers read complete generations. Rotation replaces the signing root,
keeps the previous public anchor until an exclusive deadline and refuses
another overlapping transition. A zero-length overlap cuts over immediately.
A previously issued intermediate can still sign until its key is destroyed.
Its signatures cease to validate under the retired anchor at the deadline.

All callers must supply trusted Unix seconds. A shared high-water mark rejects
backdated observations. A clock jump forward can therefore cause an outage.
The mark and generation live only for the lifetime of this publisher.
The subscriber reports which generation and which anchor accepted a chain.
The public bundle contains concatenated DER roots. An exported copy cannot
enforce its own expiry. The verifier must use current state on each decision.

Remote distribution, durable rollback protection, revocation, production
authorization and TLS negotiation are outside this experiment. No on-wire
compatibility fallback is enabled.

## Verification

Run from the workspace root.

```text
cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib composite::
cargo run --locked -p nucleus-identity --features experimental-composite-svid --example check_composite_components
```

The second command needs OpenSSL with ML-DSA support. On 2026-12-13 UTC,
OpenSSL 3.6.3 verified each of the six component signatures on a generated
chain and rejected each altered signature.

An independent local interoperability trial used OpenJDK 26.0.1 and
Bouncy Castle Java 1.87 (bcprov, bcpkix and bcutil for jdk18on). Use the
BC provider explicitly for the following checks.

1. Parse the Rust DER with the X.509 CertificateFactory. Verify the root
   against itself, the intermediate against the root and the leaf against
   the intermediate. Validate the leaf and intermediate as a PKIX CertPath
   using the root as the sole TrustAnchor. The trial disabled revocation
   checking and used a one-hour validity interval.
2. Check the Rust PKCS10CertificationRequest signature with a
   JcaContentVerifierProviderBuilder and the request's SubjectPublicKeyInfo.
3. Generate a fresh BC key pair with MLDSA87-ECDSA-P521-SHA512. Use an
   empty X.500 subject and one extension request containing a critical
   URI SAN for `spiffe://example.org/ns/ns/sa/worker`. Sign the CSR and
   the ASCII bytes `interop` separately with the default empty context.
4. Verify both signatures in Rust, issue a workload leaf from that CSR,
   then repeat the BC PKIX check. Flip a byte in each signature component
   separately and require BC to reject each altered leaf signature.

Both path checks passed, both CSRs verified and the corruptions failed.
The public-only fixture `src/composite/bc187.json` replays step 3's outputs
against Rust, including wrong message and wrong context controls. Its DER
CSR SHA-256 is `58c76f99973fa7e0db68822e2b08d3a155af37933a63de98ebfc70e18565b937`.
This fixture does not repeat the external PKIX check. Independent review
and composite TLS interoperability remain separate release requirements.
