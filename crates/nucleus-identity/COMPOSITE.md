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
Publisher-issued intermediates can issue only in their original generation.
They check the publisher channel after validating the CSR and hold its read
lock through reservation and signing. A rotation waits for admitted signing
operations before publishing the new generation. A retired issuer rejects
new requests before consuming either component, including during overlap.
Existing chains remain verifiable until the earlier of expiry and retirement.
Closing the publisher rejects subsequent requests. An operation admitted
before closure can finish. Standalone roots have no publisher lifetime.
This rule applies within one publisher. It cannot revoke exported keys,
fence separate publishers sharing a registry, or revoke an established session.

Every root, intermediate and workload certificate in a publisher's lineage
requires two fresh signing components. Issuers share a registry of SHA-512
fingerprints of the separate public keys. After profile validation and before
signing, issuance reserves both fingerprints atomically. A collision consumes
neither new fingerprint. A signing failure retains the reservation. Renewals
therefore need a fresh key pair and CSR. The registry grows with issuance
and survives rotations while any issuer retains it. By default independent
roots and restarted publishers start separate histories.

### Optional persistent signing history on Unix

Enable `experimental-durable-svid` explicitly. Call `SigningRegistry::initialize`
once on a new file in a private, stable local directory. Retain its random
`id()` independently. After restart, call `SigningRegistry::open` with that
ID and the expected trust domain. Treat any error as a stop condition. Never
fall back to initialization or an in-memory publisher on failure. Pass the
registry to `Publisher::with_registry` and share clones for the same lineage.
The new publisher creates a fresh root and restarts its generation counter.
Provision its anchor independently. The registry stores no private keys.

One immediate, two-phase redb transaction checks and records both signing
fingerprints before each signature. A lost response can consume keys without
issuing a certificate. Use fresh components on retry. Competing requests
serialize inside the database. Unlike the abstract length check in #3782,
there is no client-side version token. This implements only the signing
portion of #3766. Key exchange allocations, detection of a restored or cloned
database with the same ID, and continuous trust across restarts remain open.
The process-exit test exercises recovery after commit on a live filesystem.
It does not simulate a power failure.

All callers must supply trusted Unix seconds. A shared high-water mark rejects
backdated observations. A clock jump forward can therefore cause an outage.
The mark and generation live only for the lifetime of this publisher.
The subscriber reports which generation and which anchor accepted a chain.
The public bundle contains concatenated DER roots. An exported copy cannot
enforce its own expiry. The verifier must use current state on each decision.

Remote distribution, durable rollback protection, revocation, production
authorization and production TLS negotiation are outside this experiment. No on-wire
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

## Local performance baseline

Build and run the benchmark using the same profile for each comparison.

```text
cargo build --locked -p nucleus-identity --features experimental-composite-svid --example benchmark_composite_rotation
/usr/bin/time -l target/debug/examples/benchmark_composite_rotation
```

In a macOS arm64 debug run on 2026-12-13 UTC, 50 full immediate rotations
after five warmups produced these nearest-rank measurements.

| Operation | p50 | p95 |
| --- | ---: | ---: |
| Root replacement | 16.74 ms | 32.49 ms |
| Leaf issuance including CSR verification | 15.40 ms | 46.12 ms |
| Chain verification | 23.52 ms | 23.75 ms |
| Complete iteration | 94.15 ms | 120.63 ms |
| Leaf DER | 7,835 bytes | 7,835 bytes |

The single-threaded run completed 10.25 iterations per measured second.
Maximum process RSS including warmup was 9,273,344 bytes. This is an
in-process diagnostic with concurrent local tests. Release builds, remote
distribution and network handshakes need their own measurements.

With the signing-component registry enabled, a second 50-iteration debug
run on the same platform reached 9.93 rollovers per second and 9,404,416
bytes maximum RSS. Leaf issuance p50/p95 was 16.01/42.56 ms, chain
verification 24.45/24.60 ms and complete rollover 99.56/137.79 ms.
The run allocated 166 pairs (one initial root and three pairs for each
of 55 iterations including warmups). These short
runs under concurrent load cannot establish long-term memory costs.

## In-memory TLS 1.3 experiment

The feature's test build alone exchanges rustls handshake records between
two fresh peers. Each peer requires the expected SPIFFE ID, a pinned
intermediate, the live trust publisher and both signature components on
CertificateVerify. The provider permits only TLS_AES_256_GCM_SHA384 and
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) group 0x11ED.
Ephemeral P-384 and ML-KEM-1024 material is generated for each exchange.
Resumption is disabled.

The signature scheme 0xFE54 is a local private-use value. It has no
interoperability claim. The test uses the empty composite context from
[draft-ietf-tls-composite-mldsa-00](https://datatracker.ietf.org/doc/html/draft-ietf-tls-composite-mldsa-00#section-3).
No listener or production provider changes are included. Independent TLS
interoperability and cryptographic review remain mandatory before activation.

Run the optional timing diagnostic from the workspace root.

```text
cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib composite::tests::handshake::measure_handshake -- --ignored --nocapture
```

On a local macOS debug build, five warmups followed by 50 fresh mutual
handshakes yielded p50 133.77 ms and p95 150.12 ms (nearest rank).
Measurement starts after both connections are constructed and ends after
both peers complete and confirm the negotiated profile. It includes chain
validation twice per peer and excludes issuance, initial client key-share
generation, network latency. Other
local tests were running concurrently.

## Independent hybrid key exchange

Run the Unix-only interop check with OPENSSL set to an absolute executable
path, or with a suitable openssl on PATH.

```text
cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib composite::tests::openssl::both_roles -- --ignored --nocapture
```

On macOS, OpenSSL 3.6.3 and 4.1.0 each completed both client and server
exchanges against the experimental rustls group. Both roles constrain the
protocol to TLS 1.3, the group to SecP384r1MLKEM1024 and the suite to
TLS_AES_256_GCM_SHA384. The test checks group selection and encrypted
application data on ephemeral IPv4 loopback ports. It uses a fresh
classical server certificate pinned by the client solely to isolate key
exchange. Composite CertificateVerify interoperability remains open.
