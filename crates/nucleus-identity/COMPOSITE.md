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
This rule applies within one publisher. It cannot revoke exported keys
or terminate established sessions.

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
registry by value to `Publisher::with_registry`. The handle cannot be cloned.
Only the private issuance history shares it across rotations and intermediates.
Use a local filesystem with working exclusive locks and a stable file identity.
Both initialization and recovery select redb's exclusive writer mode. A second
publisher must wait until the first publisher and **all** its intermediates
drop, including retired intermediates. Subscribers hold only public material.
An attempted competing open fails. Do not initialize another file to retry.
This excludes concurrent writers to that file. It cannot coordinate distinct
registries for one domain. ID-only recovery accepts copied or restored files.
Reopening creates a fresh root. Provision its anchor independently. The
registry stores no private keys. In format v2, startup and rotation each
commit a strictly increasing generation number before announcing the root.
An interrupted publication can leave a gap. Rotation checks that the stored
counter still matches the published generation. A missing counter, stale
rotation or overflow stops publication. A single immediate two-phase transaction
reserves both root signing components and the generation before signing.
A stale counter or reused component aborts the entire reservation.
After commit, signing or publication failure consumes all three. If the
published generation falls behind durable state, further rotation fails
closed. Reopen the intact registry under the recovery procedure above.
The publisher generates keys outside the cutover lock. Readers can wait
for both the storage commit and self-signature under that lock.

Format v1 lacks a trustworthy generation history. The two formats use
different metadata tables and reject each other. There is no automatic
migration. Preserve any existing v1 registry and stop for an independently
reviewed migration. Never reset the counter by replacing the database.

One immediate, two-phase redb transaction checks and records both signing
fingerprints before each signature. A lost response can consume keys without
issuing a certificate. Use fresh components on retry. Competing requests
serialize inside the database. Unlike the abstract length check in #3782,
there is no client-side version token. This implements only the signing
portion of #3766. Key exchange allocations, detection of a restored or cloned
database with the same ID, and continuous trust across restarts remain open.
The process-exit test exercises recovery after commit on a live filesystem.
It does not simulate a power failure.

### Planned shutdown with a separately pinned checkpoint

For the experimental durable publisher, stop issuance and drop every
intermediate, including retired issuers. Call `Publisher::shutdown_checkpoint`
once. This consumes the publisher even on error. A memory-only publisher or
a remaining issuer prevents checkpoint creation. The operation scans the
complete fingerprint table once, outside the issuance path.

Retain the returned 64 bytes alongside the expected registry ID and trust
domain in independently protected storage. On the next start, call
`SigningRegistry::open_checkpoint` with that exact record. The check covers
the domain, ID, generation and ordered set of signing fingerprints in one
logical snapshot. A different history fails even at the same generation
and entry count. A newer database also fails. Never fall back to ID-only
recovery if this check fails.

The caller must serialize shutdown and restart, durably record the latest
checkpoint, and consume it before permitting new writes. A missing, stale
or uncertain handoff requires independent recovery review. A byte-identical copy can
still satisfy the check. This cannot ensure single-writer ownership across
machines, detect rollback of the external pin or recover a crash between
checkpoints. The ID-only opener retains its existing semantics.

For a single-host handoff, use `Publisher::shutdown_to` with a fresh path in
a private, independently protected directory outside the registry restore
set. It holds the registry lock until the pending digest and directory entry
are synced. Keep the expected ID, domain and selected pin path independently.
Call `Publisher::resume_from` with those inputs. Under an exclusive pin
writer, the transaction removes the pending digest, validates the locked
registry and commits before allocating a new root. Validation failure rolls
back removal. Losing the reply after commit burns the pin. Each subsequent
shutdown needs a new path. Never delete and recreate a pin to retry.

The single-use guarantee assumes a stable file identity and working exclusive
locks. Copying or restoring the pin file, using another opener or choosing an
older handoff is outside the model. This experimental adapter provides no
hardware rollback protection or distributed coordination. Treat any failure
as a stop condition. Never fall back to an unchecked opener.

All callers must supply trusted Unix seconds. A shared high-water mark rejects
backdated observations. A clock jump forward can therefore cause an outage.
The clock mark lives only for the lifetime of this publisher. Generation
numbers persist only within one intact v2 registry. In-memory publishers
start at generation 1.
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

## Release rotation with durable signing history

Build once on Unix. Run the same binary with and without `--durable`.
The optional sample count defaults to 50 and accepts 1 through 3900.
Each process starts a new lineage. The durable variant creates a temporary
database, closes the publisher after the last rotation, reopens the registry
with its original domain and ID, then removes the temporary directory.

```text
cargo build --locked --release -p nucleus-identity --features experimental-durable-svid --example benchmark_composite_rotation
/usr/bin/time -l target/release/examples/benchmark_composite_rotation 250
/usr/bin/time -l target/release/examples/benchmark_composite_rotation --durable 250
```

On macOS arm64 with Rust 1.96.1 on 2026-12-13 UTC, six processes ran
in order M, D, D, M, M, D (memory and durable). Each discarded five
warmups and measured 250 complete immediate rollovers. Each cell below
gives the median of three per-process nearest-rank p50 or p95 values.

| Operation | Memory p50 / p95 (ms) | Durable p50 / p95 (ms) |
| --- | ---: | ---: |
| Root rotation | 0.821 / 1.647 | 9.324 / 12.952 |
| Leaf issuance | 0.815 / 1.619 | 9.558 / 12.426 |
| Chain verification | 1.130 / 1.189 | 4.038 / 5.245 |
| Complete rollover | 4.663 / 6.171 | 36.797 / 43.029 |

Before the v2 generation counter, median throughput was 208.798/s in memory and 26.774/s with immediate
two-phase registry writes. Median peak process RSS was 8,650,752 and
9,797,632 bytes respectively. Leaf DER p50 and p95 were 7,835 bytes
in all six runs. The three closed databases occupied 196,608 to
282,624 bytes. All reopened in 3.583 to 3.962 ms outside the rotation clock.

These are end-to-end local measurements. Even chain verification, which
does not reserve signing components, took longer in the durable runs.
The difference cannot be attributed entirely to storage latency. Reopening
after a clean close does not demonstrate recovery from power loss, rollback
protection or recovery of the signing keys.

## In-memory TLS 1.3 experiment

The feature's test build alone exchanges rustls handshake records between
two fresh peers. Each peer requires the expected SPIFFE ID, a pinned
intermediate, the live trust publisher and both signature components on
CertificateVerify. The provider permits only TLS_AES_256_GCM_SHA384 and
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) group 0x11ED.
Ephemeral P-384 and ML-KEM-1024 material is generated for each exchange.
Resumption is disabled.

The test `both_peers_require_both_certificate_verify_components` exercises
five faults in each direction. It strips either signature, substitutes
either signature with one from a fresh key over the same transcript, or
appends a byte. Each handshake must reach signature verification and return
`BadSignature`. A failure during key exchange or certificate path validation
would fail the test. The positive control completes mutual authentication.

The signature scheme 0xFE54 is a local private-use value. It has no standardized
interoperability claim. The test uses the empty composite context from
[draft-ietf-tls-composite-mldsa-00](https://datatracker.ietf.org/doc/html/draft-ietf-tls-composite-mldsa-00#section-3).
No listener or production provider changes are included. Standardized TLS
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

### Release connection cost

On 2026-12-14 UTC, macOS arm64, rustc 1.96.1, both peers ran in one
process. Every sample created fresh connections including the initial
hybrid key share, completed mutual authentication, checked the profile
above and dropped the connections. Sessions and tickets were disabled.
R shared the two rustls configurations and existing credentials. F also
created a fresh publisher, root, intermediate, two workload credentials
and both configurations in every sample. F is a setup stress case.

| Case | p50 (ms) | p95 (ms) | Connections/s | Peak process RSS (bytes) |
| --- | ---: | ---: | ---: | ---: |
| R | 6.964 | 7.984 | 141.411 | 11,911,168 |
| F | 12.522 | 14.316 | 79.432 | 12,107,776 |

Run the release test executable printed by Cargo as `$TEST`. Use a new
process each time in order R, F, F, R, R, F.

```text
cargo test --locked --release -p nucleus-identity --features experimental-composite-svid --lib --no-run
/usr/bin/time -l "$TEST" --exact composite::tests::handshake::measure_reused_credentials --ignored --nocapture
/usr/bin/time -l "$TEST" --exact composite::tests::handshake::measure_fresh_credentials --ignored --nocapture
```

Each process discarded five warmups and timed 250 serial connections.
The table gives medians of three process results per column, using
nearest-rank percentiles within each process. Peak RSS includes the
test harness and warmups. These figures exclude network delay and
concurrency. They cannot establish per-connection memory, production
latency or a speedup over the differently timed debug experiment.

## Independent CertificateVerify signatures

On 2026-12-13 UTC two in-memory mutual handshakes used rustls on both
sides. A separate OpenJDK 26.0.1 process using Bouncy Castle Java 1.87
supplied one signing key in each handshake, first for the client and
then for the server. Both handshakes completed with the private scheme
above. The Java process kept its private keys in memory.

To repeat the live experiment, replace one test signer at a time with
an external signer. Have BC generate a fresh MLDSA87-ECDSA-P521-SHA512
key and sign a CSR as in step 3 above, using the matching service account
(`client` or `server`). Issue its certificate with the Rust intermediate.
Pass the exact rustls signer input to BC, check the role prefix and 48-byte
transcript hash length, and return the BC signature with empty context.
In each run also capture the Rust peer's public leaf, verifier input and
signature. BC verified both Rust signatures using the corresponding leaf
keys and rejected changes to the role label, transcript hash and each
signature component separately.

Run `cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib bouncy_castle_certificate_verify_inputs`
to replay the two BC signatures, public CSRs and signed messages from
`src/composite/bc187-tls.json`. The test checks both identities, role
reflection, transcript modification and corruption of either component.
It requires no Java installation. The external signer was temporary.
Replay does not repeat the live BC verification of Rust signatures.

Run `cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib reconstruct_mutual_certificate_verify`
to check a fresh mutual handshake with 1 KiB record limits. A test observer
collects the plaintext hellos and authenticated handshake fragments in memory.
The test reconstructs the [RFC 8446 transcript](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.1)
with SHA-384 and verifies both composite signatures without using rustls's
transcript calculation. It also checks rejection of a swapped role and a
changed hash. Both peers use rustls and the experimental private scheme.
The test covers full handshakes with and without HelloRetryRequest. In the
retry case only, the client sends an initial X25519 share to a hybrid-only
server. Both peers must negotiate SecP384r1MLKEM1024. The observer replaces
ClientHello1 with the synthetic message_hash and checks that neither
signature verifies over the unmodified message sequence. Resumption is
disabled.

In a separate [offline replay](../../docs/composite-transcript-replay.md),
Bouncy Castle TLS computed both peers' CertificateVerify inputs from
the captured handshake messages. All four signatures verified and
34 negative controls failed as expected. A separate
[live BC client](../../docs/composite-transcript-replay.md#live-bouncy-castle-client)
completed direct and retry handshakes against rustls with a private
scheme adapter. The [reverse trial](../../docs/composite-transcript-replay.md#live-bouncy-castle-server)
also passed. Standardized negotiation and independent review remain open.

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
exchange. This OpenSSL trial did not exercise composite authentication.

## Atomic root reservation comparison

On macOS arm64 with Rust 1.96.1 on 2026-12-13 UTC, the durable release
benchmark above compared B (fb7ce2ece, separate commits for root keys and
generation) with C (joint reservation). Eight processes ran in order
B C C B B C C B, each with a fresh database, five warmups and 250 measured
rollovers. Complete rollovers per second in that order were 21.464, 30.425,
31.397, 23.767, 22.414, 33.553, 32.647 and 27.636. The median across four
processes rose from 23.09 to 32.02 per second. Median per-process root
rotation p50 fell from 15.864 to 8.339 ms. Both revisions used immediate
two-phase durability. This single-host comparison measures sequential
throughput. The reader experiment below measures concurrent access.

## Bundle reads during immediate root replacement

Build the durable release example above. Add `--reader` to measure publication
separately from leaf issuance and chain verification.

```text
/usr/bin/time -l target/release/examples/benchmark_composite_rotation --reader 250
/usr/bin/time -l target/release/examples/benchmark_composite_rotation --durable --reader 250
```

One reader polls the public bundle from writer thread launch until it sees
a new generation or observes writer completion. Each read must match the
old or new DER bytes for its generation. After joining the writer, the
reader requires exactly one generation advance and a different root. A
sample with no reads fails the run. The writer times only the rotation.

On 2026-12-13 UTC, macOS arm64 and Rust 1.96.1, eight fresh processes ran
in order A B B A A B B A with five warmups and 250 measurements each.
A used memory and B used a fresh durable registry. Each cell is the median
of four process-level nearest-rank percentiles.

| Measurement | A p50 | A p95 | B p50 | B p95 |
| --- | ---: | ---: | ---: | ---: |
| Slowest bundle read per rotation (ms) | 0.453 | 1.283 | 8.122 | 10.313 |
| First read after joining the writer (ns) | 167 | 334 | 521 | 1,042 |
| Writer rotation (ms) | 0.843 | 1.707 | 9.035 | 11.426 |

The worst individual read took 3.529 ms in memory and 16.113 ms with
durability. Maximum process RSS across runs reached 8,241,152 and
9,453,568 bytes respectively, including warmup. The reader times include
scheduling, lock acquisition and bundle copying. They cannot isolate
lock wait or predict the latency of a typical request. The durable writer
holds publication through reservation and signing to keep stale issuers
from crossing the cutover.
