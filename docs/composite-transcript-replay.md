# Composite SVID transcript replay

## Reproducible OpenSSL component check

Run this from the workspace root with `OPENSSL` set to the absolute path
of an OpenSSL executable that supports ML-DSA-87 and context strings.

```text
cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib openssl_mutual_certificate_verify_components -- --ignored
```

On 2026-12-16 UTC, OpenSSL 3.6.3 and 4.1.0 each verified eight component
signatures from fresh rustls handshakes. Each invocation covers both peers,
both ML-DSA-87 and ECDSA P-521, and both direct and retry handshakes. Each
version rejected 28 controls. The test changes each signature, swaps the
role and changes the transcript hash. The retry case also tests the raw
transcript without the required message_hash substitution.

Only public keys, signatures and composite verification inputs reach the
CLI. The test requires explicit signature rejection. Command failures do
not count as negative results. Rust reconstructs the transcript and the
composite input. OpenSSL verifies the components separately. This does
not demonstrate native composite TLS negotiation or PKIX validation.

## Bouncy Castle replay

On 2026-12-14 UTC, Bouncy Castle TLS reconstructed the TLS 1.3
CertificateVerify inputs from two fresh rustls mutual handshakes.
The BC provider verified all four Rust composite signatures.

| Exchange | Valid signatures | Rejected controls |
| --- | ---: | ---: |
| Direct | 2 | 16 |
| HelloRetryRequest | 2 | 18 |

Both live peers used the [experimental profile](../crates/nucleus-identity/COMPOSITE.md)
and private signature scheme `0xfe54`. This was an offline replay. BC
did not negotiate the scheme, decrypt records, validate the SPIFFE
identity or verify Finished. The leaf public keys came from each
captured Certificate message. This result gives no independent assurance
about trust anchors, production key custody or rollout readiness.

## Repeat the experiment

Use main commit `6b3d79b1c52a10718fa03037a3cfa37e831298d9`
([#3822](https://github.com/coproduct-opensource/nucleus/pull/3822)).
The `crates/nucleus-identity` Git tree before observation was
`c69cce188541a9ada288a851619403a052c0556a`.

1. In an isolated test build, capture the byte vector returned by
   `MESSAGES.take()` after each completed handshake in
   `reconstruct_mutual_certificate_verify`. Keep the four-byte headers
   of the reassembled handshake messages. Exclude record headers,
   application data, traffic keys and signer inputs. Run
   `cargo test --locked -p nucleus-identity --features experimental-composite-svid --lib reconstruct_mutual_certificate_verify`.
2. In a separate process, use OpenJDK 26.0.1 and BC Java 1.87
   (`bctls`, `bcprov`, `bcutil`, `bcpkix` for jdk18on).
   Feed the messages in wire order to BC TLS `DeferredHash` using
   the TLS 1.3 SHA-384 PRF. For the retry case call
   `TlsUtils.adjustTranscriptForRetry` immediately after ClientHello1.
   Keep a second hash without the adjustment for a negative control.
3. Before hashing each CertificateVerify, use the corresponding server
   or client context with `TlsUtils.generate13CertificateVerify`.
   The trial used reflection for BC internals and a recording
   `TlsStreamSigner` to obtain the 146 input bytes. The adapter supplied
   the role, hash configuration and private scheme. BC constructed the
   role prefix and transcript digest.
4. Parse each leaf with BC's X.509 certificate factory. Verify the
   signature over the recorded input with BC `MLDSA87-ECDSA-P521-SHA512`.
   Require rejection for the opposite role, a changed transcript digest,
   a flipped first ML-DSA byte and a flipped final ECDSA byte, separately.
   For each retry signature also reject the unadjusted transcript.
   Include each CertificateVerify in the running hash for later messages.
5. Keep both verified signatures for each exchange. For each signer,
   substitute the other peer's first 4,627 bytes (ML-DSA), then separately
   substitute the other peer's remaining DER signature (ECDSA). Keep
   the original public key and input. All eight substitutions returned
   false. Presenting either component alone raised `SignatureException`
   in all eight cases. Reverify the intact signatures afterward.

The direct and retry captures had the following SHA-256 digests.
Fresh handshakes generate different bytes. Reproduce the verdicts above.

```text
9ac7a5a1e32300bbe37e021ce02f20646a409cd60da7b982c54c38d6626f9ee0  direct
000a6d2f70174b0c7101ce46c616035bb63c93dc1413d3c1a9e22bdf15db256c  retry
```

## Certificate paths against a separately supplied test root

A second run on 2026-12-14 UTC used commit
`e03f4ddbb4f8acd13e49aee24daa6994ae66506c` ([#3833](https://github.com/coproduct-opensource/nucleus/pull/3833)).
For each fresh handshake, the test copied the current Unix time and the
single public DER root from `roots.subscribe().bundle(now)` separately
from the handshake bytes. It repeated the transcript checks above on the
new captures, then validated all four paths with Bouncy Castle 1.87.

To repeat the path checks, read the leaf and intermediate from each
Certificate message. Require exactly two entries in that order and check
the signature algorithm OID `1.3.6.1.5.5.7.6.54` on each certificate,
including the root. Verify the root self-signature and validity separately.
Use BC's X.509 factory and PKIX validator with the captured time, the
single corresponding test trust anchor and revocation checking disabled.
Compare the leaf's only subject alternative name to the expected URI
`spiffe://example.org/ns/ns/sa/server` or
`spiffe://example.org/ns/ns/sa/client` for that role.

Each of the four paths failed validation under all six independent changes.

- Use the other handshake's root or omit the intermediate.
- Validate one second after leaf expiry or one second before the chain
  becomes valid.
- Flip the first ML-DSA byte or the last ECDSA byte of the leaf signature.
  Check that the modified certificate parses with unchanged TBSCertificate
  bytes and that verification fails at the leaf.

All intact paths passed again. The BC factory reordered reversed input
before validation, so these 24 failures exclude wire-order enforcement.
These results cover isolated test anchors and an explicit URI comparison.
They leave production trust distribution, revocation, complete SPIFFE
profile enforcement and independent review open.

## Live Bouncy Castle client

On 2026-12-14 UTC a Bouncy Castle Java 1.87 client and a Nucleus
rustls server completed mutual TLS 1.3 over local pipes on macOS arm64.
One connection used a direct key share. The other processed a
HelloRetryRequest. Both negotiated SecP384r1MLKEM1024 and
TLS_AES_256_GCM_SHA384. After verifying Finished, the peers exchanged
and checked three encrypted application bytes in each direction.

This experiment used OpenJDK 26.0.1 and the same Nucleus commit as the
path experiment. The temporary adapters were outside production code.
To reproduce the experiment, implement the following adapter contract.

1. Start with the test server in `src/composite/tests/handshake.rs`
   under `crates/nucleus-identity`. Use a fresh test publisher and
   intermediate, disable tickets and require the client identity
   `spiffe://example.org/ns/ns/sa/client`.
2. Generate a new BC `MLDSA87-ECDSA-P521-SHA512` key pair per trial.
   Submit a signed PKCS #10 request with empty subject and one critical
   URI SAN for that client. Have Nucleus verify the request against the
   expected identity and issue the leaf. Supply the root out of band.
   Compare the returned leaf public key to the generated public key.
   Neither endpoint exports private keys.
3. Use BC's nonblocking `TlsClientProtocol` and `DefaultTlsClient`.
   Configure only TLS 1.3 and the suite above. Offer the hybrid group
   and its key share directly. For retry, offer both the hybrid group
   and X25519, with only an X25519 share. Require exactly one retry in
   that case and none in the direct case. The server accepts only the
   hybrid group. Feed TLS records between the two protocol engines.
4. Advertise private scheme `0xfe54` and map it to the composite BC
   signature implementation. Sign the bytes from BC's `TlsStreamSigner`
   and verify the bytes from its `Tls13Verifier` with the server leaf.
   Use the empty composite context. BC constructs the transcript and
   role labels. Apply the PKIX and server URI checks above, also
   requiring the exact issued intermediate. Require rustls to verify
   the client chain and signature and check the exact client leaf.

Repeat each connection with one fault at a time. All 12 controls failed
before a successful application exchange.

| Fault per handshake | Observed rejection |
| --- | --- |
| Flip first ML-DSA byte or final ECDSA byte in client CertificateVerify | rustls `BadSignature` for each |
| Substitute ML-DSA or ECDSA in server CertificateVerify using a fresh key over the same input | BC verifier returned false and raised `decrypt_error` for each |
| Require a different client identity | rustls application verification failure |
| Require a different server identity | BC adapter URI mismatch |

## Live Bouncy Castle server

The reverse experiment used a Nucleus rustls client with the same TLS
profile and a BC server. BC generated a fresh server key and signed a CSR
for the server URI. The Nucleus test issuer returned the matching leaf.
BC used `TlsServerProtocol`, offered only the hybrid group and requested
a client certificate with private scheme `0xfe54`. The server verified
the client path and exact URI before checking CertificateVerify. The
rustls client checked the server identity and the exact issued leaf.

Both the direct exchange and the exchange with a single HelloRetryRequest
completed Finished verification and bidirectional application data. In
the retry exchange, the rustls client offered X25519 first and the
server requested the hybrid group.

The same six faults per exchange failed in the opposite direction.
For each component separately, the Rust client substituted a signature
from a different key over the same input. BC rejected each with
`decrypt_error`. Flipping a byte in either BC server component led to
rustls `BadSignature`. Each endpoint also rejected an unexpected peer URI.

## Combined results

The combined local run used the two temporary test adapters on the
same commit. Each case used a fresh pair of endpoints. Only a rejection
at the expected check counted as a successful negative control.

| Scenario | Handshakes completed | Expected rejections observed |
| --- | ---: | ---: |
| BC client, direct and retry | 2 | 12 |
| BC server, direct and retry | 2 | 12 |
| X25519 as the only group, once per client | 0 | 2 |

For the classical-only offers, rustls reported `NoKxGroupsInCommon`
and BC raised `handshake_failure` during ServerHello generation.
Neither exchange reached signature verification.

The BC adapters supply the private scheme mapping and URI checks.
The experiment establishes interoperability in both directions for
that mapping. Standardized negotiation, revocation, production trust
deployment and independent cryptographic review remain open.

## Tracking the signature scheme

On 2026-12-14, [the TLS working group draft, revision 00](https://datatracker.ietf.org/doc/html/draft-ietf-tls-composite-mldsa-00#section-6)
listed `mldsa87_ecdsa_secp521r1_sha512` as `TBD5`.
The [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
listed standalone ML-DSA-87 at `0x0906`. That value cannot identify the
composite scheme. Keep `0xfe54` confined to the experiment. Before
activation, verify the assignment and final profile, then repeat both
directions with the assigned scheme and an independently reviewed stack.
