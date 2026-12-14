# Composite SVID transcript replay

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
