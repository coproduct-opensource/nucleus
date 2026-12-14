# Composite SVID transcript replay

On 2026-12-14 UTC, Bouncy Castle TLS reconstructed the TLS 1.3
CertificateVerify inputs from two fresh rustls mutual handshakes.
The BC provider verified all four Rust composite signatures.

| Exchange | Valid signatures | Rejected controls |
| --- | ---: | ---: |
| Direct | 2 | 8 |
| HelloRetryRequest | 2 | 10 |

Both live peers used the [experimental profile](../crates/nucleus-identity/COMPOSITE.md)
and private signature scheme `0xfe54`. This was an offline replay. BC
did not negotiate the scheme, decrypt records, validate the SPIFFE
identity or verify Finished. The leaf public keys came from each
captured Certificate message. This result gives no independent assurance
about trust anchors, production key custody or rollout readiness.

## Repeat the experiment

Use the transcript test from [#3822](https://github.com/coproduct-opensource/nucleus/pull/3822)
at `7c0a572e6` with the connection harness from
[#3833](https://github.com/coproduct-opensource/nucleus/pull/3833) at `c0c5d3958`.
The combined `crates/nucleus-identity` Git tree before observation was
`92e2f317158d37561010c4d1ed18c5e69192609d`.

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

The original direct and retry captures had the following SHA-256 digests.
Fresh handshakes generate different bytes. Reproduce the verdicts above.

```text
103844c3f01a0568cbf084fa085533cbef7cdf544301fdb9026d5224f1bbb964  direct
0411bc35d877e260590e4c843f3b9727dfd36a75be77e5570bff8b422174c987  retry
```
