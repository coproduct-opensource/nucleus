# Nucleus

**Expand what you can safely delegate.**

[![CI](https://github.com/coproduct-opensource/nucleus/actions/workflows/ci.yml/badge.svg)](https://github.com/coproduct-opensource/nucleus/actions/workflows/ci.yml)
[![Security Audit](https://github.com/coproduct-opensource/nucleus/actions/workflows/audit.yml/badge.svg)](https://github.com/coproduct-opensource/nucleus/actions/workflows/audit.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/coproduct-opensource/nucleus/badge)](https://securityscorecards.dev/viewer/?uri=github.com/coproduct-opensource/nucleus)
[![scorecard](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fbadges%2Fscorecard.json)](docs/runtime-reference.md#reading-the-badges)
[![sealed mediation](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fbadges%2Fmediation.json)](docs/runtime-reference.md#reading-the-badges)
[![egress proofs](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fegress-proofs.json&query=%24.pct&suffix=%25&label=egress%20proofs)](docs/egress-as-olog.md)

## 1. What

Nucleus is a security runtime for AI agents. It limits which tools an agent
can use, tracks how information flows into actions, and produces signed
receipts you can verify independently.

The design goal is simple.

```text
exercised authority ≤ delegated authority
```

## 2. Why

An agent can read a web page and write to your repository. Should the page
get to decide what the agent writes?

Nucleus tracks which inputs shaped a proposed action. When the runtime
observes untrusted content influencing a write, its information-flow policy
can block the write without having to recognize a prompt injection.

## 3. Quickstart

Install [Rust](https://rustup.rs/). The demo runs locally without a VM.

```sh
git clone --depth 1 https://github.com/coproduct-opensource/nucleus
cd nucleus
cargo run -q --locked -p nucleus-ifc --example ifc_demo
```

The first two of five scenarios show how the source of a plan changes the decision.

```text
✗ Write DENIED — adversarial ancestry detected
✓ Write ALLOWED — clean ancestry
```

[Run your own workload](docs/runtime-reference.md#install) · [Try the security challenges](crates/ctf-engine/README.md)

## 4. What's proven

| Property | Evidence |
| --- | --- |
| Combining permission limits cannot grant more than either input allows. | [Lean 4](docs/FORMAL_METHODS.md) |
| Joining new observations cannot silently clear taint. | [Lean 4 and Kani](docs/verified-claims.md#2-taint-is-monotone-no-silent-cleansing) |
| Combining adversarial and trusted inputs preserves the adversarial label. | [Lean 4](docs/verified-claims.md#3-adversarial-integrity-is-absorbing) |
| The capability lattice satisfies the laws of a distributive Heyting algebra. | [Lean 4 and Kani](docs/verified-claims.md#5-capability-lattice-is-a-distributive-heyting-algebra) |

These results cover the [specified models and verified code paths](docs/verified-claims.md).
They depend on the runtime observing and correctly labeling inputs.

## 5. Not yet

- Some tool-proxy entry points still lack mandatory, type-enforced authorization.
- Command classification is heuristic. The runtime cannot track every byte a shell process reads.
- The live runtime does not yet enforce every constitutional policy decision.
- Composite post-quantum workload identities still need independent TLS interoperability testing and cryptographic review.

| Assurance inventory | Scope |
| --- | --- |
| [Kani](KANI-STATUS.md) | 121 harnesses repo-wide. The count includes harnesses that have yet to complete. |
| [Exploratory Lean proofs](crates/portcullis-core/lean/CONJECTURES.md) | 22 open `sorry` proof holes across 9 files, separate from the proven tier. |

[Known gaps](docs/runtime-reference.md#known-gaps) · [Threat model](docs/runtime-reference.md#threat-model) · [Production readiness](docs/production-delta.md)

---

[Architecture](docs/runtime-reference.md#architecture) · [Crates](docs/runtime-reference.md#crates) · [Design decisions](docs/adr/) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT](LICENSE) or [Apache 2.0](LICENSE-APACHE)
