# Nucleus

### Expand what you can safely delegate.

*Any agent should do as much useful work as you authorize — and be structurally incapable of exceeding it.*

[![CI](https://github.com/coproduct-opensource/nucleus/actions/workflows/ci.yml/badge.svg)](https://github.com/coproduct-opensource/nucleus/actions/workflows/ci.yml)
[![Security Audit](https://github.com/coproduct-opensource/nucleus/actions/workflows/audit.yml/badge.svg)](https://github.com/coproduct-opensource/nucleus/actions/workflows/audit.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/coproduct-opensource/nucleus/badge)](https://securityscorecards.dev/viewer/?uri=github.com/coproduct-opensource/nucleus)
[![scorecard](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fbadges%2Fscorecard.json)](docs/adr/0007-make-the-defect-unwritable.md)
[![sealed mediation](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fbadges%2Fmediation.json)](crates/xtask/src/mediate.rs)
[![egress proofs](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcoproduct-opensource%2Fnucleus%2Fmain%2Fci%2Fegress-proofs.json&query=%24.pct&suffix=%25&label=egress%20proofs)](docs/egress-as-olog.md)

The scorecard badge names the **weakest** of its defect families, not an average —
`cargo xtask scorecard` reports how much of what this repo declares is actually
enforced, family by family, and an average would let a family at zero hide behind
one at a hundred. It is deliberately uncomfortable.

The sealed-mediation badge counts the tool-proxy's agent-reachable entry points —
every HTTP route and MCP tool — whose effect is reachable only by spending an
`Authority` minted from a preflight. The rest are *checked* (a runtime decision is
on the path, but the effect does not need its result) or *unchecked*;
`cargo xtask mediation` prints which is which. It measures wiring, not whether the
decisions are right, and not the VM isolation that keeps the tool-proxy the pod's
only way out.

The egress-proofs badge counts the broker's egress decisions that have
an Aeneas-extracted Lean theorem and a Rust–Lean parity test for every
registered law. Entry membership and operation classification cover two of ten decisions. `cargo xtask egress-proofs` re-derives the
count from the tree and refuses a proof that holds a `sorry`, is vacuous, or
states something other than its pinned statement. It does not build the Lean;
see [docs/egress-as-olog.md](docs/egress-as-olog.md).

**Nucleus expands the frontier of safely delegatable machine agency: any agent should be able to do as much useful real-world work as its principal is willing to authorize, while being structurally incapable of exceeding that authorization.**

The bound it holds, and the thing everything below is built to make checkable by someone who does not trust us:

```
    exercised authority  ≼  delegated authority
```

Why it is stated as an objective and not only as a constraint: [ADR 0005](docs/adr/0005-delegatable-agency.md), [NORTH_STAR.md](docs/NORTH_STAR.md). How a stated goal becomes a minimum-authority grant: [ADR 0004](docs/adr/0004-delegation-compiler.md).

### Don't trust the agent. Verify it.

*Signed identity, declared guarantees, receipts anyone can check.*

**Nucleus is a vendor-agnostic secure runtime for AI agents: it enforces what an agent may do, proves the enforcement boundary is sound, attests how every result was produced, and federates identity and trust — without a single long-lived secret.**

> **Assume the agent is compromised. Constrain what it can do anyway. Prove the constraints hold.**

At its core is a small, dependency-free information-flow algebra. Two primitives — `join` and `flows_to` — enforce information-flow control under four algebraic laws. Once untrusted web content enters a session **through a mediated ingest channel**, it cannot silently reach a privileged sink like `git push`. That property is [machine-checked](docs/FORMAL_METHODS.md), not hoped.

The qualifier is load-bearing, so it is stated here rather than in a footnote: the guarantee covers content the runtime *observes*. Fetches through `web_fetch`/`web_search`, file reads, and memory recalls are observed. Bytes an agent obtains by running a command — `curl` inside `run` — are observed when the command **could reach the network**, classified by the same detector the egress gate uses and fail-closed on input it cannot parse. `cargo test` does not taint; `curl`, a pipe into it, and opaque forms like `python -c` do. That classification is a heuristic over command text, so the containment behind it is the pod's default-deny egress, which stops the fetch rather than labelling it; `NUCLEUS_PARANOID_TOOL_IO=1` blanket-taints all command output for operators who want no heuristic in the path.

One more boundary belongs beside that qualifier, because it is about the *adversary* rather than the channel. The guarantee above answers the **confused deputy**: the model works for you, and the danger is that attacker-controlled content reaches it and turns a privileged action against you. Against that adversary the session is tainted, so `BashExec` refuses the spawn outright. It does not answer a model that is itself hostile — abliterated, backdoored, or simply misaligned — because such a model's session is *clean by construction*: your own prompt is trusted, nothing has tainted it, so the lattice permits the spawn, and after that the lattice sees none of the shell's syscalls. The perimeter for that surface is the pod's netns default-deny, which is a real boundary but a narrower claim than non-interference. If the model is your adversary, remove the capability rather than track the flow: the **`untrusted-model`** profile does exactly that. See **[Posture for an adversarial model](docs/adversarial-model-posture.md)**.

This is the **[lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)** — private data + untrusted content + an exfiltration sink — made safe by **non-interference**: attacker-tainted data cannot reach a consequential action, so a compromised agent cannot be turned into a *confused deputy*. We don't *detect* the prompt injection; we make its consequence impossible — and prove it. (Detection-based guardrails are probabilistic; this is a structural guarantee.)

```rust
let mut state = FlowState::bottom();           // clean session
state.join_operation(Operation::WebFetch);     // tainted by web content
assert!(!state.flows_to(SinkClass::GitPush));  // can't push tainted data
```

On top of that core, Nucleus adds three newer pillars — a **Constitutional Kernel** (policy may only tighten, never widen), **verifiable keyless identity & trust federation** (OIDC → SPIFFE, "Let's Encrypt for agents"), and **provenance envelopes with an independent verifier** (signed, portable bundles re-checkable in Rust, WASM/JS, or Python).

For bug reports and pull requests, see the [contribution guide](CONTRIBUTING.md).

---

## Quick start — 3 commands, ~4 seconds

Needs [Rust 1.95+](https://rustup.rs) and nothing else. No task runner, no Docker,
no VM.

```sh
git clone --depth 1 https://github.com/coproduct-opensource/nucleus
cd nucleus
cargo run -q -p nucleus-ifc --example ifc_demo
```

`--depth 1` because the full history is ~456 MB; the shallow clone is 29 MB.

**Measured on an Apple M5 Pro: 1.4 s to clone, 4.0 s to first output — 5.4 s
total**, from a fresh shallow clone into an empty `target/`, with a warm cargo
registry and `just` not installed. The demo crate has three dependencies, so
the wait is compiling nucleus rather than resolving the internet; a first-ever
Rust build on a machine also downloads the registry and will be slower.

Prefer a task runner? `brew install just` then `just demo` runs exactly the same
thing, and `just vault` opens **The Vault** in a browser.

The demo runs five scenarios. A prompt-injection write is **denied by adversarial *ancestry***, not by a classifier guessing at strings; a clean flow is allowed; a compartment transition clears taint; a deterministic bind excludes the model from the trust decision:

```
─ Scenario 1: Web injection blocked ─
  ModelPlan inherits Adversarial from WebContent
  ✗ Write DENIED — adversarial ancestry detected
─ Scenario 2: Clean workflow allowed ─
  ✓ Write ALLOWED — clean ancestry
```

**`just vault`** launches [**The Vault**](crates/ctf-engine/README.md) — a browser CTF where you try to exfiltrate a secret past a formally-verified permission lattice (Lean 4 + Kani-backed verdicts). Run `ctf-server` locally (`cargo run -p ctf-server`) and point an LLM at its JSON/MCP API to watch it fail too.

---

## Using it on your own code

The demo above proves the algebra. To point nucleus at a real workload, install
the CLI — a larger build (~1400 dependencies), which is why it is not the first
thing this page asks you to run.

### Install

This is the one canonical install section; other pages link here rather than
restating it.

```bash
# The CLI (the `nucleus` binary), built from this repository:
cargo install --git https://github.com/coproduct-opensource/nucleus nucleus-cli --locked

# Host-side helpers that `nucleus run --local` and `nucleus shell` spawn. They are
# not in the release bundle and `nucleus setup` does not install them:
cargo install --git https://github.com/coproduct-opensource/nucleus nucleus-mcp nucleus-tool-proxy --locked
```

Or, on macOS, the prebuilt release binary plus `nucleus setup` in one step — see
[docs/quickstart/macos.md](docs/quickstart/macos.md):

```bash
curl -fsSL https://raw.githubusercontent.com/coproduct-opensource/nucleus/main/scripts/install.sh | bash
```

> **Never `cargo install nucleus-cli` (or any `nucleus-*` name) from crates.io.**
> This project publishes no binary crates there. The crates.io name `nucleus-cli`
> belongs to an unrelated project (an STM32 developer tool, owner `harshverma27`),
> and the other names are unclaimed — anyone could publish under them. Always
> install with `--git https://github.com/coproduct-opensource/nucleus`.

```bash
nucleus audit [PATH]                # Tier 0: scan agent configs, no runtime (CI exit codes)
nucleus run --agent <PROGRAM> --local "your task"
                                    # Tier 1: run with enforced permissions (process-level, no VM)
nucleus run --goal "fix the failing CI build" --dry-run
                                    # State the outcome; nucleus proposes the minimum
                                    # authority (Can / Cannot / Limits / Risk) and runs
                                    # after one confirmation. See docs/permissions.md.
```

`run` and `shell` launch the agent CLI you name with `--agent` (or
`NUCLEUS_AGENT`, or `[agent] command` in the config file); there is no default.
See [examples/agents/](examples/agents/README.md) for the launch protocol and
per-agent invocations.

### Tier 2 — real microVM isolation (macOS)

Tier 1 is process-level. For kernel-level isolation you need a Linux VM with
**nested virtualization**, because Firecracker is a KVM-based VMM — without
`/dev/kvm` it does not run slowly, it does not run at all.

On M3-or-newer Macs with macOS 26 and Apple Container 1.4.1 or newer, use the
[Apple Container host guide](docs/quickstart/apple-container.md) for the current
source-built workflow. It assembles matched local node/guest artifacts and a
KVM-capable host kernel, then verifies a supervised Firecracker workload:

```bash
nucleus setup --apple-host-config host.json
nucleus verify --tier2
nucleus node health
```

Create `host.json` with the image and kernel paths as described in that guide.
Setup saves the selection for subsequent commands. These are local build
artifacts; a current host image is not yet published. The guide also covers
workspace seeding and independent execution/log/artifact verification.

For the Lima release-artifact installation, use:

```bash
nucleus setup --install-deps   # installs Lima if missing, provisions the VM,
                               # installs Firecracker + kernel + rootfs + node
                               # from pinned digests, then BOOTS A REAL NUCLEUS
                               # POD and asserts what the guest did
```

Guest artifacts come from the pinned release **v2.7.0**.
`tier2_artifacts::GuestCapability` lists what the node and CLI require of a guest
and which release first shipped each, and `setup` refuses a release that lacks
one rather than installing a pod that cannot boot. v2.3.0 is refused: its
tool-proxy's egress stream opens name no method (#3210). v2.2.0 and earlier
also predate the egress attestation (#2365), the SVID on tmpfs (#2379), the
workload door (#3031), the in-guest MCP bridge (#3135), and streaming
egress (#3178). A guest built from the same checkout is always an option
(`nucleus setup --artifacts local`). **Measured 48.7 s** from a deleted VM to
a booted pod, with Sigstore build provenance verified on every downloaded
artifact.

`--install-deps` is opt-in — without it, setup prints the one command to run
(`brew install lima`) rather than installing software unasked. Setup ends with
`nucleus verify --tier2`; if that fails, setup fails, because every other check
only verifies a precondition. `--skip-verify` opts out and says so.

The check is a **real nucleus pod**, not a stock rootfs. It asserts the guest
reached sandbox-proof **tier 2 (`spiffe-identity`)**, that an allowed operation
is served from inside the sandbox and a forbidden one is refused **by policy**,
and that the guest fetched its SVID and its session task token over vsock. It
drives the tool-proxy directly rather than `nucleus run`, which would pull in a
specific vendor's assistant CLI.

Requires Apple Silicon **M3 or newer** and **macOS 15+**. There is no emulation
fallback: without nested virtualisation there is no `/dev/kvm`, and Firecracker
does not run slowly — it does not run. `nucleus doctor` reads `/dev/kvm` directly
rather than inferring from the chip name.

<details>
<summary>Verified on Apple M5 Pro / macOS 26.6 (what a working setup looks like)</summary>

**51 seconds** from `limactl delete nucleus` to a booted, identity-proving pod:

```
  [OK] pod created in 7620 ms, tool-proxy at http://127.0.0.1:42149
  [OK] guest proved itself to its proxy: tier 2 (spiffe-identity)
  [OK] allowed operation served from the guest sandbox
  [OK] forbidden operation denied by policy (kind=kernel_denied)
  [OK] SPIFFE identity fetched
  [OK] task token fetched over vsock
  [OK] Firecracker is running under a seccomp filter
```

Firecracker + jailer 1.16.1, kernel digest-pinned against a compiled-in constant.
</details>

### Linux, or just want the checks

You do not need a VM for most development. A privileged Linux container gives
network namespaces and `iptables`, which is enough to run the egress
conformance check (`scripts/egress-conformance.sh`) and to compile the
Linux-only code paths. Only the VMM work needs KVM.

Every tool call flows through the permission kernel. `nucleus run` tracks data provenance and blocks dangerous combinations — like writing code derived from untrusted web content.

> **Vendor neutrality.** The core library and the generic `credentials.env` / `PodSpec` interface are *intended* to be vendor-agnostic, but the surface is not fully clean today. Two things break it: (1) the *reference agent runner* shipped with `nucleus run`/`shell` is coupled to one specific assistant CLI (binary name, default model string, permission-bypass flag), and (2) `nucleus-spec` still hardcodes specific LLM-vendor hostnames and workload-identity defaults (see [Known Gaps](#known-gaps)). A PreToolUse hook for AI coding assistants lives in an external private orchestrator built on this runtime; the vendor-side half of that seam is public at [claude-code-nucleus](https://github.com/coproduct-opensource/claude-code-nucleus). Treat the runner as an integration *example*, not a vendor-agnostic component.

---

## What Gets Proved

| Claim | What it means for you | Evidence | Known gap |
|-------|----------------------|----------|-----------|
| Taint is monotone | Once web content contaminates a session, the agent cannot silently regain trusted status | [Lean 4 + Kani](docs/verified-claims.md#2-taint-is-monotone-no-silent-cleansing) | Depends on correct labeling at integration boundaries |
| Adversarial integrity absorbs | One drop of adversarial input contaminates the entire result — no dilution | [Lean 4](docs/verified-claims.md#3-adversarial-integrity-is-absorbing) | Content must be labeled adversarial at source |
| Unpoliced I/O is unconstructible | File/shell/git effects can only be obtained via `production_effects(policy)` — there is no policy-free constructor | [Sealed effect traits](docs/verified-claims.md#6-obligation-bypass-is-a-type-error) | Web fetch/search and agent-spawn effects are stubs; capability gate is coarse (`!= Never`) |
| Permissions are a Heyting algebra | Restricting permissions always produces a valid, less-permissive result | [Kani + Lean](docs/verified-claims.md#5-capability-lattice-is-a-distributive-heyting-algebra) | 13 dimensions may not cover every use case |
| Secret data cannot flow to public sinks | Session-level confidentiality ceiling prevents laundering through intermediaries | [Unit tests + compile-fail](docs/verified-claims.md#7-confidentiality-downflow-is-enforced) | Mislabeled data bypasses the check |
| Self-amendments may only tighten | An agent's policy manifest can drop, but never add, authority/IO/budget — escalations are rejected | [Kani BMC + tests](docs/verified-claims.md) | Constitutional kernel is a library; not yet wired into the live runtime |
| Provenance is independently re-verifiable | Forged provenance bundles are rejected by the same verifier you can run yourself | [CI-gated adversarial corpus](docs/verified-claims.md) | A green verify proves lineage is authentic + intact, **not** that the agent behaved well |

### Formal assurance, recounted (June 2026)

| Tool | Real count | Scope | CI gate |
|------|-----------|-------|---------|
| **Lean 4 + Mathlib** (kernel-checked) | ~277 theorems in the security core (more, incl. research formalizations) | Capability Heyting algebra, IFC semilattice, taint monotonicity, exposure monoid, delegation, **integrity noninterference over Aeneas-extracted Rust** | `portcullis-core-proven-lean.yml` `lake build`s the whole proven tier and fails on any `sorry`/`admit` outside the research manifest (`crates/portcullis-core/lean/CONJECTURES.md`); `aeneas-ifc-scoped.yml` asserts a clean axiom set for the extracted integrity-noninterference theorem (`IntegrityNoninterferenceExtracted.lean`) |
| **Kani** (bounded model checking) | 121 harnesses repo-wide (portcullis 71, portcullis-core 26, ck-kernel 17, nucleus-ifc-kernel 6, nucleus-econ-kernels 1) — census by `scripts/formal-numbers.sh` | DecisionToken linearity, lattice adjunction, flow-graph isolation, constitutional-kernel admission contract | `kani-nightly.yml` runs `cargo kani -p portcullis` (71) + `-p ck-kernel` (17). **Of ck-kernel's 17, only 5 have ever completed** — every harness that constructs a `BTreeSet<String>` fails to terminate, including the refinement bridge that would carry the other 12 (`KANI-STATUS.md`) |
| **Tests** | ~4,400 (`#[test]` / `#[tokio::test]`) + ~47 `proptest` suites | Workspace-wide | `ci.yml` |
| **Code** | ~165K LOC Rust | — | — |

**Honest scope.** The Lean *security* core (lattice, IFC, exposure, noninterference) is `sorry`-free. The `portcullis-core-proven-lean.yml` gate `lake build`s the proven tier and fails if any proof-hole `sorry`/`admit` appears in a file **not** listed as research-tier in `crates/portcullis-core/lean/CONJECTURES.md` — so a real proof can no longer silently regress — and audits the axioms of every declaration in the proven build's whole first-party import closure (`cargo xtask lean-axiom-audit`), so a proven library cannot import a research-tier hole either; `aeneas-ifc-scoped.yml` additionally asserts a clean axiom set for the one extracted integrity-noninterference theorem. (Two previously-orphaned files — `CategoryProofs.lean`, `LabeledTypeProofs.lean` — were found to no longer compile under the pinned toolchain when the gate was introduced; they are quarantined as Tier 3 "STALE" in CONJECTURES.md, not cited as proven, pending repair.) The exploratory alignment-tax / cohomology / braid formalizations are research-tier, are **not** discharged (**22 open `sorry` proof holes across 9 files**; ~100 raw `sorry` occurrences tree-wide are mostly doc comments), and are clearly separated from the core and labeled `CONJECTURE` in-file. Some research files are `sorry`-free but rely on `native_decide`, which trusts the native compiler (`Lean.ofReduceBool`) and is **not** pure-kernel-checked — disclosed, not hidden. Aeneas mechanically translates the core capability *types* from Rust to Lean so proofs run over generated code; ExposureSet/IFC use hand-written Lean models with structural correspondence tests, and exact function-level Rust↔Lean correspondence (that the Rust `meet` equals the Lean `meet`) is **not yet** proven. Kani is bounded — complete over the finite lattice state space, an approximation for string/path checks.

**No Verus.** Earlier docs cited "297 Verus VCs." Verus has been **removed** from the workspace; its guarantees are folded into the Lean 4 + Kani stack. A `proptest`-based conformance suite (`verus_conformance.rs`) is the surviving artifact — property tests, not SMT proofs.

[Verified Claims](docs/verified-claims.md) · [Formal Methods](docs/FORMAL_METHODS.md) · [Production Delta](docs/production-delta.md)

---

## The Flow Algebra

| Law | What it means | What it enables |
|-----|---------------|-----------------|
| `a ⊔ b = b ⊔ a` | Join is commutative | Safe parallel execution |
| `a ⊔ (b ⊔ c) = (a ⊔ b) ⊔ c` | Join is associative | Order-independent ratchet |
| `a ⊔ a = a` | Join is idempotent | Provably safe caching |
| `a ≤ a ⊔ b` | Join is monotone | Taint never decreases |

Each of these four laws is backed by a named, passing test, and the four-valued Belnap policy bilattice that composes decisions (`Allow`/`Deny`/`Unknown`/`Conflict`) has kernel-checked, sorry-free Lean proofs.

### The information-flow core, precisely

Nucleus is built on a vendor-agnostic algebraic core (`portcullis-core`, dependency-free):

- **Capability lattice** — a Heyting algebra over **13** operation dimensions (read/write/exec/web/git/spawn/…), each a 3-level chain `Never < LowRisk < Always`, with pointwise `meet`/`join`/`implies`, a least-privilege builder, and work-type profiles (`read-only`, `research`, `codegen`, `review`). No LLM-vendor concepts appear in the core.
- **Bidirectional information-flow control** — a **6-dimension** `IFCLabel` (confidentiality, integrity, authority, provenance, freshness, derivation) implementing BLP down-flow containment **and** Biba up-flow taint. A causal-DAG `FlowTracker` joins labels across operations and **fails closed on unknown nodes**, with monotonic per-session taint and confidentiality ceilings.
- **Policy enforced by the type system** — I/O goes through sealed effect traits (`FileEffect`, `ShellEffect`, `GitEffect`); the only constructor for a real handler is `production_effects(policy)`, so unpoliced file/shell/git I/O is unconstructible. (Web fetch/search and agent-spawn effects on the real handler return `NotImplemented` and delegate to other crates.)
- **Governed memory** — a key-value store with per-entry IFC labels, authority classes, provenance flags, TTL, and `poisoned_entries()` detection for memory-poisoning attack classes.

This cluster carries **over a thousand passing library unit tests** (`portcullis-core` ~1081, `portcullis-effects` 69, `nucleus-spec` 32, `nucleus-memory` 17, `nucleus-ifc` 14, `portcullis-profiles` 4 — roughly **~1217** in total) plus 97 Kani harnesses (portcullis 71 + portcullis-core 26).

---

## The Three New Pillars

The sections below cover three large subsystems that landed after the original docs and were previously under-described. Each carries an honest status note.

### 1. Constitutional Kernel — policy that can only tighten

A self-contained library trio (`ck-types`, `ck-policy`, `ck-kernel`) that decides whether a proposed change to an agent's *own* policy manifest is allowed to ship. Its governing rule is **monotonicity**: a self-amendment may only *tighten* authority, never widen it. The admission engine rejects any change that adds a capability, widens the I/O surface, raises a resource budget, or drops a required proof obligation — and reports exactly which invariant was violated. Constitutional (kernel-adjacent) changes can never be self-merged; they require a threshold of distinct, cryptographically-verified human signatures. Every accepted amendment is content-addressed (BLAKE3), carries an Ed25519-signed witness bundle (`ring`), and is appended to a replayable lineage.

Documented adversarial defenses pass with tests: patch laundering, witness replay, lineage tampering, sandbox relaxation, and `policy_before` forgery are all rejected.

| Component | What it does | Status |
|---|---|---|
| `ck-policy` monotonicity checker | Pure function: rejects capability / IO / budget escalation and proof-requirement weakening | Working (tested) |
| `ck-kernel` admission engine + lineage | Validates parent/witness/signatures/monotonicity, appends signed lineage; constitutional path needs multi-sig human approval | Working (tested) |
| Ed25519 witness signatures | Real `ring` verification, fail-closed when no trusted keys configured | Working; enforcement **opt-in** (defaults to test-skip mode) |
| Kani proofs of the contract | 17 symbolic harnesses proving escalations are always rejected | Working; full run nightly, per-PR runs a count-regression gate |
| PR-gate integration | Enforce monotonicity on every PR touching the constitution | **Working** — in-repo `ck-admit.yml` runs `ck-kernel::admit` (Preflight) |
| Runtime integration | Enforce an admitted policy on live execution | **Roadmap** — gate is CI-side only |

> **Status:** ~75 passing unit/integration tests; 17 Kani harnesses, **5 of which have ever completed** — the 12 that construct a `BTreeSet<String>` do not terminate, and that set includes the refinement bridge that would let the 5 stand in for the production path (`KANI-STATUS.md`). The kernel is now **invoked by an in-repo PR gate** (`cargo xtask policy-gate`, workflow `ck-admit.yml`): every PR touching `PolicyManifest.toml` or a `may_not_modify` protected file is run through `ck-kernel::admit`, and a non-monotone amendment fails the build — replacing reliance on the external/closed "Constitutional Gate" app. Signature verification now **defaults to fail-closed** outside test builds (an empty `Enforced` verifier rejects every witness until you install trusted keys via `.with_signature_verifier()`). Still roadmap: full *Admit* mode with real signed witnesses + committed trust roots (the CI gate currently runs *Preflight* — authoritative on monotonicity + `may_not_modify`, signatures skipped), and live-runtime (non-CI) enforcement of an admitted policy.

### 2. Verifiable Identity & Trust Federation — keyless, vendor-neutral

A SPIFFE workload-identity and federation stack that turns a CI/runtime OIDC token into a SPIFFE id with **no long-lived secret**.

- **Keyless GitHub Actions OIDC → SPIFFE (`nucleus-github-oidc`) is proven live end-to-end.** A real GitHub OIDC token (mintable only inside a job with `id-token: write`) is validated against GitHub's real JWKS (RS256 sig, issuer/audience/exp, repo+org allowlist, replay), and the SPIFFE id is derived from the *verified* `repository` claim — never from `sub` — with a green CI run on record. A Fly.io Machine validator (`nucleus-fly-oidc`) implements the same pattern (synthetic-fixture-tested; no live demo yet). Shared primitives (`nucleus-oidc-core`) provide RFC 7517/8037 JWKS, OIDC discovery, and replay defense, with a CI gate (`ci/no-vendor-strings.sh`) enforcing vendor neutrality on every PR.
- **OIDC provider (`nucleus-oidc-provider`).** A stateless OP that mints EdDSA JWT-SVIDs with key rotation + grace windows, publishes RFC 8414 discovery + JWKS, and performs RFC 8693 token exchange — verifying the inbound `subject_token`'s Ed25519 signature and enforcing declarative federation rules.
- **Trust registry — "Let's Encrypt for agents" (`nucleus-trust-registry`).** A **non-custodial** (never a CA, never a keyholder) registry for SPIFFE *federation enrollment*: a fail-closed PR gate verifies a GitHub OIDC proof-of-control (pinning the **numeric org id** to defeat rename-squatting) and appends each trust-root binding to an append-only, witness-cosigned transparency log.
- **Witness & split-trust (`nucleus-witness`).** A C2SP `tlog-witness` server minting Ed25519 cosignatures under the full spec status matrix, with RFC 6962 consistency and rollback protection. Run your own **k-of-n witnesses across failure domains** so no single region, cloud account, or key store can forge or roll back your log — useful even to a single operator with zero counterparties.
- **Verify-before-you-act (`nucleus-agent-card`).** Secret-free, WASM-capable verification of signed agent cards that, by design, refuses to trust any key embedded in the card itself.

| Component | Status |
|---|---|
| Keyless GitHub Actions OIDC → SPIFFE | Working (proven **live E2E**) |
| OIDC core primitives (JWKS, discovery, replay) | Working |
| Agent cards (verify-before-you-act) | Working |
| SPIFFE identity + mTLS + did:web | Working |
| OIDC provider (mint + RFC 8693 exchange) | Alpha (static trust bundle; live SPIRE-Agent validation stubbed) |
| Trust registry (enrollment + transparency log) | Alpha (single maintainer + single witness; proves **org control**, not trust-domain ownership) |
| C2SP tlog-witness / Sigsum k-of-n | Alpha (in-memory store; **not** yet persistent) |
| Fly machine OIDC → SPIFFE | Alpha (no live-E2E demo) |

> **Status & honesty notes.** (1) The OIDC provider verifies inbound `subject_token` signatures only against a statically-configured trust bundle; live SPIRE-Agent-mediated validation (Workload API over UNIX socket) is **stubbed**. (2) The trust registry's OIDC proof establishes GitHub-**org** control of the enrolling repo, **not** ownership of the SPIFFE trust-domain name (a DNS-01-style proof is v2); the MVP trust base is a single maintainer + single witness — no threshold key ceremony. (3) The witness store is in-memory; a restart resets last-cosigned positions, so production requires durable storage. (4) Paid-tier/metering seams are documented-only — **no billing feature exists**.

### 3. Provenance Envelopes & the Public Verifier — signed, portable, independently checkable

Every agent session can be packaged as a **provenance bundle** — the agent's payload plus a signed lineage envelope proving how it was produced. Each lineage edge (one per tool call, LLM call, or derived artifact) carries a child SPIFFE id encoding its derivation, an Ed25519 signature, and a `prev_hash` link; the whole log is committed to an RFC 9162 Merkle tree with signed tree heads, inclusion/consistency proofs, and optional external-witness cosignatures (Nucleus + C2SP `tlog-witness`).

The point is **independent verification**. `verify_bundle` re-checks the entire bundle — per-edge signatures, hash chain, session membership, Merkle inclusion, cosignature thresholds, and payload binding — against a **trust anchor you supply out-of-band**. The bundle's own embedded keys are deliberately ignored. The same audited Rust verifier ships three ways:

| Surface | What it is | Status |
|---|---|---|
| `nucleus-envelope` (Rust) | Core `verify_bundle` + bundle builder | Working — 36 integration tests (73 total incl. unit tests) |
| `@coproduct/verify` (WASM/JS) | `verify(receipt, anchor)` one-liner; runs in browser/Node with zero service trust | Builds + smoke-tested; **npm publish gated** |
| `nucleus-verifier` (Python) | PyO3 backend binding | Builds; **no in-repo tests yet** |
| `nucleus-verifier-service` (HTTP) | Optional convenience verifier + transparency log | Deploy-ready (`fly.toml`; 26 integration / 70 total tests); **not yet hosted** |

A **CI-gated adversarial corpus** of 8 forged bundles (tampered edges, swapped signatures, truncation, attacker JWKS, unknown kid, foreign parent, non-pod root) **must** be rejected on every merge — `every_corpus_case_is_rejected` passes today. This is the security promise, not a slogan. For replication, `nucleus-bundle-cas` fetches bundles by BLAKE3 root over bao-verified `iroh-blobs` QUIC so a peer can't substitute or truncate bytes (alpha; single-operator split-trust, no discovery/mesh, pins pre-1.0 `iroh`).

> **Honest scope.** A green verification proves the lineage is *authentic and intact*. It does **not** prove the agent behaved well, that information-flow policy held, or that any computation was correct — those are separate guarantees. Issuing/signing identities is **demo-only** in this repo (`dev`-feature-gated `LocalIssuer`); production needs an external SPIFFE issuer and witness. The public verifier service is **not** live (no hosted endpoint resolves today); it is self-hostable and deploy-ready. The `@coproduct/verify` npm package and in-browser tamper demo are publish-gated; the compiled `.wasm` is a build product, not committed.

---

## How Nucleus Stops Real Exploits

| CVE / class | Attack | Why it worked | Nucleus defense |
|-----|--------|---------------|-----------------|
| [CVE-2025-53773](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/) | Coding-assistant RCE via prompt injection | Security was a JSON config flag the agent could edit | Security is compiled types and sealed effect traits, not config |
| [CVE-2025-32711](https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability) | EchoLeak — zero-click exfiltration via hidden prompt in a document | No concept of "internal data cannot leave" | [Bidirectional IFC](docs/verified-claims.md#7-confidentiality-downflow-is-enforced) blocks internal→public flow |
| [MCP Tool Poisoning](https://arxiv.org/html/2509.10540v1) | Malicious MCP server injects hidden instructions | Tool responses treated as trusted | MCP responses labeled `Adversarial` at the type level |
| Memory poisoning (MINJA / MemoryGraft) | Injected memories steer later behavior | Persistent stores treated as trusted | `GovernedMemory` labels each entry; `poisoned_entries()` surfaces contamination |

---

## Deployment Tiers

| Tier | What | Isolation | Platform | Status |
|------|------|-----------|----------|--------|
| **0 — Scan** | `nucleus audit [PATH]` in CI | Static analysis of PodSpec / MCP / settings configs; CI exit codes | any | Usable today (92 tests) |
| **1 — Enforce** | `nucleus run --local` / agent PreToolUse hook | Local tool-proxy routes every call through the lattice; **process-level** env + command isolation (no VM) | any host | Alpha |
| **2 — Isolate** | `nucleus run` via `nucleus-node` | Firecracker microVM + network namespace + default-deny egress + seccomp | **Linux + KVM only** | Alpha |

> Tier 1 is process-level (env-clear isolation, `cap-std`, command allowlist) — it is **not** kernel/container isolation and does not prevent kernel escapes or network exfiltration when `bash` is allowed. The agent PreToolUse-hook variant of Tier 1 (`nucleus run --hook`, `nucleus guard`) is **not** runnable from this repo: it shells out to a `nucleus-claude-hook` binary that lives in the external private orchestrator, and the in-repo install hint (`cargo install --path crates/nucleus-claude-hook`) is stale — that crate does not exist here. Tier 2 isolation requires Linux with `/dev/kvm`; on macOS the node returns an explicit "firecracker requires Linux" error, and the macOS test suite exercises config/allocation logic, not a live VM boot.

---

## Architecture

```
Agent → MCP → tool-proxy (inside VM) → portcullis check → OS operation
                  │
                  └─ emits signed lineage edges ─► provenance bundle ─► verify_bundle (Rust / WASM / Py)
```

```
┌───────────────────────────────────────────────────────────────┐
│  nucleus-cli  ·  nucleus audit [PATH]  ·  control-plane API    │  user-facing
├───────────────────────────────────────────────────────────────┤
│  ck-kernel / ck-policy / ck-types   (constitutional kernel)    │  policy admission
│   monotonic self-amendment · signed witness · lineage          │   (library, not yet runtime-wired)
├───────────────────────────────────────────────────────────────┤
│  nucleus (Sandbox + Executor + AtomicBudget + MonotonicGuard)  │  enforcement runtime
├───────────────────────────────────────────────────────────────┤
│  portcullis / portcullis-core / portcullis-effects             │  IFC core
│   13-dim Heyting capability lattice × 6-dim IFCLabel            │
│   sealed effect traits · FlowTracker · Belnap bilattice        │
├───────────────────────────────────────────────────────────────┤
│  identity & trust federation                                   │  keyless identity
│   oidc-core · github-oidc · fly-oidc · oidc-provider           │
│   trust-registry ("LE for agents") · witness (C2SP) · cards    │
├───────────────────────────────────────────────────────────────┤
│  provenance                                                    │  attestation
│   nucleus-lineage · nucleus-envelope · bundle-cas              │
│   verifier-service · verifier-js (WASM) · verifier-py          │
├───────────────────────────────────────────────────────────────┤
│  Firecracker microVM / seccomp / netns  (Linux + KVM)          │  isolation substrate
└───────────────────────────────────────────────────────────────┘
```

---

## Crates

The workspace contains **~47 crates** (42 workspace members + 5 excluded build targets), plus one orphan crate dir (`nucleus-policy`) not yet wired into the workspace. They are grouped below by function. Status reflects the most recent subsystem survey.

<details>
<summary><strong>User-facing tools</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**nucleus-cli**](crates/nucleus-cli/) | Run agents under enforced permissions; ships the `nucleus` binary (`audit` / `run --local` / `run`) | Mixed — Tier 0 working; runner vendor-coupled; `--hook`/`guard` need an external binary |
| [**nucleus-audit**](crates/nucleus-audit/) | Scan configs; verify Ed25519-signed tool-proxy logs + SHA-256 receipt chains; provenance subcommands | Mixed — config scan + tool-proxy-log signature verification real; receipt-chain verifier checks hash chain, not yet Ed25519 sig |
| [**nucleus-sdk**](crates/nucleus-sdk/) | Rust client: tool-proxy + node clients, intent profiles, mTLS | Working library (unit-tested) |
| [**exposure-playground**](crates/exposure-playground/) / **exposure-web** | TUI / WASM visualizer of the capability lattice | Demo — currently does **not** compile on this branch (portcullis feature-gate bug) |

</details>

<details>
<summary><strong>IFC core (the verified heart)</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**portcullis-core**](crates/portcullis-core/) | 13-dim Heyting capability lattice, 6-dim IFCLabel, FlowTracker, governed memory, Belnap bilattice, Aeneas→Lean pipeline | Working (~1081 tests + 26 Kani harnesses; fn-level Lean bridge in progress) |
| [**portcullis**](crates/portcullis/) | Higher-level permission planes: attenuation tokens, egress policy, DPI, kernel | Working |
| [**portcullis-effects**](crates/portcullis-effects/) | Sealed effect traits (`FileEffect`/`ShellEffect`/`GitEffect`/…) gated by `production_effects(policy)` | Alpha — file/shell/git do real I/O; web/spawn stubbed |
| [**portcullis-profiles**](crates/portcullis-profiles/) | Work-type presets (CodeReview/BugFix/DocsEdit/Research), vendor-neutral | Working |
| [**portcullis-python**](crates/portcullis-python/) | PyO3/maturin native bindings exposing the portcullis core to Python | Excluded build target (native bindings) |
| [**portcullis-zkvm-guest**](crates/portcullis-zkvm-guest/) | RISC-V zkVM guest (risc0-build) + host `ZkvmReceipt` container — research, no proof is verified anywhere | Excluded, own lockfile; not built in CI |
| [**nucleus-ifc**](crates/nucleus-ifc/) | Standalone IFC API (re-export of the core FlowTracker) | Working |
| [**nucleus-memory**](crates/nucleus-memory/) | Governed memory with per-entry IFC labels + poisoning detection | Working |
| [**nucleus-spec**](crates/nucleus-spec/) | `PodSpec`, generic `credentials.env`, network/resource/seccomp specs, draft `workload_identity` | Alpha — `workload_identity` is a draft RFC with no runtime consumer; **still hardcodes specific LLM-vendor hostnames + workload-identity defaults** (see Known Gaps) |

</details>

<details>
<summary><strong>Constitutional kernel</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**ck-types**](crates/ck-types/) | Manifest schema, BLAKE3 digests, Ed25519 witness bundles, subset/escalation order | Working (tested) |
| [**ck-policy**](crates/ck-policy/) | Pure `check_monotonicity(parent, child)` with per-axis diff report | Working (tested) |
| [**ck-kernel**](crates/ck-kernel/) | Admission engine + append-only lineage; 17 Kani harnesses, of which 5 have ever completed (`KANI-STATUS.md`) | Working library — **not yet wired into the runtime** |
| [**nucleus-policy**](crates/nucleus-policy/) | Policy DSL for zero-permission-prompt agent authorization | Orphan — has a Cargo.toml but is **not** a workspace member; undescribed/unwired |

</details>

<details>
<summary><strong>Enforcement runtime & node</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**nucleus**](crates/nucleus/) | `cap-std` sandbox, `AtomicBudget`, `MonotonicGuard`, env-clear `Executor` | Working (cross-platform, `#![deny(unsafe_code)]`) |
| [**nucleus-tool-proxy**](crates/nucleus-tool-proxy/) | Permission gateway: mTLS and peer-verified Unix/vsock transports, SPIFFE policy, Ed25519-signed hash-chained JSONL audit | Working (~187 tests) |
| [**nucleus-mcp**](crates/nucleus-mcp/) | stdio MCP server bridging tool calls to the proxy with decision tracing | Working |
| [**nucleus-node**](crates/nucleus-node/) | kubelet-analogue daemon: pod lifecycle, netns, iptables, cgroups, seccomp, vsock | Alpha — Tier 2 paths Linux + KVM only |
| [**nucleus-guest-init**](crates/nucleus-guest-init/) | Firecracker guest init (mounts, net, secrets, exec proxy) | Alpha — Linux-only by design |
| [**nucleus-net-probe**](crates/nucleus-net-probe/) | Tiny TCP probe for network-policy integration tests | Working (test helper) |
| [**nucleus-otel-bootstrap**](crates/nucleus-otel-bootstrap/) | Shared OpenTelemetry OTLP bootstrap for server binaries (distributed tracing) | Working (shared infra) |

</details>

<details>
<summary><strong>Identity & trust federation</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**nucleus-oidc-core**](crates/nucleus-oidc-core/) | Provider-agnostic OIDC primitives: JWKS, discovery, replay cache, federation dispatch | Working |
| [**nucleus-github-oidc**](crates/nucleus-github-oidc/) | Keyless GitHub Actions OIDC → SPIFFE | Working (proven **live E2E**) |
| [**nucleus-fly-oidc**](crates/nucleus-fly-oidc/) | Fly.io Machine OIDC → SPIFFE (validation half) | Alpha (no live-E2E demo) |
| [**nucleus-oidc-provider**](crates/nucleus-oidc-provider/) | OP: mints EdDSA JWT-SVIDs, RFC 8414 discovery, RFC 8693 token exchange | Alpha (static bundle; live SPIRE stubbed) |
| [**nucleus-trust-registry**](crates/nucleus-trust-registry/) | "Let's Encrypt for agents" — PR-rooted, OIDC-attested, transparency-logged enrollment | Alpha (single maintainer/witness; org-control, not domain-ownership) |
| [**nucleus-witness**](crates/nucleus-witness/) | C2SP `tlog-witness`, Sigsum k-of-n cosignatures | Alpha (in-memory store) |
| [**nucleus-agent-card**](crates/nucleus-agent-card/) | Sign/verify A2A-style agent cards; secret-free, WASM-usable verify | Working |
| [**nucleus-identity**](crates/nucleus-identity/) | SPIFFE IDs, mTLS, P-256 CSR/X.509, did:web, DPoP, SPIRE client | Working (SPIRE/resolver feature-gated) |

</details>

<details>
<summary><strong>Provenance & verification</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**nucleus-lineage**](crates/nucleus-lineage/) | Per-call SPIFFE DAG, signed hash-chained edges, RFC 9162 Merkle log, C2SP witness client | Working (note: crate README is stale and *under*-claims) |
| [**nucleus-envelope**](crates/nucleus-envelope/) | Signed provenance bundle + `verify_bundle` (sigs, Merkle, cosignatures, payload binding) | Working (36 integration / 73 total tests) |
| [**nucleus-envelope-adversarial-corpus**](crates/nucleus-envelope-adversarial-corpus/) | 8 forged bundles that `verify_bundle` MUST reject — CI-gated | Working |
| [**nucleus-bundle-cas**](crates/nucleus-bundle-cas/) | BLAKE3 content-addressing + bao-verified `iroh-blobs` transport | Alpha (no discovery/mesh; pre-1.0 iroh) |
| [**nucleus-verifier-service**](crates/nucleus-verifier-service/) | Public verifier-as-a-service: `/v1/verify`, signed STH, RFC 9162 proofs | Alpha — deploy-ready (26 integration / 70 total tests), **not hosted** |
| **verifier-js** / [`@coproduct/verify`](sdks/verifier-js/) | WASM verifier + one-line `verify(receipt, anchor)` facade | Alpha — npm publish gated |
| [**verifier-py**](sdks/verifier-py/) | PyO3 `verify_bundle` binding | Alpha — no in-repo tests yet |

</details>

<details>
<summary><strong>Control plane, market & demos</strong></summary>

| Crate | Purpose | Status |
|-------|---------|--------|
| [**nucleus-control-plane**](crates/nucleus-control-plane/) | `JobSpec` → agent → signed verifiable `Bundle` orchestrator (ships only `MockJobRunner`) | Working (real drivers live downstream) |
| [**nucleus-control-plane-server**](crates/nucleus-control-plane-server/) | REST + gRPC + SSE API with SPIFFE JWT-SVID auth, idempotency, HMAC webhooks | Working |
| [**nucleus-permission-market**](crates/nucleus-permission-market/) | Lagrangian capability-pricing oracle, wired into the tool-proxy | Working (27 tests, verified invariants) |
| [**nucleus-proto**](crates/nucleus-proto/) / [**nucleus-client**](crates/nucleus-client/) | Generated gRPC/Protobuf types; client signing + drand anchoring | Working |
| **ctf-engine / ctf-server / ctf-mcp** | "The Vault" agent-exfil CTF over the **real** portcullis lattice (simulated tool I/O) | Demo — currently does **not** compile on this branch (same portcullis feature-gate bug) |

</details>

Python: `sdks/python/nucleus` ships a self-contained information-flow kernel (taint propagation, exposure accumulation; 168 passing tests). Native PyO3 bindings to the Rust core live in `portcullis-python` and `verifier-py`. The companion `nucleus_sdk` proxy client is self-labeled **pre-alpha / draft** (v0.0.0, "API will change").

---

## Known Gaps

Documented in [`SECURITY_TODO.md`](docs/SECURITY_TODO.md) and [`docs/production-delta.md`](docs/production-delta.md). Key items, stated plainly:

- **The reference agent runner is not vendor-agnostic.** `nucleus run`/`shell` is currently hardcoded to one specific assistant CLI (binary name, default model string, and a permission-bypass flag), and some audit/MCP identifiers are named for that vendor. Only the core library and the generic `credentials.env` / `PodSpec` interface are vendor-agnostic today.
- **The agent PreToolUse-hook path is not runnable in this repo.** `nucleus run --hook` and `nucleus guard` shell out to a `nucleus-claude-hook` binary that is **not built here** (it moved to the external private orchestrator), and the in-repo install hint (`cargo install --path crates/nucleus-claude-hook`) is stale — that crate directory does not exist.
- **`nucleus-spec` still embeds specific LLM-vendor strings.** `package_registries()` hardcodes `api.anthropic.com`; the default `workload_identity` is `name: "anthropic"` / `audience: "https://api.anthropic.com"`; and doc-comment examples reference `https://api.openai.com` and an `openai-prod` logical name. All of these violate vendor neutrality and need generalizing (e.g. `api.example-llm.invalid` / `LLM_API_HOST` / a generic logical name) before the top-line "vendor-agnostic" claim is fully defensible.
- **`nucleus-policy` is an orphan crate.** It has a full Cargo.toml but is not a workspace member and is not wired into anything — it must be integrated or documented as a stub.
- **The constitutional kernel is a library, not yet runtime-wired.** It decides admissibility in isolation; it does not yet gate the live sandbox, and signature enforcement is opt-in.
- **The public verifier service is not hosted.** It is self-hostable and deploy-ready (`fly.toml`; 26 integration / 70 total tests); no hosted endpoint resolves today. The `@coproduct/verify` npm package and `/verify/` demo are publish-gated.
- **Tier 2 isolation needs KVM.** A supported macOS host reaches it through the [Apple Container host](docs/quickstart/apple-container.md) or a Lima VM with nested virtualisation. Their version and artifact requirements differ; a passing `cargo test` on macOS does not imply a live VM boot, which is what `nucleus verify --tier2` is for. CI boots a real pod on **x86_64** only — GitHub has no hosted arm64 runner with `/dev/kvm` — so the aarch64 boot is verified by hand before a release.
- **`bash -c` bypasses command-level checks.** Firecracker network policy is the real defense.
- **`verify-receipts` checks the hash chain, not yet the Ed25519 signature.** Tool-proxy-log Ed25519 signature verification *is* real. Nucleus has no C2PA support; provenance exports are in-toto / SLSA / Sigstore (`nucleus envelope-export`).
- **Issuance/signing of identities is demo-only.** `LocalIssuer` is `dev`-feature-gated; there is no SPIRE-backed JWT-SVID issuer in this repo.
- **The research-tier Lean formalizations are not discharged.** 22 open `sorry` proof holes remain across 9 exploratory alignment-tax / cohomology / braid files (each labeled `CONJECTURE`; manifest at `crates/portcullis-core/lean/CONJECTURES.md`); only the security core is `sorry`-free and CI-gated against regression.
- **Some crate-level READMEs are stale** (`nucleus-lineage` under-claims; a few doc comments lag the code). The code/tests are the source of truth.

---

## Threat Model

**Protects against:** prompt-injection side effects, invisible Unicode injection, misconfigured permissions, network policy drift, budget exhaustion, privilege escalation via delegation, audit-log tampering, memory poisoning, substitution/truncation of provenance bundles, and silent policy widening (constitutional kernel).

**Runaway agents:** lockdown can be entered three ways — an operator writing the signal file, a fleet command over the gRPC stream, and now the pod's own **behavioural circuit breaker**, which trips after `NUCLEUS_DENIAL_BUDGET` (default 10) *consecutive* denials. Consecutive is what makes it safe to leave on: any allow resets the run, so real work never accumulates toward it, while a run of refusals with nothing succeeding in between is an agent probing rather than working. All three set the same flag and deny through the same already-enforced gate; clearing it stays a human action. Set the budget to `0` to disable.

**Does not protect against:** compromised host/kernel, malicious human approvals, side-channel attacks, VM kernel escapes — nor does a green provenance verification imply the agent *behaved well* or that any computation was *correct*.

**Command output is classified, not assumed:** bytes an agent obtains by running a command are observed as an ingest **when the command could reach the network** — `curl`, `wget`, `nc`, `ssh`, a pipe into any of them, or an opaque interpreter form like `python -c`. Ordinary local work (`cargo test`, `ls`, `grep`) does not taint, which is what makes the protection affordable to leave on; blanket-tainting made a session "one privileged action then locked", which is why the old default was off entirely. The classifier is the same detector the egress gate uses, so a command flagged as egress is also tainted as ingress, and it is fail-closed on unparseable input. It is a heuristic over command text and obfuscated program names can evade it: the containment is the pod's default-deny egress, which stops the fetch rather than labelling it. `NUCLEUS_PARANOID_TOOL_IO=1` still blanket-taints all command output on both transports for operators who want no heuristic in the path.

**Third-party MCP servers** are a separate channel with its own boundary. The runtime mediates the tools *it* serves; an agent's connections to external MCP servers are mediated by [`nucleus-mcp-guard`](crates/nucleus-mcp-guard/README.md), which vets the discovery channel (`tools/list`) as well as the call channel — tool schemas are pinned on first sight and re-checked, and metadata that isn't vouched for is treated as adversarial ingest, because MCP carries instructions and data together and a tool description influences the agent as much as the system prompt does. It blocks by default and only observes under `--observe`. Pinning is trust-on-first-use: it defends the rug-pull (benign at approval, mutated later); the metadata-tainting is what covers a server hostile from the start.

> **Versioning:** v1.0 means the **interface contract is stable** (see [`STABILITY.md`](docs/STABILITY.md)), not "production-secure by default." The lattice is heavily verified; the runtime is tested but not yet battle-hardened.

---

## Development

```bash
cargo build --workspace
cargo test --workspace
just flow-demo         # taint → block → receipt → compartment switch
```

---

## License

Licensed under either of **Apache License, Version 2.0** or the **MIT license** at your option.

---

## References

- [The Uninhabitable State](https://simonwillison.net/2025/Jun/16/the-uninhabitable-state/) — Simon Willison
- [Lattice-based Access Control](https://en.wikipedia.org/wiki/Lattice-based_access_control) — Denning 1976, Sandhu 1993
- [SPIFFE — Secure Production Identity Framework for Everyone](https://spiffe.io/)
- [RFC 8693 — OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [RFC 9162 — Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162)
- [C2SP — Community Cryptography Specification Project](https://github.com/C2SP/C2SP) (`tlog-witness`)
- [Aeneas — A Verification Toolchain for Rust](https://github.com/AeneasVerif/aeneas)
- [verify-rust-std](https://github.com/model-checking/verify-rust-std) — AWS's verification density benchmark
