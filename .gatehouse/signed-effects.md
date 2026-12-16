# Signed effects for queue admission

This opt-in protocol governs the owner decision for submission to the Nucleus
main queue. It never grants a direct merge, changes a required check, waives
independent review or permits an administrator override.

## Transition and trust

Approve this proposal under the existing main constitution. It cannot approve
itself. Merging these files alone changes no client, trust anchor or rule.
An operator must separately verify the merged files and install their digests
under the existing hardware process. Keep the one-use protocol separate.
Never interpret a signature from one domain as another.

Use the independently enrolled owner key with verified hardware provenance,
PIN verification and physical presence for each signature. The verifier must
match the owner pin against trusted local enrollment. Read the constitution,
protocol and specification from the protected base. Match all three against
the installed digests. No PR content supplies trust, executable checkers,
issuer identities, bounds, permission defaults or revocation state.

The owner makes three distinct decisions. Each signs canonical UTF-8 lines
with LF endings including the last line, single spaces between fields,
positive decimal integers without padding, lowercase hex digests and no
extra fields. Use SHA-256 of exact bytes unless a Git object ID is specified.
Use detached ECDSA P-256 signatures with SHA-256 and strict DER encoding.

## Constitution

Sign the following after reviewing the rules, measured verifier bundle,
registry, evidence issuer separation and operational limits.

```text
nucleus.effects.constitution.v1
repository R_kgDORFVfRA
branch main
owner <trimmed-owner-SPKI-PEM-sha256>
constitution <constitution.toml-sha256>
protocol <signed-effects.json-sha256>
specification <signed-effects.md-sha256>
policy <registry-sha256>
epoch <epoch>
```

Pin this exact signed message and signature in protected storage. Bind each
epoch to a single constitution and grant. A policy or trust change, expanded
scope, replacement or revocation requires a strictly higher epoch for reuse.
Revocation immediately disables the epoch and every derived decision. Retain
the highest epoch and reservations in durable, independently witnessed storage.
Stop on missing state, divergence, unreliable time or uncertain recovery.

## Operational delegation

Sign a separate bounded request. The numeric repository ID and node ID must
both match the enrolled repository. The policy and epoch must match the
installed constitution. Select a nonempty subset of the delegable effects in
the order in the protocol file, separated by spaces, without duplicates.

```text
cyberdyne.activation.v2
github.com/coproduct-opensource/nucleus 1146445636
branch main
maxUses 200
signer <owner-pin>
policy <registry-sha256>
epoch <epoch>
issued <unix-seconds>
expires <unix-seconds>
effects <selected-effects>
```

Accept only from issuance inclusive until expiry exclusive, at most seven
days. Charge each PR once before submission, including reviewed backlog
entries. Stop after 200 reservations. Never refund failed or ambiguous calls.
A changed head on a reserved PR cannot spend again in that epoch.

Require a complete independent inventory of the recomputed trial diff,
including deletions, permissions, build inputs and interactions. Bind each
verified receipt to its obligation, policy, repository, PR, base, head and
tree. Require independent kernel and isolation evidence for additive proofs,
unchanged outcomes for inert documentation and behavioral equivalence,
preserved assertions and measured execution for test extensions, complete
before/after decisions for strengthening, equivalent assurance on clean and
optimized runs for cache or scheduling changes, and exact approved old/new
digests and compatibility evidence for dependency transitions.

Every effect must be covered. Missing, contradictory, unknown or stale
evidence stops delegation. A protected effect dominates every combination.
Trust changes, authority expansion, assurance weakening and policy changes
require a fresh separate hardware decision. Keep existing path holds unless
an exact reviewed entry below covers them. No grant or manifest can amend
its own authority, decision procedure, evidence sources or required gates.

## Reviewed backlog

The owner may sign one manifest of individually inspected changes to satisfy
existing path holds. Present the complete diff, effects, evidence and exact
trial for each included entry before signing. The manifest cannot cover an
unknown or protected effect, a failed gate or an effect outside the grant.
It authorizes no unlisted change. Reject duplicate PRs and empty manifests.

```text
nucleus.effects.backlog.v1
repository R_kgDORFVfRA
branch main
constitution <constitution-message-sha256>
grant <activation-message-sha256>
epoch <epoch>
count <number-of-entries>
entry <pr> <base> <head> <tree> <signed-trial-digest>
```

Repeat the entry line exactly count times in ascending PR order, at most 200.
Use full 40-character Git IDs and the SHA-256 of the exact signed inventory
message including its trial domain prefix and evidence. Recheck all detached
signatures. The manifest inherits the grant's lifetime, scope, revocation and
shared budget. Require exact membership against fresh inputs. A changed base,
head, integration tree or evidence invalidates that entry. Do not carry a
signature over to an equivalent-looking patch. Recheck interactions on the
actual merge group and stop on an unreviewed combination.

## Submission

Immediately before reserving, verify current main, open same-repository PR,
expected head, trial tree, exact trusted check publishers and required results,
independent review, remaining holds and absence of duplicate queue work.
Verify the installed policy, epoch, time and available budget again inside
the reservation transaction. Persist the signed decisions, exact subject,
evidence and unique reservation atomically with the witness. Use only the
normal expected-head queue operation. Reconcile uncertain outcomes with
GitHub. Record submission and actual merge separately. Never count a
reservation as a merge.
