# Standing solo review for two low-risk effects

## Decision and residual risk

This optional amendment to signed-effects v1 replaces independent local human
review for one bounded grant. The owner may also be the PR author and
administer the evidence services. Treat these identities as **one operator**.
A compromised account could forge corroborating evidence or hide defects.
Require explicit hardware acceptance of that risk. Never describe this mode
as independent review. Preserve every GitHub review rule and every other
hold. Never submit a GitHub approval as the author.

The only issuer exception is common administrative control. Bind the owner
and operator to the enrolled GitHub ID. Require distinct enrolled inventory,
kernel and isolation keys and separate isolated measurements. The PR job,
authoring process and proposed code must have no access to those keys,
the writer, owner key, recovery secret or trust inputs. No producer key or
alias may sign evidence. Verify identities, provenance, possession and
separation of execution before enrollment. Keep independent reproduction,
complete inventory and verification of every effect. Reject unverified
mappings. Apply the usual principal separation outside this mode.

## Transition

The existing authority must approve the amendment and its installation
separately. It cannot approve itself. Merge alone starts nothing. Verify
the seven predecessor files and both amendment files on protected main.
Pin their digests by hardware review. Require the witnessed epoch-one
revocation, then prove epoch two unused across all stores and seal it as
retired on the same witness before activation. Reject any use, conflicting
record, unresolved attempt or missing history. Disable all older writers.
The epoch-two exception cannot carry over. Use epoch three once, with one
shared counter, at most 200 charges, at most seven days and one outstanding
submission. No automatic renewal. Any expansion or successor requires
another hardware decision and a higher epoch.

## Admissible changes

Read the whole trial from the protected base and verified head, including
file modes, deletions, interactions, generated inputs and transitive consumers.
Use regular files with mode 100644 only. Reject renames, copies, deletions,
ambiguous paths and incomplete enumeration. Allow exactly one effect class
per PR. Reject any unknown or protected effect, especially changes to policy,
permissions, executable workflows, dependencies, runtime code, cryptography,
tests, existing proof obligations or assurance strength.

* Documentation may add or edit UTF-8 Markdown under docs/ only. Require
  inert prose, no executable content, directives, includes, code generation,
  control instructions or changed trust or security claims. Verify unchanged
  behavior across the complete measured consumer inventory. Never include
  an agent instruction file or constitutional path in this route.
* Additive proof may introduce fresh CiSpec modules under ci/lean/CiSpec/
  and only their import lines in ci/lean/CiSpec.lean. Require exact preservation
  of all old lines and order, a bijection between new modules and new imports,
  and no other edits. For each module require at least one new checked theorem.
  Check the full import closure in a disposable, credential-free offline
  sandbox with pinned tools. Require separate signed kernel and isolation
  evidence, no new axioms, sorry, unsafe execution, elaborator extensions,
  global instances, initialization, build hooks or changes to existing
  declarations, resolution, checks or generated artifacts outside the
  additive proof closure. Reject evidence based only on syntax or filenames.
  These files are constitutional. Require an exact owner-signed backlog
  entry for each trial, including any changed integration base.

## Bindings

Use v1 canonical encoding, hardware provenance, PIN, touch, signature
verification, field order and trial bindings with the three distinct
domains in standing-solo.json. Use the owner and repository from v1.
Bind the registry to the measured checker, operator, issuer keys, roles,
execution isolation, recovery recipient and verified witness history.
Use the recovery and witness encodings from single-operator-pilot.md with
the epoch-two retirement commit as tip. The predecessor map in the JSON
is normative. Sign a separate constitution and grant. Append these lines
to the v1 constitution after epoch.

```text
amendment <sha256 of standing-solo.json>
amendmentSpecification <sha256 of standing-solo.md>
recovery <sha256 of canonical recovery recipient>
witness <sha256 of witness binding>
review solo-owner-accepts-shared-control
```

Select a nonempty ordered subset of the allowed effects. In the grant use
maxUses 200 and append the following line after effects.

```text
constitution <sha256 of signed constitution message>
```

For backlog signatures insert the literal review line above immediately
before count. Display the complete diff, trial, effects, producer identities,
evidence, limitations and holds for each entry. Require explicit acceptance
before signing. A manifest only discharges its listed path holds. It cannot
extend scope or cover a changed base, head, result tree or evidence digest.
Reject mixed domains, unknown fields, duplicates and noncanonical encoding.

## Dispatch and recovery

Require all v1 checks again immediately before charging and sending. Require
a clear queue, exact current trial, verified publishers, passing required
checks, no competing intent and no outstanding review or objection. Record
the solo decision in every receipt. Serialize charges, claims, stops and
merge confirmations against the private witness using the recovery and
dispatch rules of the single-operator pilot. Witness each charge before
sending. Never charge a PR twice or refund a failed attempt. Dispatch once
by normal expected-head enqueue. Revalidate the actual merge group and
require witnessed exact single-parent settlement before another charge.
Stop on expiry, rollback, revocation, drift, conflicting state or uncertainty.
Recovered state cannot dispatch. Retain history for reconciliation.
