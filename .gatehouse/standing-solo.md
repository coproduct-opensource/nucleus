# Bounded standing review for verified effects

This proposal replaces the uninstalled serial drafts. It is valid only if
no other epoch-three policy has been installed, signed for activation or used.
Reject any such history. Never reinterpret a narrower signature under these
domains. Require separate existing-owner review of this entire replacement.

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
kernel, isolation and effect verifier keys and separate isolated measurements.
Keep independent control mandatory for the strengthening verifier. A second
key under the same operator cannot satisfy that requirement. The PR job,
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
shared counter, at most 200 charges and at most seven days. Start with
one outstanding submission. Permit up to four only after the checks below.
No automatic renewal. Any expansion or successor requires
another hardware decision and a higher epoch.

## Admissible changes

Read the whole trial from the protected base and verified head, including
file modes, deletions, interactions, generated inputs and transitive consumers.
Use regular files with mode 100644 only. Reject renames, copies, deletions,
ambiguous paths and incomplete enumeration. Require an ordered list of named
obligations and a verified receipt for every item. For multiple obligations,
require another isolated verifier to check all interactions on the combined
trial. Bind that measurement to the trial, ordered obligations and digest of
all underlying evidence. Never infer composition from separate passing jobs.
Reject changes to trust, signing, policy, authority, verifier inputs that
define authorization, existing proof statements or required gates. Reject
weakened assurance and unknown behavior. Preserve all constitutional holds.
Require an exact owner manifest for any constitutional path and for additive
proof, scheduling or cache, dependency and strengthening effects. No manifest
can discharge an evidence requirement. All other holds still apply.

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

* Test extensions must preserve every existing assertion and execution
  condition. Check unchanged production behavior and the complete added
  assertion inventory. Require exact merged checkout, successful producer
  and nextest step, and signed per-assertion entry and return counts.
  Reject ignored tests, changed fixtures outside the extension, unauthorized
  effects and early returns that evade an assertion.
* Performance changes require identical observable behavior over a closed,
  independently enumerated domain including failures, ordering and resource
  limits. Require reproducible improvement on representative workloads.
  An incomplete domain, sample timing or a new output format cannot qualify.
* Scheduling or cache changes require separate successful clean and candidate
  executions for every trusted gate on the same trial. Disable caches on the
  prior schedule. Verify complete output and evidence digests, transitive
  inputs, isolated writers and runner identity. No skipped work, changes to
  permissions, additional spend or narrowed selection are permitted.
* Dependencies require an exact old and new SHA-256 pair in the signed
  registry, complete resolved graphs, publisher and provenance verification,
  unchanged authority and verified compatibility. No ranges or inherited
  exceptions. Treat executable actions as code.
* Strengthening requires independent exhaustive decisions with at least one
  new refusal and no newly accepted input. Prove the partition exhaustive,
  including payloads. Classify diagnostic and other behavioral changes
  separately. Reject unexplained changes.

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
before count. The trial digest commits to the full ordered inventory,
evidence, interaction verification and path holds using the pinned registry's
canonical encoding. Display the complete diff, trial, effects, producer identities,
evidence, limitations and holds for each entry. Require explicit acceptance
before signing. A manifest only discharges its listed path holds. It cannot
extend scope or cover a changed base, head, result tree or evidence digest.
Reject mixed domains, unknown fields, duplicates and noncanonical encoding.

## Dispatch and recovery

Require all v1 checks again immediately before charging and sending. Require
an exact witnessed prefix, exact current trial, verified publishers, passing
required checks, no competing intent and no outstanding review or objection. Record
the solo decision in every receipt. Serialize charges, claims, stops and
merge confirmations against the private witness using the recovery and
dispatch rules of the single-operator pilot. Witness each charge before
sending. Never charge a PR twice or refund a failed attempt. Dispatch once
by normal expected-head enqueue. Revalidate the actual merge group and
require witnessed exact single-parent settlement before releasing a slot.
Stop on expiry, rollback, revocation, drift, conflicting state or uncertainty.
Recovered state cannot dispatch. Retain history for reconciliation.

## Bounded queue prefix

The first two submissions require an empty queue and separate successful
settlements under this grant. Stay serial until the witness also records
successful disposable expiry, revocation, replay, drift and lost-response
tests for the installed checker and writer. A failed test freezes dispatch.
Bind these limits and the protocol digest into the constitution and grant
using the new domains. Append maximumOutstanding 4 and serialSettlements 2
as two LF-terminated lines in that order to both messages. Earlier signatures
are invalid. Increasing the limit requires a successor and new hardware review.

Serialize all mutations with witness generation compare-and-swap. At most
one reservation or send may await acknowledgement. Count it against the
outstanding limit along with every acknowledged but unsettled entry.
Admission of another head requires an exact ordered match of the whole
live queue against prior witnessed entries from this grant, including entry
IDs, heads, positions and trial trees. Reject foreign or missing entries.
Bind the current main commit and tree, ordered predecessor receipts, each
intermediate tree, final integrated tree, measured obligations and evidence
into the canonical trial digest. Reproduce the complete prefix and verify
joint effects with every predecessor even for a single new obligation.
Require fresh measurements and any required exact owner manifest for that
trial. Check the complete prefix again at claim and verify the appended
position and identity on acknowledgement. Never send after a lost response.

Settle only the oldest entry, against its exact parent and result tree.
Authenticate every intermediate single-parent commit if several have landed.
Advance only through that verified prefix. Unexplained movement, removal,
reordering, changed inputs or ambiguous outcomes freeze new submissions.
Invalidate dependent trials, retain all charges and require witnessed
reconciliation. No automatic cancellation, resubmission or refund.
The expiry and revocation rules prevent further dispatch. They cannot
recall entries already accepted by GitHub.
