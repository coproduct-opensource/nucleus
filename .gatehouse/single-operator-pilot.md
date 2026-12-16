# Single-operator dependency pilot

This is an opt-in exception to issuer separation in signed-effects v1.
The existing protocol remains the default. Its installed owner, trust
requirements, evidence rules, protected effects and GitHub gates still apply
except for the one issuer relationship described here.

## Transition

This change requires hardware review under the existing constitution.
It can never authorize itself. Merge alone changes no trust. Before use,
verify both new files on protected main and their three pinned predecessors,
install the new pins through separate owner hardware approval, revoke epoch
one and witness that revocation. Reject any epoch-one signature, pending
claim or manifest in this pilot. A client unable to enforce this entire
protocol must refuse it. No fallback to the prior grant is permitted.

## Owner decision and risk

One operator administers the Mac inventory key and the offline compatibility
verifier key. Treat them as **one principal** with two distinct Ed25519 keys
and separate roles. Either role alone is insufficient. A compromised operator
can fabricate both signatures. Independent review and the owner's hardware
review of each exact change remain mandatory. No operator discretion extends
to new files, changed heads, different actions, additional permissions,
different evidence classes or weaker checks.

The pilot JSON defines the complete allowlist. Compare it byte for byte
against installed pins. Hash the raw 32-byte Ed25519 public keys with SHA-256 and compare each role to its pin. Enroll both keys under one principal in a
new measured registry. Verify possession of both keys. Neither key nor that
principal may be a producer or producer alias. Neither evidence key may
serve as the owner signing key or recovery key.
Require independent enumeration of the trial and separate reproduction of
the compatibility measurements. Keep the inventory and verifier jobs
isolated. Require both signatures over the same canonical v1 trial record.
Require distinct principals everywhere else, including proofs.

## Bounds and signing

Use the exact repository and main branch from v1. Run once at epoch 2.
Stop at the earlier of the signed expiry and the absolute deadline in the
pilot JSON. Never extend the lifetime or restart the budget. Allow at most
two charges, at most one per listed PR, including uncertain submissions.
Reject any other epoch, reused PR or previously charged head.

Use v1 canonical bytes, hardware algorithm and field order with these
changes. Use the three pilot domains from the JSON in place of the old
domains. In the constitution append lines after epoch in this exact order.
Each placeholder represents lowercase SHA-256 of the indicated bytes.

```text
pilot <pilot-json>
pilotSpecification <this-markdown>
recovery <canonical-recovery-recipient>
witness <witness-binding>
```

The recovery recipient bytes are the canonical lowercase age X25519 public
recipient without a newline, verified by an on-device recovery test. The
witness binding is the UTF-8 text below with LF after every line, including
the last. The tip is the verified full lowercase Git commit ID immediately
after epoch-one revocation. Require the SHA-256 of the UTF-8 witness repository node ID without newline to match witnessRepositorySha256. Reject missing or divergent stores.

```text
repository <repository-node-id>
branch nucleus-effects-v1
tip <revocation-commit>
```

In the grant require exactly `maxUses 2` and `effects dependency`.
Append `constitution <constitution-message-sha256>` after effects.
Approve the constitution and grant separately using PIN and touch. Require
an owner-signed pilot backlog manifest covering every submission. Each
manifest has one or two individually reviewed entries. Replacement after a
base change needs a new hardware signature and may cover only unspent PRs.
Do not carry approval across a change of base, tree, evidence or manifest.
Record each consumed manifest and retain prior charges.

## Trial and dispatch

For each PR require exactly its listed head and all and only the specified
regular-file modifications, mode 100644 on both sides. Check SHA-256 over
each Git blob's exact bytes. Recompute the trial against current protected
main. Require the specified number of step substitutions, identical parsed
workflows after restoring those pins, identical permissions, and the
unchanged authority tree. Reject other edits, ambiguous inputs and mixed
or interacting changes. Revalidate on the actual merge group. Do not admit
a second pilot PR while a predecessor is outstanding.

Record the observed scope of compatibility. Distinguish upstream fixtures
from Nucleus runs and skipped jobs from passes. Bind measurements to the
exact trial. Require all v1 submission checks and clear conflicting GitHub
intent through an authorized reconciliation before reservation. Use only
the normal expected-head queue. Serialize reservations, claims and stops
on the pinned witness. A recovered response grants no dispatch. Expiry,
revocation or uncertainty stops admission immediately. This exception
grants no change to GitHub settings, required checks or other workflows.
