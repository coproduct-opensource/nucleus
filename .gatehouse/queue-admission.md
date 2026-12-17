# Hardware approval for one queue submission

This opt-in policy lets a trusted operator client accept a direct hardware
signature for one reviewed CI change. The first scope covers only regular
file edits to the three listed files. No branch protection, required job,
review or queue setting changes. Existing clients that do not implement
this protocol continue to hold these changes.

## Installation

The existing hardware process must approve this policy and all later edits
to it. The client must independently pin the approved policy digest and owner
key after that approval and verify both against the current main policy.
The PR head cannot supply trust. An absent, changed or revoked pin disables
this path. Neither merely merging this file nor adding a key to a branch
enrolls a signer. Key enrollment requires hardware provenance, user presence
and PIN verification for every signature.

## One use

Construct the exact UTF-8 message below with LF line endings, including the
last LF. Substitute lowercase hexadecimal object IDs and digests, positive
canonical decimal numbers and a fresh 32-byte random nonce in lowercase hex.
The policy digest covers the exact JSON file. The owner digest covers the
trimmed P-256 SPKI PEM with LF line endings.

```text
nucleus.queue-admission.v1
repository R_kgDORFVfRA
branch main
policy <sha256>
owner <sha256>
pr <number>
base <main-commit>
head <pr-commit>
tree <reviewed-merge-tree>
issued <unix-seconds>
expires <unix-seconds>
nonce <nonce>
```

Verify the detached DER signature over the message using ECDSA with SHA-256.
Reject future, expired or overlong requests. Recompute the local merge tree
and the complete change from main. Require a clean merge and only in-scope
regular file modifications with no mode changes. Revalidate the same-repo
PR, base, head, independent review requirements and all required checks.
A signed approval covers only the owner decision. It cannot waive any other
hold or serve as a standing grant.

Persist the request, signature and a unique durable reservation for the PR
and head before the normal expected-head queue mutation. Reconcile ambiguous
responses with GitHub before any further action. Never reuse the signature
after a base, head, tree or policy change. This approval authorizes queue
submission only. GitHub evaluates the merge group under its existing rules.
