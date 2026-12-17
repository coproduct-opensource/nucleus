# Owner review on GitHub

This is an observation workflow. A green workflow, comment, local preview
or test fixture grants no permission to merge. Existing protections and
independent reviews still apply.

## Review once

Use a clean trusted clone with Git, Rust, OpenSSL 3 or later, authenticated
`gh` and the installed Secure Enclave signing helper. Keep the helper and
wrapped key outside any PR checkout. The hosted jobs receive neither.
Inspect the live main tip and the PR head before signing. Fetch both into
the trusted clone without checking out the PR. Compile
`ci/owner-review/main.rs` from that exact main commit with
`rustc --edition 2021 ci/owner-review/main.rs -o "$PRIVATE_DIR/owner-review"`
in a private build directory. Keep the executable in a directory writable
only by the operator.

1. Run `owner-review prepare PR BASE HEAD` with full commit IDs. Review the
   complete diff, including binary and deleted paths, against the current
   policy. Confirm the printed SHA-256 against the reviewed patch.
2. Run `owner-review sign PR BASE HEAD PATCH_SHA256 WRAPPED_KEY`. This
   requires the verifier source and authorized public key from the trusted
   base. Check the printed statement before authenticating. The installed
   helper requests user presence once. macOS can offer the login password
   as a fallback. The helper's generic prompt does not display the diff.
3. The command verifies the signature locally, rechecks both live revisions,
   publishes a single compact signature comment on the PR and requests a
   fresh observation via workflow dispatch on main (requires Actions write
   access for the operator). This works even for PRs opened before deployment.
   The job checks out the dispatch SHA, verifies the requested base and live
   head and reconstructs the trial from the fetched PR head and main. GitHub's
   PR merge ref can still refer to an older base. This trial result belongs
   to main and cannot satisfy a required PR or group check. Each actual
   candidate still requires separate parent and tree verification.
   If dispatch failed, run `owner-review refresh PR BASE HEAD`. Refresh verifies
   existing evidence and never prompts or posts another comment.

The public comment carries only the protocol name, issue time and DER
signature in base64. All other fields are reconstructed. The signed
statement binds the repository, target, PR, base, head, trial tree, binary
patch digest, effect tags, policy tree, SHA-256 of the DER P-256 public key,
issue time and expiry. The one-hour window is checked at verification time.
Both PR and group checks may use the same receipt within this exact scope.
Any change of base, head or resulting tree requires a fresh decision.

## Verification boundary

The proposed-code job tests disposable keys on an isolated GitHub runner.
It also runs `replay-event` against the event commit without a token. This
compares Git parents, the trial tree and the patch digest. The unsigned
trial has no policy and cannot produce a signing statement. Its job summary
reports a match or an unresolved trial. The proposed code controls this
diagnostic, so it carries no authority.

The separate observer builds from trusted main and fetches Git objects without
running PR code. It checks the current main tip, same-repository PR and matching
two-parent PR candidate or single-parent squash group. The public key is
read only from `ci/owner-review/p256.pem` in the base. No comment can supply
a trusted key. Missing enrollment, ambiguous ancestry, unsupported batch
shapes, stale receipts and signature failures produce no verified evidence.

The path tags are conservative hints. The verifier has no unsigned route.
It does not establish hardware origin, certify that changes are proof-only,
or replace the effect classifier. Key enrollment must establish provenance
independently. Before enforcement, require an independently protected
workflow source, owner-reviewed classifier results, owner authorization,
hosted replay on both event types and a policy for expiry after a green
check. An editable workflow or a matching check name alone is insufficient.

## Interrupted publication

The signer checks GitHub for a matching unexpired receipt before asking
for user presence. It serializes signing and recovery on this Mac per PR.
After local verification it saves only the public receipt in the private
`~/.nucleus-owner-receipts/PR` file until publication succeeds. A fresh
signature for the same PR replaces stale or mismatched pending evidence.

If publication fails or its outcome is uncertain, inspect the PR comments.
If the intent to publish still stands, run
`owner-review resume PR BASE HEAD PATCH_SHA256`. This never invokes the
signing helper. It refreshes an existing matching comment or checks the
saved signature against the exact live scope and expiry before posting.
Never resume a withdrawn approval. A changed scope or expired signature
requires a new review. Local locks cannot serialize other machines.

## Historical pull request metadata

The PR event can carry an older base SHA than the generated merge commit.
The unsigned fixture records this discrepancy and replays the actual first
parent with the event head. This only describes a historical tree.

The observer checks out the fixed main branch for PRs and groups. The
checkout must equal the live main tip. A PR event base discrepancy is
reported, and only the live tip is used for the policy, key, trial and
signature. The candidate must have exactly that tip and the current PR
head as its parents. A stale merge ref still fails. Group and dispatch
events additionally require the exact event base. A stacked candidate
must wait until its parent is trusted main. No candidate selects the
code run by the observer.
