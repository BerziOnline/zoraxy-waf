# Community broker

This is an external intake service, not a reverse proxy and not a profile installer.
It starts disabled. Full protocol, integration API, retention and deployment gates:
[../community/CONTRACT.md](../community/CONTRACT.md).

## Local tests

    cd community-broker
    npm ci --no-audit --no-fund
    npm run check
    npm test

`check` bundles locally with esbuild, without Wrangler deployment or account access. Tests execute
real workerd Durable Objects with SQLite persistence and a synthetic outbound
GitHub service; no provider account credentials are needed. The fixture-only
`test/entry.mjs` is never bundled in the production entry point.

## Signed rejection and deletion

After inspecting the private issue, copy its challenge and sign an explicit rejection offline:

    node tools/sign-rejection.mjs challenge.json 123 approval.pem --reject-fingerprint <reviewed-fingerprint> > rejection-request.json

Submit the canonical file to `POST /v1/reject` with `Content-Type: application/json` only after authorization. The signature uses a separate rejection domain and expires after five minutes. Approval signatures cannot delete. The endpoint verifies repository, fingerprint, nonce, diff hash and issue number; closes the issue, clears its body and labels, and replaces its title. Only after an exact GET readback does it delete the private intake record and free the slot. A failed or uncertain PATCH retains the slot and can be retried with a fresh signature. This is not a promise to erase provider backups or GitHub's edit history.

Only unresolved intake records count toward the 256 slots. Approved artifacts are retained separately; approved records cannot be rejected later (409). Uncertain records without a known issue number expire after seven days. A lost GitHub POST response can leave an orphan private issue requiring maintainer review; known issue numbers are persisted before readback. Clearing an issue body accepts either an empty string or null on readback.

Source budgets group IPv6 by /64. Approved-artifact fetches have a separate budget. Maintainer signatures are verified before budgeting, and only invalid requests count against a per-source budget (no shared invalid-request ceiling). Today's distinct daily codes are kept in SQLite, with an expiry alarm at the next UTC midnight; the issue shows a dated capped count and a count of distinct reporting days, not identities or installation counts. Legacy per-pattern code arrays are discarded. At 1,024 codes additional distinct sources receive 202 without increasing the count or pausing the plugin. Failed issue count updates are caught up before approval/rejection. Blank-line formatting remains stable.

Keep the plugin's sharing off until the Worker is deployed and verified.

## Manual exact-diff approval

1. Read the complete artifact in the PRIVATE issue. Check service behavior and
   each proposed rule/field scope; the fixed reason is not a safety proof.
2. Copy the artifact and approval challenge JSON separately into local files.
   Record the exact diff hash that you consciously approve.
3. With an operator-held Ed25519 private PEM key, emit an unsigned-network request:

       node tools/sign-approval.mjs artifact.json challenge.json 123 approval.pem --approve-diff <reviewed-diff-hash> > approval-request.json

   This offline helper validates the artifact/challenge binding and signs it. It
   performs no network operation. Its stdout has no trailing newline, as required
   by the canonical protocol. Key paths and key contents never enter the Worker.
4. After authorization to publish that exact artifact, submit the file unchanged
   as `application/json` to the external broker's `/v1/approve`. This is a separate
   operator step, not a plugin action. Read back `/v1/approved/<fingerprint>` and
   compare its exact canonical bytes with the reviewed artifact.

No GitHub label, timestamp, issue edit or tally is approval. An expired challenge
is not usable. Editing an issue body invalidates exact readback. A successful
approval exposes only that sanitized artifact; it neither makes a catalogue
release nor applies an exception.

## Deployment

See [DEPLOYMENT.md](DEPLOYMENT.md) for the opt-in Workers Free configuration,
10 ms front-door CPU limitation and the checks to run on the account before
enabling it. The ordinary config has no public route; both configurations are
disabled by default.

No accounts/repos/hosts are provisioned here. Before any deployment, supply the
Cloudflare route/account and cost controls; a private GitHub repo and restricted
Issues/Metadata token; random RATE_KEY; AUDIENCE; and the raw Ed25519 public approval
key. Store token and RATE_KEY as deployment secrets, never client configuration.
The Worker does not hold the private approval or catalogue-signing key. Keep
`ENABLED=false` until you have tested it with the real account. See CONTRACT.md for
exact required formats, provider metadata limits and failure reconciliation.
