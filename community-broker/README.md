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

## Review and publish a batch

1. From `community-broker/`, prepare `items.json` as an array of 1–64 items.
   For a proposal, include `issue` (the issue number), `artifact` and `challenge`
   (the two JSON objects from the private issue). For a new app, also provide its
   `name` and HTTPS `homepage`. A withdrawal item contains a `withdraw` object
   in the [withdrawn-line format](../community/CONTRACT.md#catalogue-delivery).
   Set `BROKER_ORIGIN` to the broker's HTTPS origin, without `/v1` or any other path.

       node tools/maintainer-package.mjs pack --broker "$BROKER_ORIGIN" --publishers publishers.json --items items.json --out review.json

   Send the resulting `waf-review-package/v1` file to the maintainer. It includes
   the signed publisher list and the catalogue exactly as served, if any.
2. On the maintainer's own device, run `catalogue-tool review.json`. The tool
   asks for the key folder on first use and remembers it. For each proposal,
   choose `y` to approve, `n` to reject or `l` to decide later; withdrawals ask
   for `y` or `n`. Approve only after reproducing the false alarm with the real app
   and reviewing the exact scope. The tool builds and tests any new catalogue on
   that device. A final yes writes `review-signed.json` beside the package.
   Return only the answer file, never the private keys.
3. Upload the answer from `community-broker/`:

       node tools/maintainer-package.mjs send --broker "$BROKER_ORIGIN" --answer review-signed.json

   This sends approvals first, then any new catalogue and finally rejections.
   If an approval fails, the catalogue is held back. The tool reads the catalogue
   back and compares its exact bytes and signature headers.

## Manual fallback for one intake issue

These commands work offline with a listed publisher's private key, not the root
key. They sign an intake answer, not a catalogue. No label, issue edit or tally
counts as approval.

**Approve:** Copy the artifact and challenge from the issue into separate files.
Use the published catalogue payload as `current.json`, or replace `-catalogue
current.json` with `-nothing-published` if the broker returns 404 for the catalogue. First show the
change, field totals and test result without signing:

    catalogue-tool approve -artifact artifact.json -challenge challenge.json -issue 123 -catalogue current.json

After reviewing the change, run the same command with `-approve-diff`, `-key` and
`-out`. Set `REVIEWED_DIFF_HASH` to the exact change hash shown by the first run:

    catalogue-tool approve -artifact artifact.json -challenge challenge.json -issue 123 -catalogue current.json -approve-diff "$REVIEWED_DIFF_HASH" -key publisher-ed25519.pem -out approval-request.json

Send the file unchanged as `application/json` to `POST /v1/approve`. Read back
`GET /v1/approved/<fingerprint>` and compare its exact canonical bytes with the
reviewed artifact. An expired challenge cannot be approved. Approval leaves the
private issue open and makes the sanitized artifact available; it does not
publish a catalogue or apply an exception.

**Reject:** After reviewing the issue, set `REVIEWED_FINGERPRINT` to its exact
proposal fingerprint and sign the rejection:

    catalogue-tool reject -challenge challenge.json -issue 123 -reject-fingerprint "$REVIEWED_FINGERPRINT" -key publisher-ed25519.pem -out rejection-request.json

Send the file unchanged as `application/json` to `POST /v1/reject`. A rejection
is valid until the later of challenge expiry or seven days after signing.
Approval signatures cannot be used to reject. The broker checks the private
issue, clears its body and labels, replaces its title and closes it. Only after
reading back the cleared body, closed state and new title does it remove the
private intake record and free its slot. A failed or uncertain update retains
the slot and can be retried. This does not erase provider backups or issue edit
history.

Only unresolved intake records count toward the 256 slots. Approved artifacts are retained separately; approved records cannot be rejected later (409). Uncertain records without a known issue number expire after seven days. A lost GitHub POST response can leave an orphan private issue requiring maintainer review; known issue numbers are persisted before readback. Clearing an issue body accepts either an empty string or null on readback.

Source budgets group IPv6 by /64. Approved-artifact fetches have a separate budget. Maintainer intake signatures are verified before budgeting, and only invalid intake answers count against a per-source budget (no shared invalid-request ceiling). Today's distinct daily codes are kept in SQLite, with an expiry alarm at the next UTC midnight; the issue shows a dated capped count and a count of distinct reporting days, not identities or installation counts. Legacy per-pattern code arrays are discarded. At 1,024 codes additional distinct sources receive 202 without increasing the count or pausing the plugin. Failed issue count updates are caught up before approval/rejection. Blank-line formatting remains stable.

Keep the plugin's sharing off until the Worker is deployed and verified.

## Deployment

See [DEPLOYMENT.md](DEPLOYMENT.md) for the opt-in Workers Free configuration,
10 ms front-door CPU limitation and the checks to run on the account before
enabling it. The ordinary config has no public route; both configurations are
disabled by default.

No accounts/repos/hosts are provisioned here. Before any deployment, supply the
Cloudflare route and cost controls; a private intake repository and a restricted
Issues/Metadata token; a random `RATE_KEY`; an `AUDIENCE`; and `PUBLISHER_LIST`
(the maintainer's signed `publishers.json`, unchanged). Store the token and
`RATE_KEY` as deployment secrets, never in the plugin configuration. The Worker
holds no private key. Keep `ENABLED=false` until you have tested the deployment.
See the [contract](../community/CONTRACT.md) for exact formats and failure handling.
