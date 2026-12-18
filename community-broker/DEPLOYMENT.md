# Provider preparation — disabled by default

## Free-plan option

Cloudflare's documentation checked on 2026-11-14 states:

- SQLite-backed Durable Objects are available on Workers Free. The existing `new_sqlite_classes` migration uses that backend.
- On Workers Free, exceeding a Durable Objects free-tier limit makes further operations of that type fail; daily limits reset at 00:00 UTC. This is not automatic paid overage billing on that plan.
- The Workers Free CPU budget is 10 ms per HTTP request. Durable Object execution has its own limits; do not confuse it with the front-door Worker's budget.

Sources:

- https://developers.cloudflare.com/durable-objects/platform/pricing/
- https://developers.cloudflare.com/workers/platform/pricing/
- https://developers.cloudflare.com/workers/platform/limits/

Neither configuration attempts to override the provider's Free CPU budget. A dry-run validates configuration and bundling only: local workerd tests do NOT prove the deployed front-door Worker stays below 10 ms, nor do they validate account quotas, edge abuse controls or logging settings. Keep the deployment disabled if those gates fail; do not silently upgrade to a paid plan.

## Two configurations, one intended coordinator

- `wrangler.jsonc`: `workers_dev=false`, no custom route. It has no configured public route and must not be advertised as an available endpoint.
- `wrangler.free.jsonc`: explicitly selected opt-in preparation for a `workers.dev` address. It uses the same Worker name and SQLite class/migration, with `workers_dev=true`. It still has `ENABLED=false`, preview URLs off, observability off and logpush off. An actual URL needs the chosen Cloudflare account/subdomain and an explicitly approved deployment. None exists merely because this file is checked in.

These are alternatives for ONE deployment, not instructions to clone coordinators or reset rate budgets. `npm run check` writes local bundles; it does not validate account settings or deploy either configuration. Selecting the Free file never selects or changes the account's billing plan by itself. Confirm the Workers plan and your cost ceiling before any remote action. Do not use a paid account or activate another paid product under an assumption of zero cost.

## Authorization and credential boundaries

The offline tests need no login, deployment, secret upload or live API call. For deployment, the pinned Wrangler CLI supports remote authorization using `wrangler login --device --browser=false`. Running `wrangler login --help` is only a local capability check, not authorization.

Use one private GitHub repository for intake. The Worker stores the catalogue in its Durable Object and serves it at `/v1/catalogue`; it does not need a catalogue repository. Use a fine-grained token scoped only to the intake repository, with Metadata read and Issues read/write. Never copy a broad operator token into the Worker. No repository creation, Contents, Actions or Administration permission is needed for intake.

Set `GITHUB_REPO`, `AUDIENCE` and `PUBLISHER_LIST` as deployment variables. For `PUBLISHER_LIST`, supply the contents of the maintainer's current signed `publishers.json` unchanged, not just its `publishers` map. This replaces `APPROVAL_PUBLIC_KEY` and `CATALOGUE_PUBLIC_KEYS`. Store `GITHUB_TOKEN` and `RATE_KEY` as secrets. The Worker checks the list's format and uses its publisher keys to verify intake answers and catalogue uploads; the plugin verifies the root signature. Keep private signing keys off the Worker and test machines. When the publisher list changes, deploy the new list before uploading the next catalogue: the Worker no longer serves a catalogue carrying the old list.

## Checks before enabling

Before enabling, the operator must verify the actual account/plan, route and TLS; SQLite namespace/migration; restricted private repository identity and exact issue readback; account-level logs/retention; abuse controls and resource limits; deployed CPU behavior; and signed catalogue delivery headers. A disabled Worker or a provider outage must remain visibly unavailable in the plugin and must never affect ordinary WAF protection.
