# Provider preparation — disabled, not deployed

## Free-plan option

Cloudflare's documentation checked on 2026-11-14 states:

- SQLite-backed Durable Objects are available on Workers Free. The existing `new_sqlite_classes` migration uses that backend.
- On Workers Free, exceeding a Durable Objects free-tier limit makes further operations of that type fail; daily limits reset at 00:00 UTC. This is not automatic paid overage billing on that plan.
- The Workers Free CPU budget is 10 ms per HTTP request. Durable Object execution has its own limits; do not confuse it with the front-door Worker's budget.

Sources:

- https://developers.cloudflare.com/durable-objects/platform/pricing/
- https://developers.cloudflare.com/workers/platform/pricing/
- https://developers.cloudflare.com/workers/platform/limits/

The previous `limits.cpu_ms=30` has been removed. Neither configuration attempts to override the provider's Free CPU budget. A dry-run validates configuration and bundling only: local workerd tests do NOT prove the deployed front-door Worker stays below 10 ms, nor do they validate account quotas, edge abuse controls or logging settings. Provider CPU/quota acceptance remains pending. Keep the deployment disabled if those gates fail; do not silently upgrade to a paid plan.

## Two configurations, one intended coordinator

- `wrangler.jsonc`: `workers_dev=false`, no custom route. It has no configured public route and must not be advertised as an available endpoint.
- `wrangler.free.jsonc`: explicitly selected opt-in preparation for a `workers.dev` address. It uses the same Worker name and SQLite class/migration, with `workers_dev=true`. It still has `ENABLED=false`, preview URLs off, observability off and logpush off. An actual URL needs the chosen Cloudflare account/subdomain and an explicitly approved deployment. None exists merely because this file is checked in.

These are alternatives for ONE deployment, not instructions to clone coordinators or reset rate budgets. `npm run check` performs local dry-run bundling for both configurations. Selecting the Free file never selects or changes the account's billing plan by itself. Confirm the Workers plan and your cost ceiling before any remote action. Do not use a paid account or activate another paid product under an assumption of zero cost.

## Authorization and credential boundaries

The offline tests need no login, deployment, secret upload or live API call. For deployment, the pinned Wrangler CLI supports remote authorization using `wrangler login --device --browser=false`. Running `wrangler login --help` is only a local capability check, not authorization.

Use two private GitHub repositories, one for intake and one for the catalogue. The Worker intake token must be a fine-grained token scoped ONLY to the intake repository, with Metadata read and Issues read/write. Never copy a broad operator/`gh` token into the Worker. No repository creation, Contents, Actions or Administration permission is needed for intake.

The deployment operator provisions the rate secret, audience, restricted token and separate approval/catalogue signing keys securely. Private signing keys never enter the Worker; credentials and real key material never enter test machines.

## Real-provider acceptance still pending

Before enabling, the operator must verify the actual account/plan, route and TLS; SQLite namespace/migration; restricted private repository identity and exact issue readback; account-level logs/retention; abuse controls and resource limits; deployed CPU behavior; and signed catalogue delivery headers. A disabled Worker or a provider outage must remain visibly unavailable in the plugin and must never affect ordinary WAF protection.
