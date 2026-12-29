# Zoraxy WAF

A web application firewall (WAF) plugin for [Zoraxy](https://github.com/tobychui/zoraxy). It learns how your apps are used, helps you resolve possible false alarms, then blocks attacks before they reach your apps. Coraza and the OWASP Core Rule Set are built in: no external service or rule downloads required.

**Overview** puts decisions that need your attention at the top, with protection status and hourly and daily attack charts below. Every count opens the requests behind it.

![Overview showing one open decision, host protection and attack charts](docs/images/overview.png)

## Should I allow this request?

The decision aid explains what triggered a rule, how often it happened and what is known about the sender. Before allowing anything, you see exactly which checks would be skipped and where. Other checks stay active. No AI involved: the rule texts come from the embedded rule set, the evidence from your own stored events.

![Decision aid suggesting a one-year exception for the shop’s page editor and showing its scope](docs/images/decision.png)

*Here, the shop’s page editor triggers a rule. The suggested exception covers only its content field for one page on that host.*

## Learn first, then block per host

Hosts come straight from Zoraxy’s HTTP proxy rules, including aliases. Tag the routes you want to protect. Each hostname learns from its first request (7 days by default), then starts blocking once its learning period is over and its open findings are resolved. New hosts learn too. Allow extra HTTP methods only on hosts that need them, or review an app profile with curated exceptions. Each host also shows where Zoraxy forwards it.

![Hosts showing blocking, learning and an untagged route](docs/images/hosts.png)

*See which hosts block, which are still learning and which aren’t inspected, and where each one forwards to.*

## See what was blocked

Filter events by result, host and period, or search for a path, IP address, rule or event ID; the list always names the period it shows. Similar requests are grouped, and the export holds what the list shows. Addresses from your own network appear with their host names (reverse DNS; internet addresses are never looked up). Request details show why the rules matched and let you review a narrow exception without turning off protection for the whole app. The overview also ranks attack types, targets, rules and sources.

![Live events grouping blocked requests by host and attack](docs/images/events.png)

## Community Shield (preview)

Share cleaned exception patterns for known apps, not request values or client IPs. A person reviews each proposed change before it can enter the signed catalogue. For an app the plugin ships, a verified update keeps the bundled profile and adds reviewed community lines. You review and apply updates per host. Patterns already in the applied profile stay local, and a sent proposal is not sent again just because the profile version changes. Release builds ship without a configured community service, so nothing is sent by default.

![Community Shield showing which patterns are shared, queued or kept local](docs/images/community-shield.png)

[Community Shield FAQ: what is shared, how updates are checked and how to opt out](docs/COMMUNITY-SHIELD.md).

## More controls

- **Exceptions and change history:** Exceptions default to a one-year review date; choose another date or no expiry. Decide whether an overdue exception stays active until review or its check runs again. Saved revisions can be restored.
- **Alerts and self-tests:** Send alerts for attack bursts, engine health and due exceptions by webhook or SMTP (off by default). Each alert names the WAF, the host and the request, shows times in the server's local time and links straight to the request on the plugin page. Run a host self-test without adding events or changing counters.
- **Inspection under load:** Set body and field limits per host and path (64 KiB and 1,000 fields by default). Short requests have a separate queue from large bodies. A speed control shows the memory and throughput trade-off without changing rules. JSON, addresses and headers that cannot be checked to the end are refused on blocking hosts, never passed on unchecked.

## Requirements

The plugin uses Zoraxy's dynamic capture sniffer with two additions:

- a sniffer can deny a request, logged with a short reason – [tobychui/zoraxy#1353](https://github.com/tobychui/zoraxy/pull/1353), merged into v3.3.6
- a sniffer can ask for a bounded body prefix in its introspect (`dynamic_capture_sniff_body_kb`) – [tobychui/zoraxy#1399](https://github.com/tobychui/zoraxy/pull/1399), open

Until both are in a Zoraxy release, build Zoraxy from the branch [`pr/sniff-body`](https://github.com/BerziOnline/zoraxy/tree/pr/sniff-body) (current v3.3.6 plus #1399). Without the body prefix the plugin inspects headers only and says so on its overview.

## Install

1. Download `zoraxy-waf-plugin` (Linux, amd64) from the [releases page](https://github.com/BerziOnline/zoraxy-waf/releases) and compare it with `SHA256SUMS` there (or build it, see below). Other Linux platforms: `waf_linux_arm64`, `waf_linux_arm`, `waf_linux_386`, `waf_linux_riscv64`, `waf_linux_mipsle`.
2. Put it into `<zoraxy>/plugins/zoraxy-waf/zoraxy-waf-plugin` and make it executable.
3. Enable **Zoraxy WAF** in Plugin Manager and open it from the sidebar.
4. Start the learning period on the overview. Open **Make decisions** in **To do** to resolve findings (allow a method, add an exception, or mark it as an attack). Each host then blocks on its own once its learning period is over.

Updating from 0.4.0: the plugin ID changed to `io.github.berzionline.zoraxy.waf`. Replace the binary, restart Zoraxy, then add **Zoraxy WAF** to your route tag again in Plugin Manager – until then no traffic goes through the WAF. Settings, exceptions and history stay when the new binary replaces the old one in the same plugin folder.

Updating from 0.5.0: replace the binary in the same plugin folder; nothing else changes for most installations. Only if you set up `community-operator.json` for a Community Shield service yourself: its `keys` now hold your root key, and `minimum_version` is replaced by `minimum_list_version` (see `community/CONTRACT.md`). Plugins of 0.5.0 and older cannot read catalogues of this version.

Updating from 0.6.0: replace the binary in the same plugin folder; nothing else changes. Alerts link to the request once the plugin page has been opened in Zoraxy (or a fixed address is set under Settings → Notifications → Links in alerts).

Updating from 0.7.0: replace the binary in the same plugin folder. Hosts with the WordPress, Nextcloud, DokuWiki or XenForo profile get the newer CRS package as an update in To do; until it is reviewed, those hosts run CRS without the package.

Updating from 0.7.1: replace the binary in the same plugin folder; settings, exceptions and stored events stay. Blocking hosts now refuse requests with more than 32 KiB of address or headers (414 or 431); there is no exception for this.

Updating from 0.7.2: replace the binary in the same plugin folder; nothing else changes.

Everything is configured in the plugin UI (authenticated Zoraxy session, CSRF-checked). State lives in `<plugin dir>/data/`: config, change history, 30-day counters and redacted events (no bodies, passwords or cookie values).

## Build

    go build -tags no_fs_access -o zoraxy-waf-plugin .

`no_fs_access` is required: it keeps Coraza from spooling request bodies to disk; the plugin refuses to start without it.

## Updates

Coraza and the OWASP Core Rule Set are Go dependencies pinned in `go.mod` (the versions are shown in the UI). A new rule set means a new plugin release – nothing is fetched at runtime.

## Service profiles

Profiles suggest app methods and curated rule exceptions from repeated login-bearing traffic and read-only route hints. Nothing is applied automatically. **Review profile** lists the changes; **Apply profile** makes one audited save. A manual selector is available in Hosts.

Mattermost includes field-scoped exceptions from observed false positives, Immich ones for its mobile app's version check and the web ZIP download; authentik currently changes methods only. JSON exceptions get an expiry of one year, use the expiry alerts, and stay editable: a changed or removed line shows the profile as **modified**, a changed expiry does not. When a profile is applied again or updated, every line the host already has keeps its expiry (the date you set, or never); new lines and lines past their date get one year, and the review shows each. Removing a profile keeps method changes. Bundled CRS profiles (official and third-party) are Coraza-only and exact-host scoped; [available packages and version handling](docs/SERVICE-PROFILES.md).

To add a profile, open a pull request with `profiles/<service>.json`, generic detection hints and redacted false-positive evidence. Every exception requires a method, narrow path, named field and reason; only protocol rules (920xxx) on one exact GET path may cover the whole request. The Go security gate sends command injection, PHP, remote file inclusion, SQLi, XSS and traversal payloads through every exception field. Each excluded rule must belong to the attack class its exception names, and the other classes must still block. Complete loss of a class requires an explicit `accepted_blind_spot` reason and review.

## Tests

    go test -tags no_fs_access ./...
    PLAYWRIGHT_MODULE=/path/to/node_modules/playwright node tests/run_ui_smoke.cjs   # browser journey

## Good to know

- Failure policy defaults to fail-open; choose fail-closed per host where traffic must be rejected when inspection fails. The core keeps the last approved policy across plugin crashes and restarts.
- Body inspection is bounded (prefix size and timeout are settings). On new installs longer bodies (structured data and uploads) are rejected while a host blocks; for upload paths you choose, the start is inspected and the rest let through with partial coverage. Installs from before keep their setting. Zoraxy reads the prefix size when it starts: after raising it, restart Zoraxy (the overview reminds you).
- An unresolved finding can hold a host in learning when it concerns an inspection limit, carries a login header or comes from a confirmed local source. A login header is only a signal, not proof of a valid session: only header names are used for that signal, never values.
- Learning, methods and findings work per hostname, the identity Zoraxy's dynamic capture hands to plugins (it sends no route ID). An alias learns on its own. A name without settings of its own gets the default protection, also an invented one under a wildcard rule: with wildcard rules, set "Default protection" to block.
- The host list needs the plugin's read-only API permission; Zoraxy hands over only its port, so the plugin tries loopback first and then this machine's own addresses (for a web UI bound to one LAN address). Zoraxy reads plugin permissions only when it starts, so restart Zoraxy once after installing or updating the plugin; until then the list shows hosts from traffic.
- Zoraxy asks no plugin about its default site, nor about plain HTTP requests that come in beside its main port: port 80 for hosts with "Allow plain HTTP access", and "Alternative Listening Ports". The WAF does not see them; leave both off for hosts it should protect.
- Request phases only: no response-body inspection, no brute-force detection by failed logins, no malware or file scanning. WebSocket handshakes are inspected, frames after the upgrade are not.
- Rate limiting, IP and country blocking live in Zoraxy itself and are linked from the overview rather than duplicated.
- CrowdSec AppSec is available as an alternative engine but not installed by this plugin; it needs a separately managed AppSec service.

## License

AGPL-3.0, the same license as Zoraxy. Coraza and the OWASP Core Rule Set are Apache-2.0 (see `THIRD_PARTY_NOTICES.txt`).

## Contact

Issues and ideas: [GitHub issues](https://github.com/BerziOnline/zoraxy-waf/issues).
