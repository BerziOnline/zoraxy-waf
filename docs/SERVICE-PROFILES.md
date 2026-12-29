# Service profile packages

## Bundled CRS packages

These application exclusion packages are listed in the [CRS registry](https://github.com/coreruleset/plugin-registry). Each one is pinned to a full upstream commit (`internal/crsplugins/manifest.json`); where upstream fixed false positives after its last tag, the pin follows the upstream development branch and the version column names the date of that commit.

| Package | Registry origin | Bundled version | Host scoping |
| --- | --- | --- | --- |
| Nextcloud | Official | v1.8.1 + fixes up to 2026-12-06 | Entire plugin rule ID block gated before its first phase-1 rule |
| WordPress | Official | v1.2.0 + fixes up to 2026-11-23 | Same |
| Drupal | Official | v1.0.0 | Same |
| DokuWiki | Official | v1.0.0 + fixes up to 2026-10-28 | Same |
| cPanel | Official | v1.0.0 | Same |
| XenForo | Official | v1.0.0 + fixes up to 2026-09-14 (its rules say 1.0.1) | Same |
| phpBB | Official | v1.0.0 | Same |
| Plex Media Server | Third-party | v1.0.1 | Same |
| ViMbAdmin | Third-party | Untagged | Same; enables exclusions without the optional strict route/argument allowlist |

phpMyAdmin is not bundled because its `SecRuleUpdateTargetById` directives apply globally. Ghost's repository is private/unavailable. Roundcube, SOGo, iRedAdmin and Plausible do not grant an option to use the rules under a newer GPL version, so their GPLv2 terms do not allow embedding them in this AGPL-3.0 distribution.

The bundled packages are unmodified Apache-2.0 sources; their licenses are retained. The [manifest](../internal/crsplugins/manifest.json) records the source repositories and exact commits. The host gates run before the plugin config rules; these are followed by before rules, CRS and after rules. An escaped, anchored `SERVER_NAME` match gates the whole package per canonical hostname. Aliases need their own approval. TRACE and CONNECT remain blocked even if an upstream package allows them.

CRS packages can exclude more fields or methods than JSON profiles. Review their upstream rules before applying them. CrowdSec cannot execute these SecLang packages.

## Maintaining profiles

`tools/update-crs-plugins.sh --check` verifies all pinned upstream bytes. Without `--check` it restores those same commits, never upgrades releases. Review changes to pins, detection hints and exclusions together, and increment the profile version for changed behavior.

Applied JSON scopes remain materialised until explicitly updated. A newer version (bundled or from the verified community catalogue) is a task in To do; its review page shows what is new and what is removed, unchanged scopes folded. A community update for a bundled app is the bundled profile plus reviewed additions, never a replacement. Applied CRS package commits are also pinned. If a previously approved commit is no longer bundled, the profile is labelled **inactive** and ordinary CRS runs until the admin reviews the new commit; the review links its exact upstream diff. This restores detection rather than silently enabling new exclusions. Removing a profile keeps method changes.

The JSON security gate uses `internal/profiles/attackgate/attacks.json` (the same attack test the plugin runs on community catalogue entries), compares clean controls and real attacks at PL1 / threshold 5, and prints sibling-rule coverage per exception field. New attack-class blind spots require an explicit `accepted_blind_spot` reason. Detection needs three login-bearing observations per path: two distinct service paths, or one path plus a backend-port match. No header values, bodies or query values are stored for detection.
