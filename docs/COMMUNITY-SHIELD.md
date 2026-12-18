# Community Shield

Community Shield shares the patterns of exceptions you allow – never your data – so that everyone running the same app is spared the same false alarms. A person reviews every pattern, and your plugin tests every update with real attacks before it shows it to you.

![Community Shield in the plugin](images/community-shield.png)

The same questions and answers are in the plugin, at the bottom of the Community Shield page.

## What it does

### What does Community Shield do?

When you allow a false alarm for a known app, such as Mattermost or Immich, Community Shield can share the exception pattern, not the request values. A person reviews it. Once a line is published, it can be offered as a profile update alongside the lines the plugin already ships for that app.

### What do I gain?

- Fewer false alarms for common apps, already checked by others.
- Hosts are ready to block sooner, because known app behaviour is already covered.
- You still decide: every update is shown with its exact changes and applied per host.

### Do I have to do anything?

No. Eligible patterns are shared at night, and updates appear in To do. You can check Your exception patterns, hide parts of a path or choose Don't share. A pattern already covered by the applied app profile stays local. A sent pattern is not sent again just because the profile version changes.

## How it works

### What happens, step by step?

1. You save an exception for an app.
2. If the pattern is eligible, it is sent at night, at least 12 hours after saving (up to 30 attempts per UTC day).
3. It lands in the maintainer's private intake. Nothing is public yet.
4. A person reproduces the false alarm with the real app and approves exactly this change.
5. The approved line is published in a signed catalogue.
6. Your plugin checks the catalogue twice a day, verifies the signature and runs its own attack test.
7. The update appears in To do. You review the changes and apply them per host.

### Why is it inactive on my installation?

Community Shield is a preview. It works only with a configured community service; release builds ship without one, so nothing is sent and no updates are fetched.

## Privacy

### What exactly is sent?

The app, its profile version, the method, the path, the field name and the rule numbers. Never sent: request bodies and field values, cookies, query strings, client IP addresses and your host names. IDs, tokens, e-mail addresses and numbers in paths and field names become `*`. Readable names, such as a team name in a path, are not recognised: check Your exception patterns before the night.

### Who can see what I share?

Pending patterns are held in a private intake repository. Approval makes the cleaned pattern available and leaves the private issue open. Rejection removes the pattern from intake and empties and closes the issue; it does not erase the provider’s edit history.

### Is my server's address stored?

The community service sees it like any website does. It keeps only a code that changes every day, to limit abuse. Request logging is off.

### Can I switch sharing off?

Yes, with the switch at the top. Protection and available updates stay exactly the same.

## Security

### An exception switches checks off. Couldn't someone sneak in a harmful one?

Several independent barriers stand in the way, and each one alone stops a harmful line:

- **You decide.** Nothing is applied on its own. Every update shows its exact changes, and you apply it per host.
- **A person checks every line.** It is approved only after the false alarm was reproduced with the real app. How often a pattern was reported counts for nothing, because reports can be faked.
- **Lines are narrow by design.** One app, one method, one path, one named field, rules of one attack class. A line cannot take a request or a field out of inspection and cannot change scoring, allowed methods or rule packages.
- **Your plugin tests every update with real attacks.** Before showing an update, it sends attacks through every field the update touches – together with all earlier lines for that field. If any attack class would no longer be blocked there, the update is refused, even when it is correctly signed. Small steps over several versions add up and are caught. Two app profiles may not share a field on one host when one of them comes from the community, so an attack cannot be split over two apps either.
- **A limit per field.** Across all versions, community lines may switch off at most 16 rules in one field.
- **Signed updates.** Your plugin pins the maintainer's root public key. It checks the root signature on the publisher list and the publisher signature on the catalogue. Taking over the community service is not enough to push one. Once the plugin sees a newer list, it refuses older lists and catalogues that carry them.

### What if a bad line gets through anyway?

It is withdrawn. A withdrawn line appears as a task on every host that still has it, with a button to remove it. Nothing is removed without you; removing a line only makes the check stricter.

### Doesn't a public list tell attackers which fields are unchecked?

No field becomes unchecked. A line switches off single rules of one attack class for one field of one app; all other attack classes keep checking it, and the plugin's attack test makes sure the class itself is still blocked there. A line is approved only for a field the app handles safely itself. The official rule exclusion packages of the OWASP Core Rule Set are public in the same way.

## For maintainers of a catalogue

- For routine review, run `catalogue-tool review.json` on your own device with the [review package](../community-broker/README.md#review-and-publish-a-batch) prepared by the broker operator. It asks for the key folder on first use and remembers it. For each proposal, choose `y` (approve), `n` (reject) or `l` (later); withdrawals ask for `y` or `n`. The dialog shows the proposed change, tested field totals (shipped and community lines) and test results. It builds and tests any new catalogue on your device. A final yes writes `review-signed.json` to return to the broker operator, who uploads it and verifies the catalogue readback.
- `catalogue-tool keygen -dir <folder>` creates the root key, the first publisher key and the signed list. Use `catalogue-tool publishers` to add or remove a publisher with the root key. `catalogue-tool approve` and `reject` are the [manual fallback for one intake issue](../community-broker/README.md#manual-fallback-for-one-intake-issue). They use a publisher key and do not sign a catalogue. Only the dialog signs a catalogue, and only if every entry passes the test.
- Approve a line only after reproducing the false alarm with the real app, for a field the app treats as data (no SQL, shell, file or template use). The number of reports is no evidence.
- A withdrawal records the line in the catalogue and removes it from the catalogue entry if it was present. Affected hosts see a removal task. If the line ships with the plugin, it stays in the bundled profile until a plugin release removes it. Several withdrawals in one run can repair entries that fail the attack test.
- Keep the root and publisher private keys on your own device and in an encrypted backup, not on the community service or on build and automation machines. The root key signs only the publisher list. Listed publisher keys sign catalogues and intake decisions. A catalogue never expires, so it does not need periodic re-signing. The contract between plugin, community service and catalogue is in [`community/CONTRACT.md`](../community/CONTRACT.md).
