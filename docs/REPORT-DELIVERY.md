# Report delivery acknowledgements

## Scope and compatibility

Scheduled reports and `POST /ui/api/report/send` use
`Notifier.ReportToTargets`. Configuration sink IDs and webhook payloads are
unchanged. `ReportTo` retains its legacy sink-ID return contract; it is not a
precise partial-recipient retry API. `Report` and manual test alerts now return
an error on partial receipt and use the same per-destination transport, but do
not create background retries. Automatic alerts use that transport through the
bounded outbox described below.

Each distinct parsed address within one e-mail sink is a delivery target. Each
webhook sink is one target. Report mail uses one SMTP transaction per target,
so a retry can send to B without repeating A. The MIME To header names only the
address of that transaction. Identical addresses in different configured sinks
remain independent deliveries, just as independent sinks were before.

A stable opaque target key hashes the configured sink ID, format and destination.
For mail, display names and list order are ignored; the parsed address, including
its case, is preserved. Receiver names, password/token changes and SMTP-server
changes do not resend already accepted targets. A different address or webhook
URL/format is a new target. A send uses one settings snapshot, including its SMTP
configuration; edits during that send take effect on the next call.

## Manual report API: integration contract (no UI changes in this patch)

Successful or partially successful sends return HTTP 200 with:

- `sent`: delivery targets accepted during this call, not sink groups.
- `total`: all delivery targets in the same settings snapshot.
- `receivers`: configured sink groups in that snapshot.
- `count_unit`: the explicit string `address_or_webhook`.
- `error`: nonempty for any partial failure; never discard it because some
  targets accepted the report.
- `stats`: existing notifier delivery statistics. Reports increment delivery
  counters per target, as do automatic alerts and manual test alerts. The legacy
  `ReportTo` API still counts per sink.

For a sink with A and B, A accepted and B refused with 450, the result is
`sent=1`, `total=2`, `receivers=1`, `count_unit=address_or_webhook` with a nonempty
error naming B and its SMTP refusal. All failed / no targets retains the prior
HTTP 502 plain-error contract. An explicitly repeated manual request sends a
new report to all current targets; manual sends do not consume scheduled-report
acknowledgements.

These counts are delivery destinations (addresses or webhooks), not receiver
groups. A nonempty `error` is a warning even when the counts match.

## Scheduled report state

`report-state.json` uses `delivery_version: 1` and `delivered`, mapping
`weekly/<opaque target key>` or `monthly/<opaque target key>` to the period start.
No plaintext addresses, webhook URLs, tokens or mail credentials are stored in
this journal. Each remote acceptance is recorded with a 0600 temporary file,
file fsync, atomic rename and directory fsync before the next target is sent.

If that write fails, later delivery stops. The acknowledgement remains in memory
and must be persisted successfully before another attempt. A successful save and
restart skips A and retries only B. The existing 30-minute retry schedule and its
one-day due window are unchanged. Both transient and permanent delivery failures
remain eligible within that bounded window, as in the previous scheduler.

Removed destinations are retained for the retry period: removing and re-adding
A does not repeat its accepted report. Receipts older than three calendar months
relative to a delivered report's period are pruned when saving acknowledgements.
The next reporting period is independent.

Legacy `weekly`, `monthly` and `sent` (sink-ID) receipts are migrated once to the
currently configured targets. Those old receipts cannot reveal which address
accepted an old partial delivery: they are honoured to avoid duplicate mail,
not reinterpreted as proof that a historically missed address received it. New
addresses added after migration are independent. The new file is not a downgrade
format for old plugin binaries; rolling back to a binary without target-aware
state can repeat the current period.

## Automatic alert outbox

`Remember(path)` now reads/writes a version-1 alert journal at the existing
alert-state path (not the scheduled-report journal). Each queued event contains
its original Alert payload, timestamp, opaque destination keys, retry deadline
and per-target `pending`, `unknown`, `accepted` or `cancelled` state. It stores
no SMTP settings, credentials, destination addresses or webhook URLs. The alert
payload itself may contain operational metadata (exception labels, hosts,
engine details): the file is private, not a generic log or a sanitized report.
Without `Remember`, the same mechanism is in-memory only.

- A accepted / B refused: persist A immediately, retry only B after the configured
  cooldown. Retry time and confirmations survive normal restarts. A pre-send
  intent is saved as `unknown`; a confirmed rejection restores `pending` unless
  an earlier attempt was already ambiguous. A final DATA reply lost on the wire
  remains visibly unknown in Stats, including after restart, and is retryable.
- The queue holds immutable messages, not a rebuilt current probe. Burst and
  coalesced inspection alerts can still produce new events at their normal
  cooldown; old retries do not overwrite their payload or structured fields.
  Engine transitions still bypass cooldown for new messages. A transition
  retires unresolved opposite-state engine messages (with a visible notice), so
  an old outage cannot arrive after recovery and a new outage is never hidden
  by a previous outage's retry. An unresolved same-state event after restart
  retains its original snapshot.
- Ordinary messages retry for at most 24 hours. An expiry warning retries only
  while that precise threshold is active in the current probe: entering the
  configured warning window, last day (when warning days > 1), and expired
  (through seven days after expiry) are distinct events. Moving to a new
  threshold, extending/deleting the exception or passing the expired window
  retires stale retries. Already-complete once-only records remain until their
  threshold ends; their hard retention limit is expiry plus seven days.
- Destinations are captured at enqueue time. Names/list order and transport
  credential changes retain identities; retries use the current transport.
  Removed/re-addressed targets are permanently cancelled for that queued event,
  even if later re-added. New destinations do not inherit historical alerts.
  Disabling alerts or their expiry/engine/burst class cancels corresponding
  pending work; re-enabling does not revive it. An in-flight network operation
  is cancelled on Apply, but remote acceptance racing cancellation is possible.
- Shutdown cancellation stops further sends and preserves pending work, unlike
  opt-out. No independent retry goroutine is created; the service's Tick drives
  everything. Tick calls are serialized, with at most 200 destination attempts
  and a 30-second network budget per tick. A success alone does not impose a
  cooldown on unattempted targets left over at a tick boundary; an actual failed
  or ambiguous attempt keeps the event's cooldown. A failed pre-send intent
  write restores the previous status/deadline in memory (no network attempt),
  while a crash with a durable intent remains conservatively unknown.
  Context cancellation cannot interrupt an operating-system filesystem stall.
- Maximum 256 entries including legacy receipts, 32 KiB per frozen Alert, 200
  destinations per event (validated configuration), and 16 MiB journal. Overflow
  rejects new events visibly rather than evicting receipts. A persisted generic
  notice records cancellation, expiry without confirmation or capacity loss;
  these notices do not imply delivery success. Completed ordinary records are
  pruned on the next tick. Counters count accepted/failed destinations, not sinks.
- Every intent and receipt uses a 0600 temporary file, fsync, atomic rename and
  directory fsync. A failed write stops further delivery, keeps acknowledgements
  in memory, and retries persistence before any more sends. Raw errors, paths,
  payloads, addresses and credentials never enter generic outbox log messages.
- Unreadable/unsupported/oversized alert state pauses automatic delivery visibly;
  it is not overwritten or treated as an empty success history. Operator repair
  and restart are required. A missing file is a fresh start. Old unversioned
  expiry receipts are honoured as legacy whole-event suppression, not invented
  proof about historically missed addresses; they are pruned when no longer live.

## Remaining limitations

- The legacy standalone `ReportTo` sink-ID API remains intentionally imprecise
  on partial receipt. It returns a partial error; callers needing selective
  retry must use `ReportToTargets`. Manual sends never silently enqueue retries.
- No SMTP implementation can atomically commit both a remote queue and this local
  journal. A crash after SMTP acceptance but before the local receipt commit, or
  a lost final DATA reply, remains ambiguous and can cause a duplicate. This patch
  does not claim exactly-once delivery across that failure window.
- Missing scheduled-report state is a fresh start, as is a valid legacy `{}`.
  Corrupt, truncated, null, unsupported-version, oversized (>16 MiB), non-regular
  or unreadable scheduled-report state fails closed. RunReports returns without
  sending or writing; it publishes a generic log and delivery-status warning.
  It never uses partially decoded receipts. Repair the state and restart; a
  normal send cannot clear this startup block. Valid legacy/global/sink receipts
  and version-1 target receipts still load and migrate. Symlinks, including
  dangling ones, are not treated as absent files. Deleting/restoring state or
  downgrading to an old binary may repeat mail; neither journal proves exactly
  once across a crash or lost acknowledgement.

## Regression gates

Run on a Linux test machine, with only loopback SMTP/HTTP fixtures:

    go test -race -p 1 -count=1 ./internal/alerts ./internal/admin
    go vet ./internal/alerts ./internal/admin ./internal/testutil/smtpfixture

New tests cover RCPT 450 then 250; accepted A exactly once and B after retry;
per-address persistence and decoded restart state; edited/removed/re-added
receivers; stable IDs through credential/name/order edits; new webhook URLs;
unchanged JSON/text webhook payloads and bearer handling; API counts and errors;
legacy state migration; unknown versions; disk failure before and after remote
acceptance; receipt-before-next-target ordering; cancellation and stale status.
