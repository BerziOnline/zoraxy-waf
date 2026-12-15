# Inspection-limit policy

Fresh installations start off and require explicit activation. Existing JSON configurations retain their body size, body overflow action, old URL action and `reject_oversize` semantics. Loading does not reset a host's learning period or rewrite its findings.

## Defaults and compatibility

Fresh: `url_field_overflow=block`, `field_overflow=block_notify`, `structured_oversize=reject`, `upload_oversize=reject`. `max_body_kb` stays 64 so that a single worst-case value stays quick to inspect.

`legacy` oversize policies resolve through the existing `reject_oversize` setting. This compatibility state also preserves the old learning/scanner treatment. Switching a host to recommended changes exactly four action overrides; it changes neither mode, learning state, body capture size nor field count. Existing explicit paths and rule exceptions remain in force.

New-policy field/body would-block findings hold learning even without an authentication header. They are separate from ordinary attack findings: accepting rejection must not dismiss an independent attack. Approvals use the existing in-page confirmation dialog. No observation, suggestion or recommendation applies itself.

## Paths and limits

Path budgets are scoped to exact host + exact method + raw path. Whole `{id}` segments match numeric values, UUIDs, hex strings of at least 16 characters and base62 strings of at least 20 characters. No percent decoding or arbitrary wildcard is performed. Exact paths take precedence; equal-specificity overlaps are rejected. Prefix exceptions follow the existing expiry setting, normally a one-year review date, with advance warnings. A raised count alone does not expire.

Native limitation: Coraza 3.8.1 uses one compiled `SecArgumentsLimit` for both URL and body collections. It has no transaction-local setter. Different effective URL/body numeric caps are rejected, not silently merged or implemented using a second transaction. Set both numeric path values to the same approved count. Actions are independent. Existing exceptions for 200004 still lift both limit rules; 200005 lifts the body rule only.

The original request is never split, forwarded by this plugin or rewritten. Only the captured inspection prefix is bounded. Capture-size changes require a Zoraxy restart. The configured timeout is not a hard cancellation of running Coraza rules.

Fields are URL parameter values, form values and JSON scalar values (including duplicates). Headers/cookies are separate collections. Multipart text parts are not bounded by `SecArgumentsLimit`: the captured byte limit bounds their input. There is no separate cap on the number of parts.

## Evidence, alerts and estimates

Observations: at most 200 method/path keys per host and 5000 total. Least-recently-observed keys are evicted, first within a full host, then globally. The eviction counter and process start time are exposed. This is memory-only evidence: restarting clears samples and maxima. Captured/truncated input is not proof of the size or field count of the unseen tail.

Proposals round `ceil(max_observed * 1.5)` upward to the next 100, capped at 10000, and show samples, maximum and last seen. Applying one requires confirmation. Engine variants remain bounded by the existing eight-configuration and expanded-concurrency limits.

An outlier is compared with the previous observation, before the current request raises the maximum: at least 20 samples, learned maximum at most half the effective limit, and the new count over the limit. `Unusual field count` is a note on the limit report, not a second alert. The previous learned maximum is retained in that note.

## Limit-report delivery

Global visibility settings under `alerts`: `limit_block_delivery=first_then_summary` (or `every_block`), `limit_alert_window_minutes=15` (5/15/60), `limit_partial_alerts=true`, `learning_limit_alerts=true`. Loading an older config supplies these defaults without changing effective enforcement. There is no limit-block opt-out; disabling delivery or having no destination shows a warning in Alerts and Overview. Block counts continue accumulating while delivery is unavailable.

The next minute tick queues first occurrences by host + method + normalized path + reason, grouping simultaneous first occurrences in one bounded notice. Repeats go into the follow-up at the key's window end. Blocked, partial and learning outcomes have separate notices and severity. The key table holds 64 entries; excess paths retain exact request counts in three outcome buckets. Message trimming moves omitted detail counts into `other_paths`; `count` always equals retained row counts plus `other_paths`. Follow-ups retain first/last times and sample reasons. Fields/bytes and policy are samples from decision time, never recalculated from current configuration. Requests/events retain the existing full decision-time metadata.

`every_block` admits at most 200 individual envelopes per minute, bundling excess requests. Actual limit-report destination attempts (including retries and multiple recipients) are also capped at 200/minute across ticks. Reports use the existing durable per-address outbox, with the complete encoded Alert bounded to 32 KiB. Queue pressure retains aggregates rather than discarding counts. Unconfirmed limit reports do not expire after 24 hours and disabling delivery pauses rather than cancels their retries; removing/readdressing a destination keeps the existing explicit cancellation semantics. The outbox remains bounded; prolonged failures delay new first notices and follow-ups.

Known limits: distinct-IP tracking is exact up to 256 IPs per row, then explicitly a lower bound; other-path details do not retain per-key distinct-IP counts. Aggregates checkpoint on the minute tick and graceful shutdown, so an abrupt crash before checkpoint can lose the current in-memory interval. Resource exhaustion without a measured numeric value is explicitly labeled unavailable rather than misreported as a field budget.

The shared `What is a field?` disclosure opens on hover, keyboard focus and mobile tap; Escape closes it. It uses in-flow content and a non-submit button, not modal/form permissions. The equal URL/body maximum note remains at path budgets.

The time estimate comes from this machine's own traffic; until enough has been measured, the plugin says it has no estimate yet. Payload sizes, values, host speed and contention change cost. It warns, never changes settings.

Seven-day recommendations scan retained size-bounded events plus the in-memory ring. Counts and affected paths are incomplete historical evidence, never a complete replay. At most 200 affected paths are listed, with omissions counted. A quiet retained window cannot prove no impact.

Zoraxy also stops waiting for the body prefix when the client pauses while sending it, and marks that prefix as cut. Its size cut always ends on a whole KiB; an empty or uneven cut that is within the host limit (and whose announced Content-Length is too) is therefore a client pause, not a size violation: reason `body_wait`, the same rejecting policy, status 408 instead of 413, and no learning finding or budget evidence for the address. A single client pause sends no notice (usually a bad connection; the request stays blocked); the report lists pauses with hosts and clients. Only when 5 or more different clients pause on one host within 5 minutes does one warning go out ("Many clients stopped sending mid-request", possibly a slow-request attack), at most once per alert cooldown. With `every_block`, every pause is reported like any other block.

Incomplete body capture is a lower bound, not proof that a higher byte budget now fits the complete request. Such a learning finding stays open until an explicit decision; increasing a byte budget alone resolves only complete observed sizes. Simultaneous field and byte gaps have separate holds. Ambiguous Content-Type headers and truncated multipart are treated conservatively as uploads for the new policy. Legacy compatibility remains unchanged.
