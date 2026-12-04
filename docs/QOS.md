# Automatic inspection capacity

Short requests and large requests wait in separate queues. A photo's file content is not charged as text; a multipart part with an empty filename is text, just as it is in the inspection engine. Requests are short only within 64 fields and 4 KiB of inspected text, with a recognised inexpensive body format. All header names and values also have a separate ceiling: 16 KiB and 64 header lines. Normal browser headers do not consume the smaller text allowance (cookies still do).

A client gets one queue position based on its effective IP address, not extra positions by changing its claimed address. Requests from each client keep their order, and clients take turns. Requests without an identity also take turns but cannot be punished as a dominating client. IPv4-mapped addresses share the IPv4 identity; IPv6 addresses share their /64.

A refusal for one client's excess requires that client to dominate by both its effective and claimed address, when a claim exists. On a blocking host this gives 429; report/learning hosts record it without blocking. General capacity exhaustion still follows the host's failure policy.

Capacity adjusts automatically to available CPUs, max_concurrent and the field-work safety budget. There are no QoS settings or companion files. Saving a configuration does not reset admission counters or running work. Existing work drains when limits shrink.

Before starting, the plugin checks whether even an optimistic estimate fits before the deadline. It uses recent lower-quartile times separately for short/large work and route shapes. A route needs five recent observations; observations expire after 30 seconds. Running work may finish now: it is not charged a fresh full duration in the waiting estimate. Errors, cancellations and results after Zoraxy's deadline do not train the estimate. This cannot preempt a synchronous engine phase or promise that every check finishes on time.

Timing begins before decoding. Tests can inject one elapsed clock consistently through admission and inspection, without changing production deadlines. Requests that never started, finished too late, or were passed on by Zoraxy are recorded separately. The overview's Checked counter requires a completed, timely check without known missing/truncated input or field-limit coverage; merely starting is not counted as checked. The older inspected counter remains available as a started-check diagnostic.

The overview shows one capacity line, a short explanation and a table for short/large requests. The wait and check-time rows describe the 95th percentile in plain words. Missing values are zero. Detailed event writes and percentile sorting happen outside the inspection-metrics lock; stats collection does not hold the service lock while reading QoS.
