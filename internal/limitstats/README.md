# Inspection-limit observations

This package makes proposals only. It never applies policy, changes learning,
reads a request body, or persists data.

## Evidence and bounds

- New() starts a memory-only evidence window. Expose Snapshot.Since alongside
  observations and evictions; restart resets all three. A quiet/new instance
  has no evidence, not proof that no request exceeds a limit.
- Keys are canonical host + uppercase method + normalised raw path. Callers
  canonicalise the host before calling; invalid names are rejected, not
  truncated. Each host holds at most 200 keys, the instance at most 5000.
- Recency is successful Observe call order, independent of request timestamps.
  A full host evicts its least recently observed key first; if necessary the
  global least recently observed key is evicted. Evictions counts discarded
  keys. Lookup and Snapshot do not refresh recency. Snapshots sort keys.
- Retained host/method/path lengths: 253/32/2048 bytes; DNS label maximum 63.
  The complete path input including a discarded query is capped at 2048.
  Content class is a <=32-byte enum: unknown, json, form, urlencoded, multipart,
  xml, text, structured, upload, binary, octet-stream, mixed. Empty means
  unknown; observing different classes produces mixed. Other classes reject
  the sample. Counts clamp to 0..2147483647; uint64 counters saturate.

## Path semantics

ValidPath validates an exact raw path or a pattern with entire {id} segments.
Normalise removes the query, then replaces only numeric, UUID (8-4-4-4-12),
hex >=16, or base62 >=20 segments. It preserves slash repetition, trailing
slash, case and escape spelling. No decoding or path cleaning occurs.
Normalise is idempotent; existing {id} patterns are accepted for lookups.
Match accepts raw requests, where a literal {id} is not an ID.

Rejected: empty/relative/absolute/network paths; dot/dot-dot segments;
fragments; controls/whitespace/invalid UTF-8; malformed percent escapes;
backslashes; wildcard characters and braces other than an entire {id}
pattern. Percent-encoded bytes remain opaque (including encoded slashes,
digits or dot segments). Callers must supply the raw path, not URL.Path if
that API has already decoded it.

## Integration order

1. Lookup(host, method, rawPath) without changing the learned maximum.
2. Compare actual counted fields with the effective request-time limit.
   With >=20 samples and learned maximum <= limit/2, record an outlier
   before Observe; choose the corresponding URL/body learned maximum.
3. Observe the counted URL/body fields and bytes once per request.
4. Render Snapshot evidence. Proposal(n) computes ceil(1.5*n), rounds up to
   100, caps at 10000; nonpositive evidence returns 0, not a useful policy.
5. Applying a proposal belongs to a separately confirmed admin action.

For asynchronous alert delivery, see internal/alerts/outlier.go:
RecordFieldOutlier stages bounded metadata and signals OutlierReady; the
service-owned alert loop calls FlushFieldOutliers off the request goroutine.
No goroutine or timer is started by this package.
