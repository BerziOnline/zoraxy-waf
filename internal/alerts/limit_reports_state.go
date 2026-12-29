package alerts

// Reject malformed aggregate state instead of allowing an invalid journal to
// panic the request path or create unbounded metadata after restart.
func validLimitState(l *limitReportState) bool {
	if l == nil {
		return true
	}
	if len(l.Keys) > maxLimitReportKeys || len(l.Other) > 3 || len(l.Singles) > LimitMessagesPerMinute || l.Recorded < l.Queued {
		return false
	}
	var pending uint64
	row := func(r *LimitRow) bool {
		if r == nil {
			return true
		}
		if len(r.Host) > 253 || len(r.Method) > 32 || len(r.Path) > 1024 || len(r.Reason) > 32 || len(r.Action) > 32 || len(r.Policy) > 64 || len(r.IPs) > maxLimitIPs ||
			len(r.EventID) > 64 || len(r.UserAgent) > 512 || len(r.ContentType) > 128 || len(r.App) > 256 || len(r.Link) > 4096 {
			return false
		}
		if len(r.Events) > maxLimitEvents {
			return false
		}
		for _, id := range r.Events {
			if !validEventID(id) {
				return false
			}
		}
		for ip := range r.IPs {
			if len(ip) > 45 {
				return false
			}
		}
		pending += r.Count
		return true
	}
	for key, b := range l.Keys {
		if len(key) > 1536 || b == nil || !row(b.First) || !row(&b.Rest) {
			return false
		}
	}
	for key, b := range l.Other {
		if key != "blocked" && key != "partial" && key != "learning" || b == nil || b.First != nil || !row(&b.Rest) {
			return false
		}
	}
	for i := range l.Singles {
		if !row(&l.Singles[i]) {
			return false
		}
	}
	return pending == l.Recorded-l.Queued
}
