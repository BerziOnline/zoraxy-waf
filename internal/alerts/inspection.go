package alerts

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// InspectionLimit contains only bounded operational metadata, never a URI,
// field name, parser error text, or any payload value.
type InspectionLimit struct {
	Host   string `json:"host"`
	Limit  int    `json:"limit"`
	Mode   string `json:"mode"`
	Action string `json:"action"`
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

type inspectionKey struct {
	host                 string
	limit                int
	mode, action, reason string
}

const maxInspectionKeys = 64

// RecordInspectionLimit coalesces on the request path, without I/O. One global
// cooldown prevents a flood of distinct attacker-chosen hosts bypassing limits.
func (n *Notifier) RecordInspectionLimit(host string, limit int, mode, action, reason string) {
	switch reason {
	case "fields", "body", "time", "capacity", "json_memory", "json_depth":
	default:
		return
	}
	switch mode {
	case "block_notify", "prefix_notify":
	default:
		return
	}
	switch action {
	case "blocked", "would_block", "allowed_partial", "fail_open", "fail_closed":
	default:
		return
	}
	if limit < 1 || limit > 10000 {
		return
	}
	if len(host) > 253 || host == "" {
		host = "unknown"
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_*:/", r)) {
			host = "unknown"
			break
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.settings.Enabled {
		return
	}
	if n.inspection == nil {
		n.inspection = map[inspectionKey]uint64{}
	}
	k := inspectionKey{host, limit, mode, action, reason}
	if _, ok := n.inspection[k]; !ok && len(n.inspection) >= maxInspectionKeys {
		n.inspectionDropped++
		return
	}
	n.inspection[k]++
}

// inspectionAlert runs under n.mu, and drains only after the cooldown. Thus a
// short one-off burst inside a cooldown is reported on a later tick, not lost.
func (n *Notifier) inspectionAlert(now time.Time) []Alert {
	if len(n.inspection) == 0 {
		return nil
	}
	if last, ok := n.lastSent["inspection-limits"]; ok && now.Sub(last) < time.Duration(n.settings.CooldownMin)*time.Minute {
		return nil
	}
	limits := make([]InspectionLimit, 0, len(n.inspection))
	for k, count := range n.inspection {
		limits = append(limits, InspectionLimit{k.host, k.limit, k.mode, k.action, k.reason, count})
	}
	sort.Slice(limits, func(i, j int) bool {
		a, b := limits[i], limits[j]
		return fmt.Sprint(a.Host, a.Limit, a.Mode, a.Action, a.Reason) < fmt.Sprint(b.Host, b.Limit, b.Mode, b.Action, b.Reason)
	})
	dropped := n.inspectionDropped
	var a Alert
	for {
		a = inspectionNotice(limits, dropped)
		a.Link = n.linkerLocked().tabURL("events")
		if hosts := uniqueHosts(limits); len(hosts) == 1 && hosts[0] != "unknown" {
			a.Link = n.linkerLocked().eventsURL(url.Values{"host": {hosts[0]}})
		}
		// Include the exact envelope that the durable outbox will store.
		// A limit summary must not itself disappear at the payload limit.
		a.Version, a.Time, a.Source = 1, now.UTC(), n.source
		encoded, err := json.Marshal(a)
		if err != nil || len(encoded) <= maxAlertBytes || len(limits) == 1 {
			break
		}
		dropped += limits[len(limits)-1].Count
		limits = limits[:len(limits)-1]
	}
	clear(n.inspection)
	n.inspectionDropped = 0
	return []Alert{a}
}

func inspectionNotice(limits []InspectionLimit, dropped uint64) Alert {
	var text strings.Builder
	for _, v := range limits {
		fmt.Fprintf(&text, "%s: limit %d, %s, %s (%s): %d requests.\n", Code(v.Host), v.Limit, v.Mode, v.Action, v.Reason, v.Count)
	}
	if dropped > 0 {
		fmt.Fprintf(&text, "%d additional requests coalesced without host details (bounded alert capacity).\n", dropped)
	}
	first := limits[0]
	return Alert{Key: "inspection-limits", Severity: "warning", Title: "Inspection limit reached", Message: text.String(), InspectionLimits: limits,
		Fields: map[string]string{"host": first.Host, "limit": fmt.Sprint(first.Limit), "action": first.Action, "coalesced_without_details": fmt.Sprint(dropped)}}
}

func uniqueHosts(limits []InspectionLimit) []string {
	var out []string
	for _, l := range limits {
		if !slices.Contains(out, l.Host) {
			out = append(out, l.Host)
		}
	}
	return out
}
