package service

import (
	"net/netip"
	"sort"
	"strings"

	"zoraxy-waf-plugin/internal/wire"
)

// effectiveClientIP preserves the core's proxy-trust decision. Only when the
// core chose a client other than the transport peer do we use XFF's last valid
// entry: the address appended by that trusted proxy, not the client's claim.
// A trusted proxy that supplies only X-Real-IP retains the core's answer.
func effectiveClientIP(p wire.InspectPayload) string {
	parse := func(s string) netip.Addr {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			s = s[1 : len(s)-1]
		} else if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
			ap, err := netip.ParseAddrPort(s)
			if err != nil {
				return netip.Addr{}
			}
			return ap.Addr().Unmap().WithZone("")
		}
		ip, _ := netip.ParseAddr(s)
		// Zones are interface-local and never identify a client; drop them so
		// one address cannot appear as several clients.
		return ip.Unmap().WithZone("")
	}
	peer := parse(p.RemoteAddr)
	if p.ClientIP == "" {
		if !peer.IsValid() {
			return ""
		}
		return peer.String()
	}
	client := parse(p.ClientIP)
	if client.IsValid() && client == peer {
		// Reuse an already canonical core value on the ordinary direct path;
		// formatting it into a fresh string would spend an allocation per request.
		var buf [64]byte
		if string(client.AppendTo(buf[:0])) == p.ClientIP {
			return p.ClientIP
		}
		return client.String()
	}
	keys := []string{}
	for k := range p.Header {
		if strings.EqualFold(k, "X-Forwarded-For") {
			keys = append(keys, k)
		}
	}
	// net/http folds repeated headers into one canonical key's ordered slice.
	// The wire map cannot represent order between differently cased keys;
	// sort those non-core inputs rather than depend on Go's map iteration.
	sort.Strings(keys)
	for k := len(keys) - 1; k >= 0; k-- {
		values := p.Header[keys[k]]
		for i := len(values) - 1; i >= 0; i-- {
			entries := strings.Split(values[i], ",")
			for j := len(entries) - 1; j >= 0; j-- {
				if ip := parse(entries[j]); ip.IsValid() {
					return ip.String()
				}
			}
		}
	}
	if client.IsValid() {
		return client.String()
	}
	return p.ClientIP // preserve the core's fallback, even if malformed
}
