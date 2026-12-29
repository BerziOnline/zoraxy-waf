package alerts

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Links in alerts open the plugin page at a request, a filtered event list or
// a tab. The base is the address the admin opens the plugin page with
// (learned by the page itself, or set by hand); without one, alerts carry no
// links. Everything after the base is a hash the page reads on load, so the
// address never reaches Zoraxy's router or a proxy log.
type linker struct {
	base string
	loc  *time.Location
}

func (l linker) url(fragment string) string {
	if l.base == "" {
		return ""
	}
	return l.base + "#" + fragment
}

// eventURL opens one stored request with its details.
func (l linker) eventURL(id string) string {
	if !validEventID(id) {
		return ""
	}
	return l.url("open-event=" + id)
}

// eventsURL opens the event list filtered by the given values.
func (l linker) eventsURL(q url.Values) string {
	for k, v := range q {
		if len(v) == 0 || v[0] == "" {
			delete(q, k)
		}
	}
	return l.url("open-events?" + q.Encode())
}

// tabURL opens one tab of the plugin page.
func (l linker) tabURL(tab string) string { return l.url("open-tab=" + tab) }

// when shows a time or a time range in the WAF host's local time.
func (l linker) when(first, last time.Time) string {
	loc := l.loc
	if loc == nil {
		loc = time.UTC
	}
	const day, clock = "2006-01-02 ", "15:04:05"
	a := first.In(loc)
	if last.IsZero() || !last.After(first) {
		return a.Format(day + clock + " MST")
	}
	b := last.In(loc)
	if a.Format(day) == b.Format(day) && a.Format("MST") == b.Format("MST") {
		return a.Format(day+clock) + " to " + b.Format(clock+" MST")
	}
	return a.Format(day+clock+" MST") + " to " + b.Format(day+clock+" MST")
}

// link renders one Markdown link line, or nothing without a base.
func link(label, u string) string {
	if u == "" {
		return ""
	}
	return "[" + label + "](" + u + ")"
}

var eventIDPattern = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

func validEventID(id string) bool { return eventIDPattern.MatchString(id) }

// shortID: the first 8 characters of an event ID, as the event list shows it.
func shortID(id string) string { return id[:min(8, len(id))] }

// ValidLinkBase normalises the plugin page address used for links: an http
// or https URL without credentials, query or fragment, ending with "/". It is
// put into chat Markdown, so characters that end a Markdown link or start
// markup are refused rather than escaped.
func ValidLinkBase(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) > 512 || strings.ContainsAny(s, " ()<>[]\"'`\\") || strings.ContainsFunc(s, unicode.IsControl) {
		return "", errors.New("Enter the address without spaces, quotes or brackets")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return "", errors.New("Enter an http:// or https:// address")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(s, "#") || strings.Contains(s, "?") {
		return "", errors.New("Enter the address without user name, ? or #")
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		u.RawPath = ""
	}
	if out := u.String(); len(out) <= 512 {
		return out, nil
	}
	return "", errors.New("The address is too long")
}

// AppLabel is appLabel for the report. The result can hold text the client
// chose: show it as code.
func AppLabel(ua string) string { return appLabel(ua) }

// EventsURL opens the event list filtered by the given values; "" while the
// plugin page address is not known.
func (n *Notifier) EventsURL(q url.Values) string { return n.linker().eventsURL(q) }

// appLabel names the client program from its User-Agent in a few words, for
// the admin who has to decide whether the request is theirs. It is a hint,
// never a decision input: any client can send any User-Agent.
func appLabel(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return ""
	}
	osName := ""
	for _, o := range []struct{ token, name string }{
		{"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Android", "Android"}, {"Windows", "Windows"},
		{"Macintosh", "macOS"}, {"Mac OS X", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"},
	} {
		if strings.Contains(ua, o.token) {
			osName = o.name
			break
		}
	}
	with := func(name string) string {
		if osName == "" {
			return name
		}
		return name + " (" + osName + ")"
	}
	version := func(token string) string {
		i := strings.Index(ua, token+"/")
		if i < 0 {
			return ""
		}
		v := ua[i+len(token)+1:]
		if j := strings.IndexFunc(v, func(r rune) bool { return !(r == '.' || r >= '0' && r <= '9') }); j >= 0 {
			v = v[:j]
		}
		return strings.Trim(v, ".")
	}
	if strings.HasPrefix(ua, "Mozilla/") {
		switch {
		case strings.Contains(ua, "Mattermost/") && strings.Contains(ua, "Electron/"):
			return with(strings.TrimSpace("Mattermost Desktop " + version("Mattermost")))
		case strings.Contains(ua, "Electron/"):
			return with("Desktop app (Electron)")
		case strings.Contains(ua, "Edg/"):
			return with(strings.TrimSpace("Edge " + major(version("Edg"))))
		case strings.Contains(ua, "Firefox/"):
			return with(strings.TrimSpace("Firefox " + major(version("Firefox"))))
		case strings.Contains(ua, "Chrome/"):
			return with(strings.TrimSpace("Chrome " + major(version("Chrome"))))
		case strings.Contains(ua, "Safari/"):
			return with(strings.TrimSpace("Safari " + major(version("Version"))))
		}
		return with("Browser")
	}
	// Programs: the first product token ("curl/8.5.0", "Mattermost/2.23.0").
	first := strings.Fields(ua)[0]
	if r := []rune(first); len(r) > 60 {
		first = string(r[:60]) + "…"
	}
	return with(first)
}

func major(v string) string {
	if i := strings.IndexByte(v, '.'); i > 0 {
		return v[:i]
	}
	return v
}

// BrowserApp: the request came from a browser or a browser-based app, which
// the admin cannot ask to split its requests.
func BrowserApp(ua string) bool { return strings.HasPrefix(strings.TrimSpace(ua), "Mozilla/") }

// sizeText shows a byte count the way people read it.
func sizeText(n int) string {
	one := func(v float64) string { return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0") }
	switch {
	case n >= 1<<20:
		return one(float64(n)/(1<<20)) + " MiB"
	case n >= 1024:
		return one(float64(n)/1024) + " KiB"
	}
	return fmt.Sprintf("%d bytes", n)
}

// SetLinkBase installs the plugin page address for links (already validated;
// empty: alerts carry no links).
func (n *Notifier) SetLinkBase(base string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.linkBase = base
}

// SetInstance names this WAF in every alert (the host name; bounded and
// stripped of control and markup characters).
func (n *Notifier) SetInstance(name string) {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune("`*_[]()<>#|\\", r) {
			return -1
		}
		return r
	}, strings.TrimSpace(name))
	if r := []rune(name); len(r) > 64 {
		name = string(r[:64])
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.instance = name
}

func (n *Notifier) linker() linker {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.linkerLocked()
}

// linkerLocked: caller holds mu.
func (n *Notifier) linkerLocked() linker { return linker{base: n.linkBase, loc: n.loc} }

// withLink sets an alert's link if it has none yet.
func (n *Notifier) withLink(a Alert, u string) Alert {
	if a.Link == "" {
		a.Link = u
	}
	return a
}

// origin: "Zoraxy WAF (edge-1)", or the source alone without a name.
func (a Alert) origin() string {
	if a.Instance == "" {
		return a.Source
	}
	return a.Source + " (" + a.Instance + ")"
}

// withLinkLine: the message with its link as the last line, unless the
// message already shows that link (limit notices link each row).
func (a Alert) withLinkLine() string {
	if a.Link == "" || strings.Contains(a.Message, "("+a.Link+")") {
		return a.Message
	}
	label := "Open the WAF"
	switch {
	case strings.Contains(a.Link, "#open-event="):
		label = "Open this request in the WAF"
	case strings.Contains(a.Link, "#open-events?"):
		label = "Open these requests in the WAF"
	}
	text, end := strings.TrimRight(a.Message, "\n"), "\n"
	if strings.HasPrefix(text[strings.LastIndexByte(text, '\n')+1:], "- ") {
		end = "\n\n" // else Markdown makes the link part of the last list entry
	}
	return text + end + link(label, a.Link)
}

// pathPattern turns a normalised path ("/a/{id}/b") into the event list's
// path pattern ("/a/*/b").
func pathPattern(p string) string { return strings.ReplaceAll(p, "{id}", "*") }

// falseBlockURL lists the blocked requests of one false-block pattern.
func (l linker) falseBlockURL(b FalseBlock) string {
	if b.Scan != nil { // its newest request; the decision there is for the whole test
		return l.eventURL(b.Scan.Event)
	}
	q := url.Values{"host": {b.Host}, "method": {b.Method}, "path": {pathPattern(b.Path)}}
	if b.Rule > 0 {
		q.Set("rule_ids", fmt.Sprint(b.Rule))
	}
	q.Set("action", "blocked")
	return l.eventsURL(q)
}
