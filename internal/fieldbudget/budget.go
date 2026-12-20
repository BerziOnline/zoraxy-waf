// Package fieldbudget keeps the occurrence action and every delivery channel on
// the same bounded recommendation. Estimates are not deadline guarantees.
package fieldbudget

import (
	"fmt"
	"math"
	"strings"
)

type Cost struct {
	MSPerField float64 `json:"ms_per_field"`
	Samples    int     `json:"samples"`
	Source     string  `json:"source"`
}

func (c Cost) Valid() Cost {
	if c.MSPerField <= 0 || math.IsNaN(c.MSPerField) || math.IsInf(c.MSPerField, 0) {
		return Cost{MSPerField: 0.5, Source: "estimate"}
	}
	return c
}

type Evidence struct {
	Max       int  `json:"observed_max"`
	MaxCut    bool `json:"observed_max_incomplete"`
	Complete  int  `json:"observed_max_complete"`
	ByteLimit int  `json:"byte_limit"`
}

func (e *Evidence) Observe(n int, cut bool, bytes int, incomplete ...bool) {
	lower := cut || len(incomplete) > 0 && incomplete[0]
	if n > e.Max {
		e.Max = n
		e.MaxCut = lower
	} else if n == e.Max {
		e.MaxCut = e.MaxCut || lower
	}
	if !lower {
		e.Complete = max(e.Complete, n)
	}
	if cut && bytes > 0 && (e.ByteLimit == 0 || bytes < e.ByteLimit) {
		e.ByteLimit = bytes
	}
}

type Suggestion struct {
	Cost Cost `json:"cost"`
	Evidence
	Cap         int     `json:"cap"`
	N           int     `json:"n"`
	MS          float64 `json:"ms"`
	CostLine    string  `json:"cost_line"`
	Warning     string  `json:"warning,omitempty"`
	ByteWarning string  `json:"byte_warning,omitempty"`
	Help        string  `json:"help"`
}

func Suggest(c Cost, timeout, global, absolute int, e Evidence) Suggestion {
	c = c.Valid()
	raw := math.Floor(0.4*float64(timeout)/c.MSPerField/500) * 500
	cap := max(global, int(math.Min(float64(absolute), raw)))
	n := cap
	if e.Complete > 0 {
		n = min(cap, int(math.Ceil(1.3*float64(e.Complete)/500)*500))
	}
	n = max(global, n)
	s := Suggestion{Cost: c, Evidence: e, Cap: cap, N: n, MS: float64(n) * c.MSPerField}
	s.CostLine = "No time estimate from traffic on this device yet."
	cpu := "Any client can send that many fields to this path."
	if c.Source == "measured" {
		s.CostLine = fmt.Sprintf("≈ %.0f ms per request on this machine (%.3g ms per field, measured from your traffic)", s.MS, c.MSPerField)
		cpu = fmt.Sprintf("Each request on this path may use up to ≈ %.0f ms of CPU; any client can send that many fields to this path.", s.MS)
	}
	if e.Max > cap {
		count := fmt.Sprintf("%d fields ≈ %.1f s", e.Max, float64(e.Max)*c.MSPerField/1000)
		if e.MaxCut {
			count = fmt.Sprintf("at least %d fields, ≈ %.1f s or more", e.Max, float64(e.Max)*c.MSPerField/1000)
		}
		if c.Source != "measured" {
			count = fmt.Sprintf("%d fields", e.Max)
			if e.MaxCut {
				count = "at least " + count
			}
		}
		s.Warning = fmt.Sprintf("Some deliveries here have more fields than this machine should check per request (%s; safe budget %d fields). Ask the sender to split them into parts of at most %d fields.", count, cap, n)
	}
	if e.ByteLimit > 0 {
		s.ByteWarning = fmt.Sprintf("Only the first %g KiB of a request reach the WAF; the rest stays unchecked whatever the field limit.", float64(e.ByteLimit)/1024)
	}
	s.Help = fmt.Sprintf("A field is one URL parameter, form field or JSON value; headers, cookies and text length do not count. This budget checks all fields up to %d on this one path, within the captured body and deadline. %s URL and body each have this limit; using both, large values and load can cost more. This is not a time guarantee.", n, cpu)
	return s
}

// Covers reports whether the budget is known to cover every field seen here.
// A count from a body cut at the byte limit is only a lower bound, so it never
// supports an "all fields" claim.
func (s Suggestion) Covers() bool {
	return s.N >= s.Max && !s.MaxCut && s.ByteLimit == 0
}
func (s Suggestion) Label() string {
	if s.Covers() {
		return fmt.Sprintf("Check all fields here (up to %d)", s.N)
	}
	return fmt.Sprintf("Check up to %d fields here", s.N)
}
func (s Suggestion) Notice() string {
	text := fmt.Sprintf("To check fields here: WAF → Events → this request → '%s'", s.Label())
	if s.Cost.Source == "measured" {
		text += fmt.Sprintf(" (≈ %.0f ms).", s.MS)
	} else {
		text += ". " + s.CostLine
	}
	if s.Warning != "" {
		text += " " + s.Warning
	}
	if s.ByteWarning != "" {
		text += " " + s.ByteWarning
	}
	return text
}

// AlertNotice is the next step a limit notice offers for one request on this
// path: the budget that would check more fields (when it is above the limit
// in force), the safe-budget warning, and the byte note for a cut body. A
// program can be asked to split its deliveries; an app or a browser cannot,
// so its admin is pointed at the app itself.
func (s Suggestion) AlertNotice(limit int, cut, program bool) string {
	var parts []string
	if limit <= 0 || s.N > limit {
		t := fmt.Sprintf("To check more fields here, open the request in the WAF and choose '%s'", s.Label())
		if s.Cost.Source == "measured" {
			t += fmt.Sprintf(" (≈ %.0f ms).", s.MS)
		} else {
			t += ". " + s.CostLine
		}
		parts = append(parts, t)
	}
	switch {
	case s.Warning != "" && program:
		parts = append(parts, s.Warning)
	case s.Warning != "":
		first, _, _ := strings.Cut(s.Warning, " Ask the sender")
		parts = append(parts, first+" If the sender is an app of yours, check whether it can send less, for example by switching off the feature that sends it.")
	case len(parts) == 0:
		parts = append(parts, fmt.Sprintf("This machine should not check more than %d fields per request here, so the limit stays.", s.Cap))
	}
	if cut && s.ByteWarning != "" {
		parts = append(parts, s.ByteWarning)
	}
	return strings.Join(parts, " ")
}
