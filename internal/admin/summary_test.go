package admin

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/tally"
)

func TestSummaryAndWidgetFromRealState(t *testing.T) {
	s, h := setup(t)
	now := time.Now()
	add := func(id, host, ip, action string, rule int) {
		ev := events.Event{ID: id, Time: now, Host: host, ClientIP: ip, Country: "DE", Method: "GET", Path: "/p", Engine: "coraza", Action: action,
			Matches: []engine.Match{{RuleID: 949110, Message: "anomaly"}, {RuleID: rule, Message: "rule " + id}}}
		s.Events().Add(ev)
		s.History().Record(action)
		s.Tally().Add(tally.Attack{Time: now, IP: ip, Country: "DE", Host: host, Category: ev.Category(), RuleID: strconv.Itoa(rule), RuleText: "rule " + id})
	}
	add("a", "shop.example", "10.0.0.1", events.ActionWouldBlock, 942100)
	add("b", "shop.example", "10.0.0.1", events.ActionWouldBlock, 942100)
	add("c", "blog.example", "10.0.0.2", events.ActionWouldBlock, 941100)
	s.Events().Add(events.Event{ID: "d", Time: now, Host: "blog.example", Action: events.ActionError})
	s.History().Record(events.ActionError)
	s.History().Record(events.ActionAllowed)

	w := call(h, "GET", "/ui/api/summary", "", "token", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var sum Summary
	if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Period != "7d" || sum.Ranking.Attacks != 3 || sum.History.Today.Attacks() != 3 || sum.History.Today.Allowed != 1 || sum.History.H24.Error != 1 {
		t.Fatalf("period/history: %s %+v %+v", sum.Period, sum.Ranking, sum.History.Today)
	}
	rk := sum.Ranking
	if len(rk.Categories) != 2 || rk.Categories[0].Key != "SQL injection" || rk.Categories[0].Count != 2 || rk.Categories[0].IPs != 1 || rk.Categories[1].Key != "Cross-site scripting (XSS)" {
		t.Fatalf("categories %+v", rk.Categories)
	}
	if rk.Hosts[0].Key != "shop.example" || rk.Hosts[0].Count != 2 || rk.IPs[0].IP != "10.0.0.1" || rk.IPs[0].Country != "DE" || rk.IPs[0].Hosts[0] != "shop.example" {
		t.Fatalf("top %+v %+v", rk.Hosts, rk.IPs)
	}
	if rk.Rules[0].Key != "942100" || !strings.HasPrefix(rk.Rules[0].Label, "rule ") || rk.Rules[0].Count != 2 {
		t.Fatalf("rules %+v", rk.Rules)
	}
	if w := call(h, "GET", "/ui/api/summary?period=today", "", "token", ""); !strings.Contains(w.Body.String(), `"period":"today"`) {
		t.Fatal("period parameter ignored", w.Body.String()[:200])
	}
	// Fresh install: only the mode line needs action, and it says where.
	if len(sum.Protection.Items) != 5 || notOK(sum.Protection) != "mode" {
		t.Fatalf("protection %+v", sum.Protection)
	}
	for _, it := range sum.Protection.Items {
		if it.ID == "mode" && (it.OK || it.Action == "" || it.Tab == "") {
			t.Fatalf("mode item must be actionable: %+v", it)
		}
		if it.OK && (it.Action != "" || it.Hint != "") {
			t.Fatalf("ok item must not ask for action: %+v", it)
		}
	}

	// Block mode, the only known host off, one expired exception: nothing is
	// inspected, so the mode item is no longer green.
	c := s.Current()
	c.Mode = config.ModeBlock
	c.Hosts["old.example"] = config.HostOverride{Mode: config.ModeOff}
	c.Exceptions = append(c.Exceptions, config.Exception{ID: "x", RuleID: 942100, Host: "shop.example", Path: "/p", Reason: "test", CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
	b, _ := json.Marshal(c)
	if w := call(h, "PUT", "/ui/api/config", string(b), "token", "token"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	sum = summarize(s, now, time.Local, "")
	if notOK(sum.Protection) != "mode,hosts,exceptions" || sum.Exceptions.Expired != 1 || len(sum.HostsOff) != 1 {
		t.Fatalf("protection after change: %+v %+v %+v", sum.Protection, sum.Exceptions, sum.HostsOff)
	}

	w = call(h, "GET", "/ui/api/widget", "", "token", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var wd Widget
	if err := json.Unmarshal(w.Body.Bytes(), &wd); err != nil {
		t.Fatal(err)
	}
	// Default Block, but the only inspected host is switched off: the card
	// says so instead of claiming protection.
	if wd.State != "off" || wd.Headline != "Inspection off" || len(wd.Metrics) != 4 || wd.Metrics[0].Value != "3" || len(wd.Spark) != 24 || wd.Bars[0].Label != "SQL injection" {
		t.Fatalf("widget %+v", wd)
	}
	if wd.Metrics[0].Note != "3 not blocked (learning or report only) · no 7-day reference yet" {
		t.Fatalf("a first-day install has no complete day to average: %q", wd.Metrics[0].Note)
	}
	if w := call(h, "GET", "/ui/api/widget", "", "", ""); w.Code != 403 {
		t.Fatal("widget must stay behind the Zoraxy proxy", w.Code)
	}
}

// notOK lists the ids of the status lines that need action, in order.
func notOK(p Protection) string {
	var ids []string
	for _, it := range p.Items {
		if !it.OK {
			ids = append(ids, it.ID)
		}
	}
	return strings.Join(ids, ",")
}

// Zoraxy routes without the WAF tag are listed neutrally (possibly on
// purpose), with a way to the host list; more than three are shortened.
func TestProtectionListsUncoveredRoutes(t *testing.T) {
	p := protection(config.Default(), service.Health{Engine: engine.Health{OK: true}}, events.Stats{}, Summary{Uncovered: []string{"a.example", "b.example", "c.example", "d.example"}}, nil, time.Now(), time.Local)
	for _, it := range p.Items {
		if it.ID == "coverage" {
			if it.OK || !it.Info || it.Tab != "hosts" || it.Label != "Not inspected (no WAF tag in Zoraxy): a.example, b.example, c.example, +1" {
				t.Fatalf("coverage line %+v", it)
			}
			return
		}
	}
	t.Fatalf("no coverage line in %+v", p.Items)
}

// What is coming: hosts that start blocking within a week, exceptions that
// expire, newer profile versions; each names the tab that handles it.
func TestProtectionShowsWhatIsComing(t *testing.T) {
	loc, _ := time.LoadLocation("Europe/Berlin")
	now := time.Date(2026, 11, 4, 20, 0, 0, 0, loc)
	rows := []service.HostStatus{
		{Host: "mm.example", Learning: &service.LearnState{State: "learning", Until: time.Date(2026, 11, 8, 8, 7, 0, 0, loc)}},
		{Host: "late.example", Learning: &service.LearnState{State: "learning", Until: now.AddDate(0, 0, 9)}},
		{Host: "past.example", Learning: &service.LearnState{State: "ready", Until: now.Add(-time.Hour)}}, // a past date is no "starts blocking"
		// Open findings hold a host in learning when the period ends (LearningTick
		// only graduates hosts without one), so it must not be announced as blocking.
		{Host: "auth.example", Learning: &service.LearnState{State: "learning", Open: 2, Until: time.Date(2026, 11, 6, 9, 12, 0, 0, loc)}},
		{Host: "chat.example", AppliedProfiles: []service.ProfileState{{Name: "Mattermost", UpdateAvailable: true}}},
	}
	p := protection(config.Default(), service.Health{Engine: engine.Health{OK: true}}, events.Stats{}, Summary{Exceptions: ExceptionStats{Active: 2, ExpiringSoon: 2, WarnDays: 7}}, rows, now, loc)
	got := map[string]ProtectionItem{}
	for _, it := range p.Items {
		got[it.ID] = it
	}
	if it := got["blockstart"]; it.Label != "Starts blocking within 7 days: mm.example 8 Nov 08:07" || it.Tab != "learning" || !it.Info {
		t.Fatalf("blockstart %+v", it)
	}
	if it := got["learnhold"]; it.Label != "Waiting for decisions before blocking: auth.example 6 Nov 09:12 (2 open)" || it.Tab != "learning" || !it.Info {
		t.Fatalf("learnhold %+v", it)
	}
	if it := got["exceptions"]; it.OK || it.Label != "2 exceptions expire within 7 days" || it.Tab != "exceptions" {
		t.Fatalf("exceptions %+v", it)
	}
	if it := got["profiles"]; it.Label != "Newer profile version: Mattermost on chat.example" || it.Tab != "hosts" {
		t.Fatalf("profiles %+v", it)
	}
}

// The status never claims more than the hosts do: switched on without an
// inspected host, or default Block with a host that only reports.
func TestStatusFollowsWhatTheHostsDo(t *testing.T) {
	ok := service.Health{Engine: engine.Health{OK: true}}
	block := config.Default()
	block.Mode = config.ModeBlock
	mode := func(p Protection) ProtectionItem {
		for _, it := range p.Items {
			if it.ID == "mode" {
				return it
			}
		}
		t.Fatal("no mode item")
		return ProtectionItem{}
	}
	none := Summary{Mode: config.ModeBlock}
	if it := mode(protection(block, ok, events.Stats{}, none, nil, time.Now(), time.Local)); it.OK || it.Label != "No host is inspected yet" {
		t.Fatalf("no host: %+v", it)
	}
	if w := widget(Summary{Mode: config.ModeBlock, Health: ok, Uncovered: []string{"a.example"}}); w.State == "ok" || w.Headline != "No host is inspected yet" || !strings.Contains(w.Sub, "1 route without WAF tag") {
		t.Fatalf("widget without host: %+v", w)
	}
	mixed := Summary{Mode: config.ModeBlock, Learning: service.LearningSummary{Hosts: 3, Blocking: 2, Report: 1}}
	if it := mode(protection(block, ok, events.Stats{}, mixed, nil, time.Now(), time.Local)); it.OK || it.Label != "2 of 3 hosts block" || it.Hint != "1 report only" {
		t.Fatalf("default block, one host report only: %+v", it)
	}
	mixed.Health = ok
	if w := widget(mixed); w.State == "ok" || w.Headline != "2 of 3 hosts block" {
		t.Fatalf("widget mixed: %+v", w)
	}
	learning := Summary{Mode: config.ModeBlock, Health: ok, Learning: service.LearningSummary{Hosts: 2, Learning: 2}}
	if w := widget(learning); w.State == "ok" || w.Headline != "Learning: nothing is blocked yet" {
		t.Fatalf("widget learning only: %+v", w)
	}
}

// Hosts switched off are not counted as hosts that fail to block.
func TestStatusCountsOnlyInspectedHosts(t *testing.T) {
	ok := service.Health{Engine: engine.Health{OK: true}}
	learn := config.Default()
	learn.Mode = config.ModeLearn
	mode := func(p Protection) ProtectionItem {
		for _, it := range p.Items {
			if it.ID == "mode" {
				return it
			}
		}
		return ProtectionItem{}
	}
	all := Summary{Mode: config.ModeLearn, Health: ok, Learning: service.LearningSummary{Hosts: 3, Blocking: 2, Off: 1}}
	if it := mode(protection(learn, ok, events.Stats{}, all, nil, time.Now(), time.Local)); !it.OK || it.Label != "All 2 hosts block" {
		t.Fatalf("all inspected hosts block: %+v", it)
	}
	if w := widget(all); w.State != "ok" || w.Headline != "Blocking attacks" {
		t.Fatalf("widget: %+v", w)
	}
	off := Summary{Mode: config.ModeLearn, Learning: service.LearningSummary{Hosts: 2, Off: 2}}
	if it := mode(protection(learn, ok, events.Stats{}, off, nil, time.Now(), time.Local)); it.OK || !strings.Contains(it.Label, "switched off") {
		t.Fatalf("every host off: %+v", it)
	}
}
