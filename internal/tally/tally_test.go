package tally

import (
	"fmt"
	"testing"
	"time"
)

var berlin, _ = time.LoadLocation("Europe/Berlin")

func at(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, berlin)
	if err != nil {
		panic(err)
	}
	return t
}

func TestPeriodSumsDaysAndMergesIPs(t *testing.T) {
	s := New(t.TempDir(), berlin)
	add := func(when, ip, country, host, cat, rule string) {
		s.Add(Attack{Time: at(when), IP: ip, Country: country, Host: host, Category: cat, RuleID: rule, RuleText: "msg " + rule})
	}
	add("2026-11-01 23:50", "1.1.1.1", "AE", "shop.example", "SQL injection", "942100")
	add("2026-11-02 00:10", "1.1.1.1", "AE", "blog.example", "Cross-site scripting (XSS)", "941100")
	add("2026-11-02 08:00", "2.2.2.2", "US", "shop.example", "SQL injection", "942100")
	add("2026-11-03 08:00", "3.3.3.3", "", "shop.example", "SQL injection", "942100") // outside the period
	p := s.Period(at("2026-11-01 00:00"), at("2026-11-03 00:00"), 5)
	if p.Attacks != 3 || p.DistinctIPs != 2 {
		t.Fatalf("attacks %d ips %d", p.Attacks, p.DistinctIPs)
	}
	if p.Hosts[0].Key != "shop.example" || p.Hosts[0].Count != 2 || p.Hosts[0].IPs != 2 {
		t.Fatalf("hosts %+v", p.Hosts)
	}
	if p.Rules[0].Key != "942100" || p.Rules[0].Label != "msg 942100" {
		t.Fatalf("rules %+v", p.Rules)
	}
	ip := p.IPs[0]
	if ip.IP != "1.1.1.1" || ip.Count != 2 || ip.Country != "AE" || len(ip.Hosts) != 2 || len(ip.Categories) != 2 || !ip.First.Equal(at("2026-11-01 23:50")) || !ip.Last.Equal(at("2026-11-02 00:10")) {
		t.Fatalf("ip %+v", ip)
	}
	if len(p.Countries) != 2 || p.Countries[0].Key != "AE" {
		t.Fatalf("countries %+v", p.Countries)
	}
	if !p.Since.Equal(at("2026-11-01 00:00")) {
		t.Fatalf("since %v", p.Since)
	}
}

func TestFullDimensionKeepsTheHeavyHitter(t *testing.T) {
	s := New(t.TempDir(), berlin)
	when := at("2026-11-02 10:00")
	for i := 0; i < 50; i++ {
		s.Add(Attack{Time: when, IP: "9.9.9.9", Host: "h", Category: "c"})
	}
	for i := 0; i < maxKeys*2; i++ {
		s.Add(Attack{Time: when, IP: fmt.Sprintf("10.0.%d.%d", i/250, i%250), Host: "h", Category: "c"})
	}
	p := s.Period(at("2026-11-02 00:00"), at("2026-11-03 00:00"), 3)
	if p.IPs[0].IP != "9.9.9.9" || p.IPs[0].Count != 50 {
		t.Fatalf("heavy hitter lost: %+v", p.IPs[0])
	}
	s.mu.Lock()
	n := len(s.days[s.dayKey(when)].IPs)
	s.mu.Unlock()
	if n != maxKeys {
		t.Fatalf("ip dimension holds %d keys, want %d", n, maxKeys)
	}
	if p.Hosts[0].IPs != maxIPs || !p.Hosts[0].IPsCapped || p.Hosts[0].Count != uint64(50+maxKeys*2) || len(p.Rules) != 0 {
		t.Fatalf("host row %+v", p.Hosts[0])
	}
}

func TestFlushReloadAndPrune(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, berlin)
	if !s.Fresh() {
		t.Fatal("new store must be fresh")
	}
	s.Add(Attack{Time: at("2026-09-01 10:00"), IP: "1.1.1.1", Host: "old", Category: "c"})
	s.Add(Attack{Time: at("2026-11-02 10:00"), IP: "1.1.1.1", Host: "h", Category: "c", Country: "DE"})
	s.Add(Attack{Time: at("2026-11-02 11:00"), IP: "2.2.2.2", Host: "h", Category: "c"})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	r := New(dir, berlin)
	if r.Fresh() {
		t.Fatal("reloaded store must not be fresh")
	}
	p := r.Period(at("2026-08-01 00:00"), at("2026-11-03 00:00"), 5)
	if p.Attacks != 2 || p.Hosts[0].Key != "h" || p.Hosts[0].IPs != 2 || p.Countries[0].Key != "DE" {
		t.Fatalf("reloaded %+v", p)
	}
}

func TestAttackWithoutIP(t *testing.T) {
	s := New(t.TempDir(), berlin)
	s.Add(Attack{Time: at("2026-11-02 10:00"), Host: "h", Category: "c"})
	p := s.Period(at("2026-11-02 00:00"), at("2026-11-03 00:00"), 5)
	if p.Attacks != 1 || p.DistinctIPs != 0 || p.Hosts[0].IPs != 0 || len(p.IPs) != 0 {
		t.Fatalf("%+v", p)
	}
}
