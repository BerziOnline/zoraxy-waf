package community

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/profiles"
)

func TestShieldReceiptBackfillAndCatalogueFingerprint(t *testing.T) {
	p := sample()
	wire, fp, _ := Preview(p)
	q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != string(wire) {
			t.Error("wire changed")
		}
		receipt(w, fp)
	})
	if err := q.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(p); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.SendOne(context.Background()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := q.StartShield(); err != nil {
		t.Fatal(err)
	}
	if err := q.Reconcile([]ShieldCandidate{{ID: "existing", Proposal: p}}); err != nil {
		t.Fatal(err)
	}
	e := shieldEntries(q)[0]
	if e.State != "sent" || e.LastSent != fp {
		t.Fatal("backfill lost receipt", e)
	}
	published := []profiles.Profile{{ID: p.Service, Version: p.ProfileVersion + 1, Exceptions: []profiles.Exception{{Rules: p.Rules, Method: p.Method, Path: p.Path, Argument: p.Argument, TargetClass: p.TargetClass, Protocol: p.Protocol}}}}
	if !catalogueContains(published, e) {
		t.Fatal("exact signed scope not recognised")
	}
	published[0].Exceptions[0].Path = "/different"
	if catalogueContains(published, e) {
		t.Fatal("similar scope accepted")
	}
}
func TestShieldFinalFailuresRetryAndOvernightRetryAfter(t *testing.T) {
	for _, code := range []int{400, 408, 429, 503, 500} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			clock := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
			calls := 0
			q, _, _ := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if code == 429 || code == 503 {
					w.Header().Set("Retry-After", "7200")
				}
				w.WriteHeader(code)
			})
			q.now = func() time.Time { return clock }
			if err := q.StartShield(); err != nil {
				t.Fatal(err)
			}
			if err := q.Reconcile([]ShieldCandidate{{ID: "one", Proposal: sample()}}); err != nil {
				t.Fatal(err)
			}
			clock = time.Unix(shieldEntries(q)[0].Next, 0).In(time.UTC)
			for attempt := 0; attempt < 8; attempt++ {
				if _, err := q.SendOne(context.Background()); err != nil {
					t.Fatal(err)
				}
				e := shieldEntries(q)[0]
				if code == 400 || code == 408 {
					if e.State != "failed" || e.Failure != "Refused by the receiving service: HTTP "+fmtCode(code) {
						t.Fatal("4xx not final", e)
					}
					break
				}
				if attempt < 7 {
					due := time.Unix(e.Next, 0).In(time.UTC)
					if due.Hour() < 2 || due.Hour() >= 4 {
						t.Fatal("retry outside window", due)
					}
					if (code == 429 || code == 503) && due.Before(clock.Add(2*time.Hour)) {
						t.Fatal("Retry-After shortened")
					}
					clock = due
				}
			}
			e := shieldEntries(q)[0]
			if e.State != "failed" {
				t.Fatal("retry budget not final", e, calls)
			}
			if code >= 429 && e.Failure != "Not sent after 8 tries" {
				t.Fatal(e.Failure)
			}
			if err := q.Choose("one", ShieldChoice{Retry: true}); err != nil {
				t.Fatal(err)
			}
			e = shieldEntries(q)[0]
			if e.Attempts != 0 || e.State != "pending" {
				t.Fatal("Try again did not reset")
			}
		})
	}
}
func fmtCode(code int) string {
	switch code {
	case 400:
		return "400"
	case 408:
		return "408"
	}
	return ""
}

func TestShieldFirstWindowAndDSTBounds(t *testing.T) {
	location, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, day := range []time.Time{time.Date(2026, 3, 28, 21, 0, 0, 0, location), time.Date(2026, 10, 24, 21, 0, 0, 0, location), time.Date(2026, 11, 18, 21, 0, 0, 0, location)} {
		start := firstShieldNight(day)
		if start.Before(day.Add(12 * time.Hour)) {
			t.Fatal("review grace shortened", start)
		}
		for i := 0; i < 100; i++ {
			at := shieldNight(start)
			if at.Before(start) || at.Hour() < 2 || at.Hour() >= 4 {
				t.Fatal("jitter bounds", at)
			}
		}
	}
}
