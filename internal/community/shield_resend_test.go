package community

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

func resendCandidate() ShieldCandidate {
	p := sample()
	p.ProfileVersion = 5
	return ShieldCandidate{ID: "one", Revision: "r1", Proposal: p, Services: []string{p.Service}}
}

func reconcileResend(t *testing.T, q *Queue, candidate ShieldCandidate) {
	t.Helper()
	if err := q.Reconcile([]ShieldCandidate{candidate}); err != nil {
		t.Fatal(err)
	}
}

func assertResendSent(t *testing.T, q *Queue, original QueueEntry) {
	t.Helper()
	notice, entries := q.ShieldStatus()
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0]
	if notice || e.DisplayState != "Sent" || e.State != "sent" || e.Next != 0 || e.Schedule != "" {
		t.Errorf("want unscheduled Sent entry without notice; got state=%s display=%q next=%d schedule=%q notice=%v", e.State, e.DisplayState, e.Next, e.Schedule, notice)
	}
	if !reflect.DeepEqual(e.Proposal, original.Proposal) || e.LastSent != original.Fingerprint || e.Fingerprint != original.Fingerprint || e.Body != original.Body {
		t.Errorf("sent bytes changed: got version=%d fingerprint=%s last_sent=%s, want version=%d fingerprint=%s", e.Proposal.ProfileVersion, e.Fingerprint, e.LastSent, original.Proposal.ProfileVersion, original.Fingerprint)
	}
	if stored := q.shield.state.Entries[0]; stored.State != "sent" || stored.LastSent != original.Fingerprint || stored.Next != 0 {
		t.Errorf("ledger must store sent with the original fingerprint and no next attempt: state=%s last_sent=%q next=%d", stored.State, stored.LastSent, stored.Next)
	}
}

func TestShieldProfileVersionKeepsSentProposal(t *testing.T) {
	for _, proof := range []string{"last-sent", "receipt-only"} {
		t.Run(proof, func(t *testing.T) {
			q := reviewQueue(t)
			candidate := resendCandidate()
			reconcileResend(t, q, candidate)
			e := &q.shield.state.Entries[0]
			original := *e
			if proof == "last-sent" {
				e.State, e.LastSent = "sent", e.Fingerprint
			} else {
				q.shield.state.Receipts[e.Fingerprint] = q.now().Unix()
			}
			candidate.Proposal.ProfileVersion = 14
			candidate.Services = []string{"immich", "mattermost"}
			reconcileResend(t, q, candidate)
			assertResendSent(t, q, original)
			if !slices.Equal(shieldEntries(q)[0].Services, candidate.Services) {
				t.Error("available services were not refreshed")
			}
		})
	}
}

func TestShieldProfileVersionRequeuesChangedOrUnsentProposal(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		change      func(*ShieldCandidate)
	}{
		{"path", "sent", func(c *ShieldCandidate) { c.Proposal.Path = "/api/v4/edited" }},
		{"rule", "sent", func(c *ShieldCandidate) { c.Proposal.Rules = []int{942151} }},
		{"app", "sent", func(c *ShieldCandidate) { c.Proposal.Service = "immich" }},
		{"field", "sent", func(c *ShieldCandidate) { c.Proposal.Argument = "json.title" }},
		{"protocol", "sent", func(c *ShieldCandidate) { c.Proposal.Protocol = "body-form" }},
		{"revision", "sent", func(c *ShieldCandidate) { c.Revision = "r2" }},
		{"pending", "pending", nil},
		{"waiting", "pending", nil},
		{"failed", "failed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := reviewQueue(t)
			candidate := resendCandidate()
			if tc.name == "protocol" {
				// With GET and rule 920420, both the legacy whole-request scope and
				// the explicit body-form scope are valid; only Protocol differs.
				p := &candidate.Proposal
				p.Method, p.Argument, p.TargetClass, p.Rules = "GET", "", "protocol", []int{920420}
			}
			reconcileResend(t, q, candidate)
			e := &q.shield.state.Entries[0]
			e.State = tc.state
			oldFP := e.Fingerprint
			if tc.state == "sent" {
				e.LastSent = oldFP
			}
			if tc.name == "waiting" || tc.name == "failed" {
				e.Attempts = 1
			}
			if tc.state == "failed" {
				e.Failure = "Refused by the receiving service"
			}
			candidate.Proposal.ProfileVersion = 14
			if tc.change != nil {
				tc.change(&candidate)
			}
			wire, fp, err := Preview(candidate.Proposal)
			if err != nil || fp == oldFP {
				t.Fatalf("fixture must produce new wire bytes: %v", err)
			}
			reconcileResend(t, q, candidate)
			got := shieldEntries(q)[0]
			if got.State != "pending" || got.Fingerprint != fp || got.Body != string(wire) || got.Proposal.ProfileVersion != 14 || got.Revision != candidate.Revision || got.Next == 0 || got.Attempts != 0 || got.Failure != "" {
				t.Fatalf("want newly scheduled v14 proposal: %+v", got)
			}
		})
	}
}

func TestShieldProfileVersionDoesNotIgnoreMediaType(t *testing.T) {
	original := resendCandidate().Proposal
	updated := original
	updated.ProfileVersion = 14
	if !onlyProfileVersionChanged(original, updated) {
		t.Fatal("fixture must qualify before changing the media type")
	}
	// Non-empty media types are rejected on the wire, so exercise the
	// comparison directly rather than allowing a bad proposal into the ledger.
	updated.MediaType = "application/json"
	if onlyProfileVersionChanged(original, updated) {
		t.Fatal("a media type change is not a profile version-only change")
	}
}

func TestShieldProfileVersionKeepsLocalReason(t *testing.T) {
	q := reviewQueue(t)
	candidate := resendCandidate()
	reconcileResend(t, q, candidate)
	e := &q.shield.state.Entries[0]
	e.State, e.LastSent = "sent", e.Fingerprint
	candidate.Proposal.ProfileVersion = 14
	candidate.Reason = "Already in the app profile"
	reconcileResend(t, q, candidate)
	got := shieldEntries(q)[0]
	if got.State != "local" || got.DisplayState != "Stays local" || got.Reason != candidate.Reason || got.Fingerprint != "" || got.Body != "" {
		t.Fatalf("applied profile must take precedence over a prior receipt: %+v", got)
	}
}

func TestShieldProfileVersionDoesNotResendAfterRestart(t *testing.T) {
	for _, format := range []string{"current", "legacy", "crash-after-spool-write", "crash-after-spool-write-same-version"} {
		t.Run(format, func(t *testing.T) {
			// Both crash cases stop after the spool write and before the ledger write.
			crash := format == "crash-after-spool-write" || format == "crash-after-spool-write-same-version"
			candidate := resendCandidate()
			wire, fp, err := Preview(candidate.Proposal)
			if err != nil {
				t.Fatal(err)
			}
			var writes atomic.Int32
			q, server, path := queueTest(t, func(w http.ResponseWriter, r *http.Request) {
				writes.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || string(body) != string(wire) {
					t.Errorf("intake got %s body %s, want original POST body %s (%v)", r.Method, body, wire, err)
				}
				receipt(w, fp)
			})
			clock := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
			q.now = func() time.Time { return clock }
			if err := q.StartShield(); err != nil {
				t.Fatal(err)
			}
			reconcileResend(t, q, candidate)
			original := shieldEntries(q)[0]
			ledgerPath := filepath.Join(filepath.Dir(path), "shield-state.json")
			var pendingLedger []byte
			if crash {
				q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
					want := 5
					if format == "crash-after-spool-write" {
						// While v5 is in flight, Reconcile persists the unconfirmed v14 entry.
						updated := candidate
						updated.Proposal.ProfileVersion = 14
						reconcileResend(t, q, updated)
						want = 14
					}
					pending := q.shield.state.Entries[0]
					if pending.State != "pending" || pending.Proposal.ProfileVersion != want || pending.LastSent != "" || len(q.shield.state.Receipts) != 0 {
						t.Fatalf("expected the unconfirmed v%d ledger entry: %+v", want, pending)
					}
					var err error
					pendingLedger, err = os.ReadFile(ledgerPath)
					if err != nil {
						t.Fatal(err)
					}
					return server.Client().Transport.RoundTrip(r)
				})
			}
			clock = time.Unix(original.Next, 0).UTC()
			if ok, err := q.SendOne(context.Background()); !ok || err != nil || writes.Load() != 1 {
				t.Fatalf("initial send: ok=%v err=%v writes=%d", ok, err, writes.Load())
			}
			if format == "legacy" {
				// An empty spool ensures the proof comes from the ledger itself.
				q.state.Entries = []QueueEntry{}
				if err := q.persist(); err != nil {
					t.Fatal(err)
				}
			}
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
			if format == "legacy" {
				// Older v1 ledger using only the original fields and LastSent proof.
				// No Services/choice/display metadata or version-independent key.
				legacy, err := canonical(map[string]any{
					"schema": "waf-community-shield/v1", "endpoint": q.endpoint, "enabled": true, "initialized": true,
					"notice_dismissed": false, "not_before": clock.Unix(), "night_start": clock.Unix(),
					"utc_day": "", "day_attempts": 0, "last_attempt": 0, "pause_until": 0, "receipts": map[string]int64{},
					"entries": []map[string]any{{"exception_id": original.ExceptionID, "exception_revision": original.Revision,
						"body": original.Body, "last_sent": fp, "fingerprint": fp, "proposal": original.Proposal,
						"state": "sent", "attempts": 1, "created": original.Created, "next": clock.Unix()}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(ledgerPath, legacy, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if crash {
				// Simulate losing the second write; leave the real confirmed spool intact.
				if err := os.WriteFile(ledgerPath, pendingLedger, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			next, err := OpenQueue(path, q.endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			next.now = q.now
			next.client.Transport = server.Client().Transport
			if crash {
				spool := next.Entries()
				if len(spool) != 1 || spool[0].State != "sent" || spool[0].Fingerprint != fp || spool[0].ExceptionID != original.ExceptionID || spool[0].Revision != original.Revision {
					t.Fatalf("expected the confirmed v5 spool on disk: %+v", spool)
				}
			}
			if err := next.StartShield(); err != nil {
				t.Fatal(err)
			}
			if crash {
				// Sent right after the restart, not only after the next Reconcile.
				assertResendSent(t, next, original)
			}
			candidate.Proposal.ProfileVersion = 14
			reconcileResend(t, next, candidate)
			assertResendSent(t, next, original)
			// Advance through the next eligible send slot, not just the grace period.
			clock = time.Unix(next.schedule(firstShieldNight(clock)), 0).UTC()
			if ok, err := next.SendOne(context.Background()); ok || err != nil || writes.Load() != 1 {
				t.Fatalf("restart must not write again: ok=%v err=%v writes=%d", ok, err, writes.Load())
			}
		})
	}
}

func TestShieldProfileVersionAcceptsLateReceiptForExactSentBytes(t *testing.T) {
	for _, edit := range []string{"version-only", "changed-revision", "changed-path"} {
		t.Run(edit, func(t *testing.T) {
			q := reviewQueue(t)
			candidate := resendCandidate()
			reconcileResend(t, q, candidate)
			original := shieldEntries(q)[0]
			clock := time.Unix(original.Next, 0).UTC()
			q.now = func() time.Time { return clock }
			candidate.Proposal.ProfileVersion = 14
			switch edit {
			case "changed-revision":
				candidate.Revision = "r2"
			case "changed-path":
				candidate.Proposal.Path = "/api/v4/edited"
			}
			var updatedFP string
			q.client.Transport = clientTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != original.Body {
					t.Fatalf("first send did not use v5 wire bytes: %s (%v)", body, err)
				}
				// SendOne released its lock; the profile changes before intake returns.
				reconcileResend(t, q, candidate)
				changed := shieldEntries(q)[0]
				updatedFP = changed.Fingerprint
				if changed.State != "pending" || changed.Proposal.ProfileVersion != 14 || updatedFP == original.Fingerprint {
					t.Fatalf("without a receipt the candidate must adopt v14: %+v", changed)
				}
				return &http.Response{StatusCode: 202, Header: http.Header{}, Body: jsonBody(map[string]string{
					"schema": "waf-profile-receipt/v1", "fingerprint": original.Fingerprint,
				})}, nil
			})
			if ok, err := q.SendOne(context.Background()); !ok || err != nil {
				t.Fatalf("late receipt: ok=%v err=%v", ok, err)
			}
			if q.shield.state.Receipts[original.Fingerprint] == 0 || q.shield.state.Receipts[updatedFP] != 0 {
				t.Fatal("receipt must be bound to the exact bytes accepted by intake")
			}
			// Check finishShield's result before any Reconcile can repair it.
			if edit == "version-only" {
				assertResendSent(t, q, original)
			} else if got := q.shield.state.Entries[0]; got.State != "pending" || got.Fingerprint != updatedFP {
				t.Fatalf("late receipt consumed a genuinely edited proposal: %+v", got)
			}
		})
	}
}

func TestShieldProfileVersionShowsSentAndInCatalogue(t *testing.T) {
	q := reviewQueue(t)
	candidate := resendCandidate()
	reconcileResend(t, q, candidate)
	e := &q.shield.state.Entries[0]
	e.State, e.LastSent = "sent", e.Fingerprint
	published := candidate.Proposal.runtimeProfile()
	candidate.Proposal.ProfileVersion = 14
	published.Version = 15
	reconcileResend(t, q, candidate)
	client := &Client{q: q}
	if got := client.Status().Entries[0].DisplayState; got != "Sent" {
		t.Errorf("before publication: got %q, want Sent", got)
	}
	// Supply a detached cache payload, as Status receives after verification.
	client.status.CatalogueReady = true
	var err error
	client.payload, err = json.Marshal(Catalogue{Profiles: []profiles.Profile{published}})
	if err != nil {
		t.Fatal(err)
	}
	if got := client.Status().Entries[0].DisplayState; got != "In catalogue" {
		t.Errorf("after publication of the exact scope: got %q, want In catalogue", got)
	}
}
