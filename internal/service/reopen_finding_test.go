package service

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
)

func TestReopenAfterGraduationReportsBlocking(t *testing.T) {
	const host = "app.example"
	s, clock := learningService(t, 1)
	callInspect(t, s, patch(host, "/notes", withLogin()))
	clock.Add(25 * time.Hour)
	key := status(t, s, host).Findings[0].Key
	if err := s.DismissFinding(host, key, true); err != nil {
		t.Fatal(err)
	}
	if len(s.LearningTick()) != 1 {
		t.Fatal("host did not graduate")
	}
	err := s.DismissFinding(host, key, false)
	if err == nil || err.Error() != host+" already started blocking. This request stays blocked until you allow it." {
		t.Fatalf("undo: %v", err)
	}
}

func TestReopenOneDecisionKeepsHostLearning(t *testing.T) {
	const host = "app.example"
	s, clock := learningService(t, 1)
	for _, path := range []string{"/notes", "/calendar"} {
		callInspect(t, s, patch(host, path, withLogin()))
	}
	clock.Add(25 * time.Hour)
	before := status(t, s, host)
	if before.Open != 2 || before.Learning.State != "held" {
		t.Fatal(before.Learning)
	}
	for _, f := range before.Findings {
		if err := s.DismissFinding(host, f.Key, true); err != nil {
			t.Fatal(err)
		}
	}
	if status(t, s, host).Open != 0 {
		t.Fatal("decisions still pending")
	}
	key := before.Findings[1].Key
	if err := s.DismissFinding(host, key, false); err != nil {
		t.Fatal(err)
	}
	done := s.LearningTick()
	after := status(t, s, host)
	if len(done) != 0 || after.Mode != config.ModeLearn || after.Open != 1 || !after.Learning.Since.Equal(before.Learning.Since) {
		t.Fatalf("graduated=%v mode=%s learning=%+v", done, after.Mode, after.Learning)
	}
	for _, f := range after.Findings {
		if (f.Status == "open") != (f.Key == key) {
			t.Fatalf("wrong finding reopened: %s %s", f.Key, f.Status)
		}
	}
}
