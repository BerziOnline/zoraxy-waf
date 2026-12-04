package community

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestClientOptOutBetweenEnabledAndSendIsNotStorageFailure(t *testing.T) {
	// Deterministically replay the worker interleaving, without a timing race.
	q, err := OpenQueue(filepath.Join(t.TempDir(), "queue.json"), "https://broker.example/v1/proposals")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	c := &Client{q: q}
	if err = q.SetOptIn(true); err != nil {
		t.Fatal(err)
	}
	if !q.Enabled() {
		t.Fatal("worker precheck")
	}
	if err = c.Consent(false); err != nil {
		t.Fatal(err)
	}
	_, err = q.SendOne(context.Background())
	if !errors.Is(err, ErrDisabled) {
		t.Fatal("expected disabled interleaving", err)
	}
	c.recordDeliveryError(err)
	if c.Status().Error != "" {
		t.Fatal("opt-out falsely reported as a storage failure:", c.Status().Error)
	}
	c.recordDeliveryError(ErrStore)
	if c.Status().Error == "" {
		t.Fatal("real storage failure was hidden")
	}
}
