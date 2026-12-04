package service

import "testing"

func TestQoSEmptyBodyHasNoProcessorClass(t *testing.T) {
	p := payload("GET", "/", "")
	if got := countLimitInput(p).ContentClass; got != "none" {
		t.Fatalf("empty body class=%s, want none", got)
	}
}
