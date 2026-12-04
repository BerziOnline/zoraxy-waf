package admission

import (
	"context"
	"testing"
	"time"
)

func TestMappedIPAndInjectedClock(t *testing.T) {
	if ClientKey("::ffff:192.0.2.1") != ClientKey("192.0.2.1") {
		t.Fatal("mapped IPv4 split identity")
	}
	now := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	a := NewWithClock(Limits{Total: 1, Heavy: 1}, func() time.Time { return now })
	meta := NewMetadata(now, "h", "GET", "/")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	l, o := a.Acquire(ctx, Light, Identity{}, 0, meta)
	l.Release()
	if o != Started {
		t.Fatal("injected clock disagrees with metadata", o)
	}
	now = now.Add(3 * time.Second)
	l, o = a.Acquire(ctx, Light, Identity{}, 0, meta)
	l.Release()
	if o != CorePassed {
		t.Fatal(o)
	}
	zero(t, a)
}
