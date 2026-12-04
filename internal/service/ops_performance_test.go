package service

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/engine"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/wire"
)

type opsMeasuredEngine struct {
	engine.Engine
	mu     sync.Mutex
	starts map[string]time.Time
	waits  []float64
}

func (e *opsMeasuredEngine) Inspect(ctx context.Context, r *engine.Request, o engine.Options) (engine.Decision, error) {
	e.mu.Lock()
	if start, ok := e.starts[r.RawURI]; ok {
		e.waits = append(e.waits, float64(time.Since(start))/1e6)
	}
	e.mu.Unlock()
	return e.Engine.Inspect(ctx, r, o)
}
func opsBrowserGET(i int) wire.InspectPayload {
	p := payload("GET", fmt.Sprintf("/static/dist/chunk-%d.js", i), "")
	if i%2 == 0 {
		p.RequestURI = fmt.Sprintf("/api/v4/users/user%04d/status", i)
	}
	p.Header = map[string][]string{
		"Host": {"shop.example"}, "User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"},
		"Accept": {"*/*"}, "Accept-Encoding": {"gzip, deflate, br, zstd"}, "Accept-Language": {"en-US,en;q=0.9,de;q=0.8"}, "Cookie": {"sessionid=" + strings.Repeat("a", 760) + "; authentik_session=" + strings.Repeat("b", 730)},
		"Referer": {"https://shop.example/if/user/"}, "Sec-Fetch-Dest": {"script"}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Site": {"same-origin"}, "Sec-CH-UA": {"\"Chromium\";v=\"131\""}, "Sec-CH-UA-Mobile": {"?0"}, "Sec-CH-UA-Platform": {"\"Linux\""}, "Cache-Control": {"no-cache"}, "Pragma": {"no-cache"}, "Connection": {"keep-alive"}, "X-Requested-With": {"XMLHttpRequest"}, "DNT": {"1"},
	}
	return p
}
func TestOpsBrowserCost(t *testing.T) {
	if os.Getenv("OPS_MEASURE") == "" {
		t.Skip("measurement opt-in")
	}
	old := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(old)
	s := newSvc(t, Options{MaintenanceEvery: -1})
	snap := s.acquire()
	defer s.release(snap)
	wrapped := &opsMeasuredEngine{Engine: snap.engine, starts: map[string]time.Time{}}
	snap.engine = wrapped
	e := snap.cfg.Effective("shop.example", "")
	e.Mode = config.ModeBlock
	e.BodyTimeoutMS = 2500
	for i := 0; i < 20; i++ {
		s.evaluate(context.Background(), snap, e, opsBrowserGET(i))
	}
	var file *os.File
	if name := os.Getenv("OPS_PROFILE"); name != "" {
		var err error
		file, err = os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = pprof.StartCPUProfile(file); err != nil {
			t.Fatal(err)
		}
	}
	times := []float64{}
	failed := 0
	for i := 0; i < 1000; i++ {
		start := time.Now()
		_, err := s.evaluate(context.Background(), snap, e, opsBrowserGET(i))
		times = append(times, float64(time.Since(start))/1e6)
		if err != nil {
			failed++
		}
	}
	if file != nil {
		pprof.StopCPUProfile()
		file.Close()
	}
	sort.Float64s(times)
	t.Logf("SEQUENTIAL n=1000 headers=%d cookie_bytes=%d gomaxprocs=2 p50_ms=%.3f p95_ms=%.3f failures=%d", len(opsBrowserGET(0).Header), len(opsBrowserGET(0).Header["Cookie"][0]), times[499], times[949], failed)
	for _, slots := range []int{2, 4, 8, 16} {
		for _, n := range []int{100, 200} {
			resizeQoSTest(s, slots)
			wrapped.starts = map[string]time.Time{}
			wrapped.waits = nil
			before := s.Stats()
			var wg sync.WaitGroup
			gate := make(chan struct{})
			start := time.Now()
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-gate
					p := opsBrowserGET(i)
					wrapped.mu.Lock()
					wrapped.starts[p.RequestURI] = time.Now()
					wrapped.mu.Unlock()
					s.evaluate(context.Background(), snap, e, p)
				}(i)
			}
			close(gate)
			wg.Wait()
			elapsed := time.Since(start)
			maxWait := 0.0
			for _, w := range wrapped.waits {
				maxWait = max(maxWait, w)
			}
			// Early wait failures have no engine invocation; retain their measured wait too.
			deadlines, capacity := 0, 0
			for _, ev := range s.ev.List(events.Filter{Since: start}) {
				maxWait = max(maxWait, ev.WaitMS)
				if ev.InspectionLimit == "time" {
					deadlines++
				}
				if ev.InspectionLimit == "capacity" {
					capacity++
				}
			}
			after := s.Stats()
			t.Logf("BURST n=%d slots=%d queue=%d completion_ms=%.3f max_wait_ms=%.3f deadline_failures=%d capacity_failures=%d error_delta=%d saturated_delta=%d", n, slots, max(4*slots, 64), float64(elapsed)/1e6, maxWait, deadlines, capacity, after.Errors-before.Errors, after.Saturated-before.Saturated)
		}
	}
}
