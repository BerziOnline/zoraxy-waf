//go:build capacitybench

// capacitybench uses separate server and generator processes over real HTTP.
// The server invokes the unmodified IPC handler (instrumentation is build-tagged).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"
	cb "zoraxy-waf-plugin/internal/capacitybench"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/events"
	"zoraxy-waf-plugin/internal/service"
	"zoraxy-waf-plugin/internal/wire"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}

type job struct {
	At      time.Duration
	Class   string
	Payload []byte
}
type row struct {
	Class                string                 `json:"class"`
	ScheduledMS          float64                `json:"scheduled_ms"`
	LagMS                float64                `json:"lag_ms"`
	LatencyMS            float64                `json:"latency_ms"`
	HTTP                 int                    `json:"http"`
	Status               int                    `json:"status"`
	Error                string                 `json:"error,omitempty"`
	Timing               service.CapacityTiming `json:"timing"`
	Event                *events.Event          `json:"event,omitempty"`
	Checked              bool                   `json:"checked"`
	NeverStarted         bool                   `json:"never_started"`
	FinishedLate         bool                   `json:"finished_late"`
	CoreDeadlineExceeded bool                   `json:"core_deadline_exceeded"`
}

func main() {
	mode := flag.String("mode", "generate", "serve or generate")
	addr := flag.String("addr", "127.0.0.1:18986", "loopback listen address")
	state := flag.String("state", "", "fresh state dir")
	variant := flag.String("variant", "QoS-a", "QoS-a/b/c or V0 with baseline binary")
	work := flag.String("work", "W1", "W1/W4/W6/W7/W8/controls")
	n := flag.Int("n", 160, "W1 burst")
	rate := flag.Int("rate", 35, "W4 rate")
	seconds := flag.Int("seconds", 30, "arrival period")
	rep := flag.Int("rep", 1, "deterministic seed")
	out := flag.String("out", "result.json", "generator result")
	flag.Parse()
	if *mode == "serve" {
		serve(*addr, *state, *variant)
		return
	}
	if *mode != "generate" {
		panic("mode")
	}
	generate(*addr, *out, *work, *n, *rate, *seconds, *rep)
}
func serve(addr, dir, variant string) {
	host, _, err := net.SplitHostPort(addr)
	must(err)
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		panic("loopback only")
	}
	if dir == "" {
		panic("state required")
	}
	must(os.Mkdir(dir, 0700))
	c := config.Default()
	c.Mode = config.ModeBlock
	c.BodyTimeoutMS = 2500
	c.MaxBodyKB = 128
	c.UploadOversize = "legacy"
	c.FieldOverflow = config.FieldOverflowBlock
	c.PathBudgets = []config.PathBudget{{ID: "capacity-ingest", Host: "app.example", Method: "POST", Path: "/api/ingest", URLMaxFields: 2000, BodyMaxFields: 2000, CreatedAt: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)}}
	must(config.Save(filepath.Join(dir, "config.json"), c))
	s, err := service.New(service.Options{DataDir: dir, MaintenanceEvery: -1})
	must(err)
	defer s.Close()
	must(s.CapacityVariant(variant))
	if s.LoadError() != "" || !s.Health().Engine.OK {
		panic("unhealthy engine")
	}
	h := s.IPCHandler()
	mux := http.NewServeMux()
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"variant": variant, "cores": runtime.GOMAXPROCS(0), "stats": s.Stats()})
	})
	mux.HandleFunc("/inspect", func(w http.ResponseWriter, r *http.Request) {
		var timing service.CapacityTiming
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r.WithContext(service.WithCapacityTiming(r.Context(), &timing)))
		b, _ := json.Marshal(timing)
		w.Header().Set("X-Capacity-Timing", string(b))
		var result wire.InspectResult
		if json.Unmarshal(rr.Body.Bytes(), &result) == nil && result.EventID != "" {
			if ev, ok := s.Events().Get(result.EventID); ok {
				b, _ := json.Marshal(ev)
				w.Header().Set("X-Capacity-Event", string(b))
			}
		}
		for k, vs := range rr.Header() {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(rr.Code)
		w.Write(rr.Body.Bytes())
	})
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	fmt.Printf("READY %s %s cores=%d\n", addr, variant, runtime.GOMAXPROCS(0))
	err = server.ListenAndServe()
	if err != http.ErrServerClosed {
		must(err)
	}
}
func generate(addr, out, work string, n, rate, seconds, rep int) {
	if n < 1 || rate < 1 || seconds < 1 {
		panic("invalid schedule")
	}
	fs := cb.Fixtures()
	var jobs []job
	add := func(at time.Duration, name, client string) {
		f, ok := fs[name]
		if !ok {
			panic(name)
		}
		p := f.Payload
		p.ClientIP = client
		p.RemoteAddr = client + ":5555"
		b, e := json.Marshal(p)
		must(e)
		jobs = append(jobs, job{at, name, b})
	}
	client := func(i int) string { return fmt.Sprintf("198.18.%d.%d", i/250%250, i%250+1) }
	burst := func(at time.Duration, size int) {
		for i := 0; i < size; i++ {
			add(at, fmt.Sprintf("get%d", i%10), "198.19.0.1")
		}
	}
	switch work {
	case "W1":
		burst(0, n)
	case "W4":
		rng := rand.New(rand.NewSource(int64(20261123 + rep)))
		at := time.Duration(0)
		for i := 0; ; i++ {
			at += time.Duration(rng.ExpFloat64() / float64(rate) * 1e9)
			if at >= time.Duration(seconds)*time.Second {
				break
			}
			k := rng.Intn(100)
			name := fmt.Sprintf("get%d", rng.Intn(10))
			switch {
			case k >= 98:
				name = "json1000"
			case k >= 96:
				name = "photo"
			case k >= 93:
				name = "form64k"
			case k >= 90:
				name = "json64k"
			case k >= 80:
				name = "chat"
			}
			add(at, name, client(i))
		}
	case "W6":
		for i := 0; i < seconds*10; i++ {
			add(time.Duration(i)*100*time.Millisecond, "json64k", "198.18.0.9")
		}
		for i := 0; i < seconds; i++ {
			burst(time.Duration(i)*time.Second, 20)
		}
		add(time.Duration(seconds/2)*time.Second, "json2000", "198.18.0.77")
	case "W7":
		for i := 0; i < seconds*5; i++ {
			add(time.Duration(i)*200*time.Millisecond, "photo64k", client(i))
		}
		for i := 0; i < seconds; i++ {
			burst(time.Duration(i)*time.Second, 20)
		}
	case "W8":
		for i := 0; i < seconds*5; i++ {
			add(time.Duration(i)*200*time.Millisecond, "cookies1000", client(i))
		}
		for i := 0; i < seconds; i++ {
			burst(time.Duration(i)*time.Second, 20)
		}
	case "controls":
		names := []string{"get0", "value8k", "values64k", "cookies1000", "path60k", "photo64k", "photo128k", "photo64kcut", "photo128kcut", "json1400", "json2000"}
		for i, name := range names {
			add(time.Duration(i)*4*time.Second, name, client(i))
		}
	default:
		panic(work)
	}
	sort.SliceStable(jobs, func(i, j int) bool { return jobs[i].At < jobs[j].At })
	rows := make([]row, len(jobs))
	tr := &http.Transport{MaxIdleConns: 1024, MaxIdleConnsPerHost: 1024, MaxConnsPerHost: 0}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	var wg sync.WaitGroup
	start := time.Now().Add(200 * time.Millisecond)
	for i, j := range jobs {
		time.Sleep(time.Until(start.Add(j.At)))
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			scheduled := start.Add(j.At)
			begin := time.Now()
			o := row{Class: j.Class, ScheduledMS: float64(j.At) / 1e6, LagMS: float64(begin.Sub(scheduled)) / 1e6}
			req, err := http.NewRequest("POST", "http://"+addr+"/inspect", bytes.NewReader(j.Payload))
			if err != nil {
				panic(err)
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := c.Do(req)
			o.LatencyMS = float64(time.Since(scheduled)) / 1e6
			if err != nil {
				o.Error = err.Error()
				rows[i] = o
				return
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			must(err)
			o.LatencyMS = float64(time.Since(scheduled)) / 1e6
			o.HTTP = res.StatusCode
			if err = json.Unmarshal([]byte(res.Header.Get("X-Capacity-Timing")), &o.Timing); err != nil {
				o.Error = "missing server timing"
			}
			if v := res.Header.Get("X-Capacity-Event"); v != "" {
				must(json.Unmarshal([]byte(v), &o.Event))
			}
			var result wire.InspectResult
			if res.StatusCode == 200 {
				must(json.Unmarshal(b, &result))
				o.Status = result.Status
			}
			o.NeverStarted = o.Timing.Entered && !o.Timing.Started
			o.FinishedLate = o.Timing.Started && o.Timing.WaitMS+o.Timing.InspectMS >= 2500
			o.CoreDeadlineExceeded = o.Timing.Started && o.Timing.WaitMS+o.Timing.InspectMS >= 3000
			o.Checked = o.HTTP == 200 && o.Timing.Started && (o.Event == nil || o.Event.Coverage == "full")
			rows[i] = o
		}(i, j)
	}
	wg.Wait()
	f, err := os.Create(out)
	must(err)
	defer f.Close()
	must(json.NewEncoder(f).Encode(map[string]any{"work": work, "n": n, "rate": rate, "seconds": seconds, "rep": rep, "generator_cores": runtime.GOMAXPROCS(0), "latency_origin": "scheduled_send_time", "transport": "loopback HTTP /inspect; not a real core", "wall_s": time.Since(start).Seconds(), "rows": rows, "fixtures": fs}))
	fmt.Printf("GENERATED work=%s requests=%d\n", work, len(rows))
}
