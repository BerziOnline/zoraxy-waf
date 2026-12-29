package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/service"
)

func registerLimits(mux *http.ServeMux, s *service.Service) {
	var preview sync.Mutex
	mux.HandleFunc("/ui/api/global-limit-impact", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "POST") {
			return
		}
		before := s.Current()
		var after config.Config
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if dec.Decode(&after) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "Invalid settings. Check the numbers and try again.", 400)
			return
		}
		if after.Revision != before.Revision {
			http.Error(w, "Settings changed. Reload before reviewing these requests.", 409)
			return
		}
		if after.CrowdSec.APIKey == "" {
			after.CrowdSec.APIKey = before.CrowdSec.APIKey
		}
		keepSinkTokens(&after, before)
		keepMailPassword(&after, before)
		if err := after.Validate(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if !preview.TryLock() {
			http.Error(w, "A preview is already running.", 409)
			return
		}
		defer preview.Unlock()
		service.JSON(w, s.GlobalLimitImpact(before, after))
	})
	mux.HandleFunc("/ui/api/check-measurement", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			code, err := s.StartMeasurement()
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
		case http.MethodDelete:
			s.CancelMeasurement()
		case http.MethodGet:
		default:
			http.Error(w, "Method not allowed", 405)
			return
		}
		service.JSON(w, s.Measurement())
	})
	mux.HandleFunc("/ui/api/field-budget", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		q := r.URL.Query()
		service.JSON(w, s.FieldBudget(q.Get("host"), q.Get("method"), q.Get("path")))
	})
	mux.HandleFunc("/ui/api/limits", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		host := config.CanonicalHost(strings.TrimSpace(r.URL.Query().Get("host")))
		if host != "" && (!config.ValidKey(host) || host == "/") {
			http.Error(w, "Invalid host", 400)
			return
		}
		service.JSON(w, s.LimitsView(host))
	})
}
