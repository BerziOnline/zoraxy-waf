package admin

import (
	"net/http"
	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/service"
)

func registerLimits(mux *http.ServeMux, s *service.Service) {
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
		host := config.CanonicalHost(r.URL.Query().Get("host"))
		if host != "" && (!config.ValidKey(host) || host == "/") {
			http.Error(w, "Invalid host", 400)
			return
		}
		service.JSON(w, s.LimitsView(host))
	})
}
