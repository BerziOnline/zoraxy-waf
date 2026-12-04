package admin

import (
	"encoding/json"
	"io"
	"net/http"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/service"
)

func communityRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	if !method(w, r, "POST") {
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(value) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid community request", 400)
		return false
	}
	return true
}
func registerCommunity(mux *http.ServeMux, s *service.Service) {
	// Bind before the server starts, including the one-time upgrade backfill.
	s.Community()
	mux.HandleFunc("/ui/api/community/item", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ExceptionID string                 `json:"exception_id"`
			Choice      community.ShieldChoice `json:"choice"`
		}
		if !communityRequest(w, r, &req) {
			return
		}
		if err := s.ChooseShield(req.ExceptionID, req.Choice); err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		service.JSON(w, s.ShieldStatus())
	})
	mux.HandleFunc("/ui/api/community/notice", func(w http.ResponseWriter, r *http.Request) {
		var req struct{}
		if !communityRequest(w, r, &req) {
			return
		}
		if err := s.Community().DismissShieldNotice(); err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		service.JSON(w, s.ShieldStatus())
	})
	mux.HandleFunc("/ui/api/community", func(w http.ResponseWriter, r *http.Request) {
		if method(w, r, "GET") {
			service.JSON(w, s.ShieldStatus())
		}
	})
	mux.HandleFunc("/ui/api/community/consent", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled   *bool  `json:"enabled"`
			BrokerURL string `json:"broker_url"`
		}
		if !communityRequest(w, r, &req) {
			return
		}
		control := s.CommunityControl()
		if req.Enabled == nil || req.BrokerURL != control.Status().BrokerURL {
			http.Error(w, "Provider changed; refresh Community Shield", 409)
			return
		}
		if err := control.Consent(*req.Enabled); err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		service.JSON(w, s.ShieldStatus())
	})
	mux.HandleFunc("/ui/api/community/preview", func(w http.ResponseWriter, r *http.Request) {
		if !method(w, r, "GET") {
			return
		}
		var opt service.ShareOptions
		raw := r.URL.Query().Get("hide")
		if len(raw) > 2048 || raw != "" && json.Unmarshal([]byte(raw), &opt.Hide) != nil {
			http.Error(w, "Invalid hidden segments", 400)
			return
		}
		p, err := s.PreviewShare(r.URL.Query().Get("exception_id"), r.URL.Query().Get("service"), opt)
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		service.JSON(w, p)
	})
	mux.HandleFunc("/ui/api/community/refresh", func(w http.ResponseWriter, r *http.Request) {
		var req struct{}
		if !communityRequest(w, r, &req) {
			return
		}
		if err := s.Community().Refresh(r.Context()); err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		service.JSON(w, s.ShieldStatus())
	})
}
