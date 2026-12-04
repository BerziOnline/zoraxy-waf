package community

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
)

// OperatorSettings is read only at startup, never accepted from an HTTP request.
// Consent lives separately in the endpoint-bound queue, not in WAF config/history.
type OperatorSettings struct {
	Clock          func() time.Time  `json:"-"` // embedding/test clock; never accepted from operator JSON
	BrokerURL      string            `json:"broker_url"`
	CatalogueURL   string            `json:"catalogue_url"`
	Keys           map[string]string `json:"keys"` // pinned raw Ed25519 public keys, base64
	MinimumVersion int64             `json:"minimum_version"`
}

const Disclosure = "IDs, tokens, e-mail addresses, numbers and your known host names are removed automatically from paths and field names, or the pattern stays local. Request bodies, field values, cookies, query strings and client IP addresses are not included in the pattern. Readable names in a path or field name are not recognised by the filter. Check the list before tonight. Patterns go to a private GitHub repository of the project maintainer, via a Cloudflare service. They are kept until reviewed; a rejected pattern is removed from the intake and its issue is closed and emptied. Approved patterns may be published. The receiving service sees your server's internet address; its daily code limits abuse and counts reports (IPv6 /64). Request logging is switched off for this service."

var ErrUnavailable = errors.New("community unavailable; normal WAF protection is unchanged")

// ReadOperator reads a bounded, local operator file. Missing means unconfigured.
func ReadOperator(path string) (*OperatorSettings, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	var o OperatorSettings
	if err != nil || strictJSON(b, &o, 8192) != nil {
		return nil, ErrUnavailable
	}
	return &o, nil
}

type ClientStatus struct {
	Example          string             `json:"example"`
	ShieldNotice     bool               `json:"shield_notice"`
	Services         []string           `json:"services"`
	Configured       bool               `json:"configured"`
	Enabled          bool               `json:"enabled"`
	BrokerURL        string             `json:"broker_url"`
	CatalogueURL     string             `json:"catalogue_url"`
	Disclosure       string             `json:"disclosure"`
	Error            string             `json:"error"`
	Entries          []QueueEntry       `json:"entries"`
	CatalogueReady   bool               `json:"catalogue_ready"`
	CatalogueToken   string             `json:"catalogue_token"`
	CatalogueVersion int64              `json:"catalogue_version"`
	VerifiedAt       int64              `json:"verified_at"`
	ExpiresAt        int64              `json:"expires_at"`
	Profiles         []profiles.Profile `json:"profiles"`
}

type Client struct {
	mu        sync.Mutex
	fetchMu   sync.Mutex
	q         *Queue
	verifier  *CatalogueVerifier
	settings  OperatorSettings
	http      *http.Client
	status    ClientStatus
	payload   []byte
	keyID     string
	signature []byte
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once
	closed    bool
	shieldRun func(context.Context, bool) error
}

// OpenClient starts one bounded sender. A nil setting does not create state or
// make network calls. Transport is an embedding/test option, never JSON input.
func OpenClient(dir string, o *OperatorSettings, transport http.RoundTripper) *Client {
	c := &Client{status: ClientStatus{Disclosure: Disclosure, Entries: []QueueEntry{}, Profiles: []profiles.Profile{}}}
	if o == nil {
		c.status.Error = "Community is not configured by the operator."
		return c
	}
	c.settings = *o
	c.status.BrokerURL, c.status.CatalogueURL = o.BrokerURL, o.CatalogueURL
	fail := func() *Client {
		if c.q != nil {
			c.q.Close()
			c.q = nil
		}
		if c.verifier != nil {
			c.verifier.Close()
			c.verifier = nil
		}
		c.status.Error = "Community configuration or protected state is invalid; sharing is disabled. Ask the operator to repair it."
		return c
	}
	if o.BrokerURL == "" && o.CatalogueURL == "" {
		return fail()
	}
	if o.CatalogueURL != "" {
		u, err := url.Parse(o.CatalogueURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fail()
		}
		keys := map[string]ed25519.PublicKey{}
		for id, raw := range o.Keys {
			b, err := base64.StdEncoding.DecodeString(raw)
			if err != nil {
				return fail()
			}
			keys[id] = b
		}
		var errOpen error
		c.verifier, errOpen = OpenCatalogueVerifier(filepath.Join(dir, "catalogue-state.json"), keys, o.MinimumVersion)
		if errOpen != nil {
			return fail()
		}
	}
	if o.BrokerURL != "" {
		var err error
		c.q, err = OpenQueue(filepath.Join(dir, "queue.json"), o.BrokerURL)
		if err != nil {
			return fail()
		}
		c.q.client.Transport = transport
		if o.Clock != nil {
			c.q.now = o.Clock
		}
		if c.q.StartShield() != nil {
			return fail()
		}
	}
	c.http = &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.status.Configured = true
	if c.q != nil {
		ctx, cancel := context.WithCancel(context.Background())
		c.cancel, c.done = cancel, make(chan struct{})
		go func() {
			defer close(c.done)
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					c.mu.Lock()
					run := c.shieldRun
					c.mu.Unlock()
					if run != nil {
						c.recordDeliveryError(run(ctx, true))
					}
				}
			}
		}()
	}
	return c
}
func (c *Client) recordDeliveryError(err error) {
	// Consent can change after the worker's Enabled precheck. That is an
	// expected cancellation, not evidence of a storage failure.
	if err != nil && !errors.Is(err, ErrDisabled) {
		c.mu.Lock()
		c.status.Error = "Community Shield could not update local sharing state. Nothing is sent until this is repaired."
		if errors.Is(err, ErrShieldCapacity) {
			c.status.Error = ErrShieldCapacity.Error()
		}
		c.mu.Unlock()
	}
}
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
			<-c.done
		}
		c.fetchMu.Lock()
		defer c.fetchMu.Unlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		c.closed = true
		if c.q != nil {
			c.q.Close()
		}
		if c.verifier != nil {
			c.verifier.Close()
		}
	})
}
func (c *Client) Status() ClientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Entries, s.Profiles = []QueueEntry{}, []profiles.Profile{}
	if c.q != nil {
		s.Enabled = c.q.Enabled()
		s.ShieldNotice, s.Entries = c.q.ShieldStatus()
	}
	if c.closed || !s.CatalogueReady || time.Now().Unix() >= s.ExpiresAt {
		s.CatalogueReady = false
		s.CatalogueToken = ""
		if c.status.CatalogueReady && time.Now().Unix() >= s.ExpiresAt {
			s.Error = "Catalogue expired. Check for updates before previewing or applying."
		}
	} else {
		// Decode detached data; UI callers cannot mutate the trusted cache.
		var cat Catalogue
		if strictJSON(c.payload, &cat, MaxCatalogueBytes) == nil {
			s.Profiles = cat.Profiles
		}
	}
	s.Services = shieldServices(s.Profiles)
	if s.CatalogueReady {
		for i := range s.Entries {
			if (!s.Entries[i].Excluded || s.Entries[i].DisplayState == "Sent") && catalogueContains(s.Profiles, s.Entries[i]) {
				s.Entries[i].DisplayState = "In catalogue"
			}
		}
	}
	return s
}
func (c *Client) Consent(enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.q == nil {
		return ErrUnavailable
	}
	if err := c.q.SetOptIn(enabled); err != nil {
		c.status.Error = "Consent could not be persisted; sharing is disabled in this process. Repair storage before restarting."
		return ErrUnavailable
	}
	return nil
}

// Refresh never applies policy. Failure invalidates availability, not the last
// verified timestamp. No disk payload cache claims a fresh verification on restart.
func (c *Client) Refresh(ctx context.Context) error {
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	c.mu.Lock()
	if c.closed || c.verifier == nil {
		c.mu.Unlock()
		return ErrUnavailable
	}
	c.status.CatalogueReady = false
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", c.settings.CatalogueURL, nil)
	if err != nil {
		return c.fetchFailed()
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "waf-community-client/1")
	res, err := c.http.Do(req)
	if err != nil {
		return c.fetchFailed()
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > MaxCatalogueBytes {
		return c.fetchFailed()
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxCatalogueBytes+1))
	sig, sigErr := base64.StdEncoding.DecodeString(res.Header.Get("X-WAF-Catalogue-Signature"))
	if err != nil || sigErr != nil || len(b) > MaxCatalogueBytes {
		return c.fetchFailed()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cat, err := c.verifier.VerifyAndRemember(b, res.Header.Get("X-WAF-Catalogue-Key"), sig)
	if err != nil {
		c.status.Error = "Catalogue verification failed; no update is available to apply."
		return ErrCatalogue
	}
	c.payload, c.signature, c.keyID = b, sig, res.Header.Get("X-WAF-Catalogue-Key")
	c.status.CatalogueReady, c.status.Error = true, ""
	c.status.CatalogueToken = digest(CatalogueSchema+"\n", b)
	c.status.CatalogueVersion, c.status.ExpiresAt, c.status.VerifiedAt = cat.Version, cat.ExpiresAt, time.Now().Unix()
	return nil
}
func (c *Client) fetchFailed() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Error = "Catalogue download failed or exceeded its limit; no update is available to apply."
	return ErrUnavailable
}

// WithProfile pins the verified generation until the canonical profile operation
// completes. Expiry/runtime/signature/monotonic checks are repeated, not inferred
// from a cache label. A concurrent refresh cannot swap a reviewed catalogue.
func (c *Client) WithProfile(id, token string, fn func(profiles.Profile) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !c.status.CatalogueReady || token == "" || token != c.status.CatalogueToken {
		return ErrUnavailable
	}
	cat, err := c.verifier.VerifyAndRemember(c.payload, c.keyID, c.signature)
	if err != nil {
		c.status.CatalogueReady = false
		c.status.Error = "Catalogue is no longer valid; check for updates."
		return err
	}
	for _, p := range cat.Profiles {
		if p.ID == id {
			return fn(p)
		}
	}
	return ErrUnavailable
}
