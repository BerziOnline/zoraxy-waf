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
	"strings"
	"sync"
	"time"

	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/profiles/attackgate"
)

// OperatorSettings is read only at startup, never accepted from an HTTP request.
// Consent lives separately in the endpoint-bound queue, not in WAF config/history.
type OperatorSettings struct {
	Clock        func() time.Time  `json:"-"` // embedding/test clock; never accepted from operator JSON
	BrokerURL    string            `json:"broker_url"`
	CatalogueURL string            `json:"catalogue_url"`
	Keys         map[string]string `json:"keys"` // pinned raw Ed25519 public keys, base64
	// MinimumListVersion: publisher lists below it are refused (at least 1).
	// The emergency lever: after the root key signs a newer list (it may
	// name the same publishers), raising it makes every installation, also a
	// fresh one, refuse catalogues that carry an older list.
	MinimumListVersion int64 `json:"minimum_list_version"`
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
	Profiles         []profiles.Profile `json:"profiles"`
	// What this build can apply from the catalogue (OfferedProfile), one per app.
	Offers []Offer `json:"offers"`
	// Signed entries this plugin refused because its own attack test failed
	// on them; they are neither offered nor counted as "In catalogue".
	Refused []RefusedOffer `json:"refused"`
	// Withdrawn lines of the verified catalogue, and the hosts that still have
	// one of them (WithdrawnHits, filled by the service from the configuration).
	Withdrawn     []Withdrawal   `json:"withdrawn"`
	WithdrawnHits []WithdrawnHit `json:"withdrawn_hits"`
}

// WithdrawnHit: a host still has the exceptions of a withdrawn line.
type WithdrawnHit struct {
	Host         string     `json:"host"`
	ExceptionIDs []string   `json:"exception_ids"`
	Line         Withdrawal `json:"line"`
}

// RefusedOffer is a signed catalogue entry the plugin's attack test refused.
type RefusedOffer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
	Reason  string `json:"reason"`
}

// CheckOffer is the attack test every catalogue offer passes before the plugin
// shows it (attackgate.CheckCommunity); gateBudget bounds one catalogue's run.
var CheckOffer = attackgate.CheckCommunity
var gateBudget = 2 * time.Minute

// Offer is one app update the verified catalogue offers to this plugin build.
type Offer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// The plugin fetches the catalogue on its own: shortly after the start, then
// twice a day; after a failed fetch again within the hour. Variables for tests.
var catalogueFirstFetch, catalogueEvery, catalogueRetry = 2 * time.Minute, 12 * time.Hour, time.Hour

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
	life      context.Context // ends with Close; bounds the attack test
	done      chan struct{}
	closeOnce sync.Once
	closed    bool
	shieldRun func(context.Context, bool) error
	// refused: profile id → reason, for the published catalogue. gateCache:
	// canonical entry digest → reason ("" passed), touched only under fetchMu.
	refused   map[string]string
	gateCache map[string]string
}

// OpenClient starts one bounded sender. A nil setting does not create state or
// make network calls. Transport is an embedding/test option, never JSON input.
func OpenClient(dir string, o *OperatorSettings, transport http.RoundTripper) *Client {
	c := &Client{status: ClientStatus{Disclosure: Disclosure, Entries: []QueueEntry{}, Profiles: []profiles.Profile{}, Offers: []Offer{}}}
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
		c.verifier, errOpen = OpenCatalogueVerifier(filepath.Join(dir, "catalogue-state.json"), keys, o.MinimumListVersion)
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
	ctx, cancel := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	c.cancel, c.done, c.life = cancel, make(chan struct{}), ctx
	if c.verifier != nil {
		loops.Add(1)
		go func() { defer loops.Done(); c.catalogueLoop(ctx) }()
	}
	if c.q != nil {
		loops.Add(1)
		go func() {
			defer loops.Done()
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
	go func() { loops.Wait(); close(c.done) }() // after every Add: Close joins all loops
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
	s.Entries, s.Profiles, s.Offers, s.Refused = []QueueEntry{}, []profiles.Profile{}, []Offer{}, []RefusedOffer{}
	s.Withdrawn, s.WithdrawnHits = []Withdrawal{}, []WithdrawnHit{}
	if c.q != nil {
		s.Enabled = c.q.Enabled()
		s.ShieldNotice, s.Entries = c.q.ShieldStatus()
	}
	if c.closed || !s.CatalogueReady {
		s.CatalogueReady = false
		s.CatalogueToken = ""
	} else {
		// Decode detached data; UI callers cannot mutate the trusted cache.
		var cat Catalogue
		if strictJSON(c.payload, &cat, MaxCatalogueBytes) == nil {
			s.Withdrawn = append(s.Withdrawn, cat.Withdrawn...)
			for _, p := range cat.Profiles {
				o, ok := OfferedProfile(p)
				if reason, bad := c.refused[p.ID]; bad {
					name := p.Name
					if ok {
						name = o.Name
					}
					s.Refused = append(s.Refused, RefusedOffer{ID: p.ID, Name: name, Version: p.Version, Reason: reason})
					continue
				}
				s.Profiles = append(s.Profiles, p)
				if ok {
					s.Offers = append(s.Offers, Offer{ID: o.ID, Name: o.Name, Version: o.Version})
				}
			}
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
func (c *Client) Refresh(ctx context.Context) error { return c.refresh(ctx, false) }

// catalogueLoop fetches without a button press so that updates reach To do.
// Unlike a manual check, a failed automatic fetch keeps the verified
// catalogue: it stays valid until a newer one replaces it.
func (c *Client) catalogueLoop(ctx context.Context) {
	wait := catalogueFirstFetch
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = catalogueEvery
		if err := c.refresh(ctx, true); err != nil {
			wait = catalogueRetry
		}
	}
}
func (c *Client) refresh(ctx context.Context, automatic bool) error {
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	c.mu.Lock()
	if c.closed || c.verifier == nil {
		c.mu.Unlock()
		return ErrUnavailable
	}
	valid := c.status.CatalogueReady
	keep := automatic && valid
	if !automatic {
		c.status.CatalogueReady = false
	}
	c.mu.Unlock()
	failed := func() error {
		if keep {
			return ErrUnavailable
		}
		if automatic {
			c.mu.Lock()
			c.status.CatalogueReady = false
			c.mu.Unlock()
		}
		return c.fetchFailed()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", c.settings.CatalogueURL, nil)
	if err != nil {
		return failed()
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "waf-community-client/1")
	res, err := c.http.Do(req)
	if err != nil {
		return failed()
	}
	defer res.Body.Close()
	if res.StatusCode == 404 {
		// Nothing published (yet): the normal state before the first community
		// update, not a failure. A catalogue verified earlier stays, after a
		// manual check too.
		c.mu.Lock()
		c.status.CatalogueReady, c.status.Error = valid, ""
		c.mu.Unlock()
		return nil
	}
	if res.StatusCode != 200 || res.ContentLength > MaxCatalogueBytes {
		return failed()
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxCatalogueBytes+1))
	sig, sigErr := base64.StdEncoding.DecodeString(res.Header.Get("X-WAF-Catalogue-Signature"))
	if err != nil || sigErr != nil || len(b) > MaxCatalogueBytes {
		return failed()
	}
	// The attack test runs outside the status lock: it takes seconds to
	// minutes. Bytes it could not judge are not accepted at all (fail-closed).
	refused, gated := c.gateCatalogue(b, res.Header.Get("X-WAF-Catalogue-Key"), sig)
	c.mu.Lock()
	defer c.mu.Unlock()
	cat, err := c.verifier.VerifyAndRemember(b, res.Header.Get("X-WAF-Catalogue-Key"), sig)
	if err == nil && !gated {
		err = ErrCatalogue
	}
	if err != nil {
		if keep {
			return ErrCatalogue // the verified catalogue stays until a newer one verifies
		}
		c.status.CatalogueReady = false
		c.status.Error = "Catalogue verification failed; no update is available to apply."
		return ErrCatalogue
	}
	c.payload, c.signature, c.keyID = b, sig, res.Header.Get("X-WAF-Catalogue-Key")
	c.refused = refused
	c.status.CatalogueReady, c.status.Error = true, ""
	c.status.CatalogueToken = digest(CatalogueSchema+"\n", b)
	c.status.CatalogueVersion, c.status.VerifiedAt = cat.Version, time.Now().Unix()
	return nil
}
func (c *Client) fetchFailed() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Error = "Catalogue download failed or exceeded its limit; no update is available to apply."
	return ErrUnavailable
}

// WithProfile pins the verified generation until the canonical profile operation
// completes. Runtime/signature/monotonic checks are repeated, not inferred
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
			if reason, bad := c.refused[id]; bad {
				return errors.New(reason)
			}
			return fn(p)
		}
	}
	return ErrUnavailable
}

// gateCatalogue runs the attack test on every offer of a correctly signed
// catalogue (signature and version first: unsigned, older or equivocating
// bytes never cost an engine run) and
// returns the refused profile ids with their reasons; ok false: the bytes were
// not judged and must not be accepted. Fail-closed: a test that cannot run or
// runs out of time refuses the offer, and is tried again with the next check
// instead of being remembered. Close ends a running test.
func (c *Client) gateCatalogue(payload []byte, keyID string, sig []byte) (map[string]string, bool) {
	cat, ok := c.verifier.Signed(payload, keyID, sig)
	if !ok {
		return nil, false
	}
	life := c.life
	if life == nil {
		life = context.Background()
	}
	ctx, cancel := context.WithTimeout(life, gateBudget)
	defer cancel()
	refused, cache := map[string]string{}, map[string]string{}
	for _, p := range cat.Profiles {
		o, added, ok := offer(p)
		if !ok {
			continue
		}
		b, err := canonical(p)
		if err != nil {
			refused[p.ID] = gateFailed
			continue
		}
		// A verdict already reached stays valid when the time budget is used up.
		key := digest("waf-profile/v1\n", b)
		reason, seen := c.gateCache[key]
		if !seen && ctx.Err() != nil {
			refused[p.ID] = gateFailed
			continue
		}
		if !seen {
			reason = ""
			if err := CheckOffer(ctx, o, added); err != nil {
				var r attackgate.ErrRefused
				if errors.As(err, &r) {
					reason = "Not offered: this plugin's attack test refused the update. " + strings.Join(r.Findings, "; ") + "."
				} else {
					reason = gateFailed
				}
			}
			if ctx.Err() != nil {
				reason = gateFailed
			}
		}
		if reason != gateFailed {
			cache[key] = reason
		}
		if reason != "" {
			refused[p.ID] = reason
		}
	}
	c.gateCache = cache
	return refused, true
}

const gateFailed = "Not offered: this plugin's attack test could not run on the update. It runs again with the next check."
