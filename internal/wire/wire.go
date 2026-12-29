// Package wire holds the JSON types exchanged with the Zoraxy core. Field
// names and JSON keys are kept identical to the Zoraxy plugin SDK
// (mod/plugins/zoraxy_plugin) so the plugin does not depend on a vendored copy.
package wire

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const ProtocolVersion = 1

type PluginType int

const (
	PluginTypeRouter    PluginType = 0
	PluginTypeUtilities PluginType = 1
)

type StaticCaptureRule struct {
	CapturePath string `json:"capture_path"`
}

type PermittedAPIEndpoint struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
	Reason   string `json:"reason"`
}

type RuntimeConstantValue struct {
	ZoraxyVersion    string `json:"zoraxy_version"`
	ZoraxyUUID       string `json:"zoraxy_uuid"`
	DevelopmentBuild bool   `json:"development_build"`
}

type IntroSpect struct {
	ID                    string              `json:"id"`
	Name                  string              `json:"name"`
	Author                string              `json:"author"`
	AuthorContact         string              `json:"author_contact"`
	Description           string              `json:"description"`
	URL                   string              `json:"url"`
	Type                  PluginType          `json:"type"`
	VersionMajor          int                 `json:"version_major"`
	VersionMinor          int                 `json:"version_minor"`
	VersionPatch          int                 `json:"version_patch"`
	StaticCapturePaths    []StaticCaptureRule `json:"static_capture_paths"`
	StaticCaptureIngress  string              `json:"static_capture_ingress"`
	DynamicCaptureSniff   string              `json:"dynamic_capture_sniff"`
	DynamicCaptureIngress string              `json:"dynamic_capture_ingress"`
	// DynamicCaptureSniffBodyKB asks Zoraxy for this many KiB of the request
	// body with the sniff call (0 = headers only, Zoraxy caps it at 128).
	DynamicCaptureSniffBodyKB int                    `json:"dynamic_capture_sniff_body_kb,omitempty"`
	UIPath                    string                 `json:"ui_path"`
	DashboardWidget           string                 `json:"dashboard_widget,omitempty"`
	SubscriptionPath          string                 `json:"subscription_path"`
	SubscriptionsEvents       map[string]string      `json:"subscriptions_events"`
	PermittedAPIEndpoints     []PermittedAPIEndpoint `json:"permitted_api_endpoints"`
}

type ConfigureSpec struct {
	Port         int                  `json:"port"`
	RuntimeConst RuntimeConstantValue `json:"runtime_const"`
	APIKey       string               `json:"api_key,omitempty"`
	ZoraxyPort   int                  `json:"zoraxy_port,omitempty"`
}

// SniffRequest mirrors zoraxy_plugin.DynamicSniffForwardRequest.
type SniffRequest struct {
	Method     string              `json:"method"`
	Hostname   string              `json:"hostname"`
	URL        string              `json:"url"`
	Header     map[string][]string `json:"header"`
	RemoteAddr string              `json:"remote_addr"`
	ClientIP   string              `json:"client_ip"`
	Host       string              `json:"host"`
	RequestURI string              `json:"request_uri"`
	Proto      string              `json:"proto"`
	ProtoMajor int                 `json:"proto_major"`
	ProtoMinor int                 `json:"proto_minor"`
}

// InspectPayload is the flat sniff metadata plus the bounded body prefix.
// Zoraxy sends the body prefix with the one sniff call when the plugin
// declared dynamic_capture_sniff_body_kb and the request has a body.
type InspectPayload struct {
	ClientIPVerified bool `json:"-"` // transport peer, not a forwarded claim
	ClientIPChecked  bool `json:"-"` // ingress-owned; cannot be supplied over the wire
	SniffRequest
	// ClientIPClaimed is set only by service ingress, never accepted over IPC.
	ClientIPClaimed string `json:"-"`
	BodyIncluded    bool   `json:"body_included,omitempty"`
	Body            []byte `json:"body"`
	BodyTruncated   bool   `json:"body_truncated"`
	ProtocolVersion int    `json:"protocol_version,omitempty"`
	RouteID         string `json:"route_id,omitempty"`
	HostHeader      string `json:"-"` // Host as it was sent; Host then holds the name Zoraxy routes by
	HeadCut         bool   `json:"-"` // the call was too long to read; only its first fields and the client are known
}

type InspectResult struct {
	Action  string `json:"action"`
	Status  int    `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
	EventID string `json:"event_id,omitempty"`
}

// What comes before the body has its own limits. Web servers usually stop at
// 8 to 32 KiB, Zoraxy only at 1 MiB, and the rules read all of it: a long
// cookie takes them more time than a body of the same size.
const (
	maxHead        = 32 << 10 // for the address, and for all headers together
	maxMethod      = 32
	headerOverhead = 32 // per header, as HTTP/2 counts them (RFC 9113, 6.5.2)
)

// HeadStatus is the refusal for a request with a method, address or headers
// too long to check, or without an address: 400, 414 or 431, otherwise 0. The caller answers with it
// as a decision. As an error of the call it would open a way around the WAF:
// Zoraxy forwards a request whenever a call fails.
func (p InspectPayload) HeadStatus() int {
	size := len("Host") + max(len(p.Host), len(p.HostHeader)) + headerOverhead
	for k, values := range p.Header {
		for _, v := range values {
			size += len(k) + len(v) + headerOverhead
		}
	}
	switch {
	case p.HeadCut, size > maxHead:
		return 431
	case p.RequestURI == "", !isToken(p.Method): // "CONNECT  HTTP/1.1" has no address
		return 400
	case len(p.RequestURI) > maxHead:
		return 414
	}
	return 0
}

// DecodeInspectPayload decodes one inspection request. Unknown fields are
// ignored so the core can add metadata without breaking older plugins, but
// trailing data, unsupported protocol versions and malformed requests fail.
// A call longer than max is no error either (HeadStatus): max leaves room for
// every request within the limits above, with its body.
func DecodeInspectPayload(r io.Reader, max int64) (InspectPayload, error) {
	var p InspectPayload
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return p, fmt.Errorf("read payload: %w", err)
	}
	if int64(len(data)) > max {
		return cutPayload(data, r), nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&p); err != nil {
		return InspectPayload{}, fmt.Errorf("decode payload: %w", err)
	}
	if dec.More() {
		return InspectPayload{}, errors.New("trailing data after payload")
	}
	if _, err := dec.Token(); err != io.EOF {
		return InspectPayload{}, errors.New("trailing data after payload")
	}
	if p.ProtocolVersion < 0 || p.ProtocolVersion > ProtocolVersion {
		return InspectPayload{}, fmt.Errorf("unsupported protocol_version %d", p.ProtocolVersion)
	}
	return p, nil
}

// cutPayload keeps what the start of a call that is too long tells about the
// request, and the client and the host behind the headers. It reads the call to
// its end without storing it: Zoraxy takes an answer for certain only once it
// got rid of its call.
func cutPayload(start []byte, rest io.Reader) InspectPayload {
	p := firstFields(start)
	p.HeadCut = true
	// Quotes inside a value are escaped, so this is always the field itself.
	const clientPart = 4 << 10
	marker, window, chunk := []byte(`"remote_addr":"`), start, make([]byte, 32<<10)
	for {
		n, err := rest.Read(chunk)
		window = append(window, chunk[:n]...)
		if i := bytes.Index(window, marker); i >= 0 && (len(window)-i > clientPart || err != nil) {
			end := firstFields(append([]byte("{"), window[i:min(len(window), i+clientPart)]...))
			p.RemoteAddr, p.ClientIP = end.RemoteAddr, end.ClientIP
			p.Host, p.RequestURI = cmp.Or(p.Host, end.Host), cmp.Or(p.RequestURI, end.RequestURI)
			_, _ = io.Copy(io.Discard, rest)
			return p
		} else if i < 0 {
			i = max(0, len(window)-len(marker))
			window = append(window[:0:0], window[i:]...)
		}
		if err != nil {
			return p
		}
	}
}

// firstFields decodes the fields of a call one by one, up to the first one
// that is incomplete. Of an incomplete host or address it keeps the start:
// Zoraxy, too, finds the host by the part before the colon.
func firstFields(data []byte) (p InspectPayload) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		return p
	}
	for {
		key, err := dec.Token()
		if err != nil {
			return p
		}
		at := int(dec.InputOffset())
		var value any = new(json.RawMessage)
		switch key {
		case "method":
			value = &p.Method
		case "hostname", "host":
			value = &p.Host
		case "url", "request_uri":
			value = &p.RequestURI
		case "remote_addr":
			value = &p.RemoteAddr
		case "client_ip":
			value = &p.ClientIP
		}
		if dec.Decode(value) != nil {
			switch start := textStart(data[at:]); value {
			case any(&p.Host):
				p.Host = start
			case any(&p.RequestURI):
				p.RequestURI, _, _ = strings.Cut(start, "?")
			}
			return p
		}
	}
}

// textStart decodes the first KiB of a text value without an end (:"/path?…).
// Less than that is no use: half a host name is another host.
func textStart(raw []byte) (text string) {
	raw, ok := bytes.CutPrefix(raw, []byte(`:"`))
	if !ok || len(raw) < 1<<10 {
		return ""
	}
	raw = raw[:1<<10]
	// The last escape (\u0026) may be cut in the middle.
	for cut := range len(`\u0026`) {
		if json.Unmarshal([]byte(`"`+string(raw[:len(raw)-cut])+`"`), &text) == nil {
			break
		}
	}
	return text
}

// isToken reports whether s is a non-empty RFC 9110 token.
func isToken(s string) bool {
	if s == "" || len(s) > maxMethod {
		return false
	}
	for _, c := range s {
		if c > 0x7e || c <= 0x20 || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, c) {
			return false
		}
	}
	return true
}

// ParseConfigureArgs reads the -configure payload Zoraxy passes on start,
// accepting both "-configure=<json>" and "-configure <json>".
func ParseConfigureArgs(args []string) (*ConfigureSpec, error) {
	var raw string
	found := false
	for i, a := range args {
		if strings.HasPrefix(a, "-configure=") {
			raw, found = strings.TrimPrefix(a, "-configure="), true
			break
		}
		if a == "-configure" {
			if i+1 >= len(args) {
				return nil, errors.New("missing value after -configure")
			}
			raw, found = args[i+1], true
			break
		}
	}
	if !found {
		return nil, errors.New("no -configure flag found")
	}
	var spec ConfigureSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return nil, fmt.Errorf("parse -configure: %w", err)
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", spec.Port)
	}
	return &spec, nil
}

// Sniff status codes of Zoraxy's dynamic capture protocol (zoraxy_plugin.ControlStatusCode).
const (
	SniffAccept = 200 // plugin takes the request over (never used by the WAF)
	SniffSkip   = 501 // let Zoraxy route the request normally
	SniffDeny   = 286 // Zoraxy answers the client with X-Zoraxy-Deny-Status
)
