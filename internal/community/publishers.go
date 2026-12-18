package community

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"zoraxy-waf-plugin/internal/profiles"
)

// PublishersSchema is the signing domain of the publisher list. A plugin pins
// only the maintainer's root key. The root key signs this list, and every key
// on it may sign catalogues and answer intake issues. The list travels inside
// each catalogue, so adding or removing a publisher needs nothing from the
// installations.
const PublishersSchema = "waf-profile-publishers/v1"

// MaxPublishers bounds the list; the community service applies the same bound.
const MaxPublishers = 8

// PublisherList maps a publisher id to its raw Ed25519 public key (base64).
// A newer version replaces an older one; no plugin goes back to an older
// version, so a removed publisher stays removed.
type PublisherList struct {
	Schema     string            `json:"schema"`
	Version    int64             `json:"version"`
	Publishers map[string]string `json:"publishers"`
}

// PublisherEnvelope is a publisher list with the root key's signature.
type PublisherEnvelope struct {
	List      PublisherList `json:"list"`
	RootKey   string        `json:"root_key"`
	Signature string        `json:"signature"`
}

func (l PublisherList) keys() (map[string]ed25519.PublicKey, bool) {
	if l.Schema != PublishersSchema || l.Version < 1 || l.Version > 1000000000 || len(l.Publishers) < 1 || len(l.Publishers) > MaxPublishers {
		return nil, false
	}
	out := map[string]ed25519.PublicKey{}
	for id, k := range l.Publishers {
		b, err := base64.StdEncoding.DecodeString(k)
		if !profiles.ValidID(id) || err != nil || len(b) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(b) != k {
			return nil, false
		}
		out[id] = b
	}
	return out, true
}

func signatureBytes(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil && len(b) == ed25519.SignatureSize && base64.StdEncoding.EncodeToString(b) == s
}

// wellFormed checks the shape only; Verify checks the root signature.
func (e PublisherEnvelope) wellFormed() bool {
	_, ok := e.List.keys()
	_, sig := signatureBytes(e.Signature)
	return ok && sig && profiles.ValidID(e.RootKey)
}

// Verify checks the root key's signature and returns the publisher keys.
func (e PublisherEnvelope) Verify(roots map[string]ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	root := roots[e.RootKey]
	keys, ok := e.List.keys()
	sig, sigOK := signatureBytes(e.Signature)
	if !ok || !sigOK || !profiles.ValidID(e.RootKey) || len(root) != ed25519.PublicKeySize {
		return nil, ErrCatalogue
	}
	b, err := canonical(e.List)
	if err != nil || !ed25519.Verify(root, append([]byte(PublishersSchema+"\n"), b...), sig) {
		return nil, ErrCatalogue
	}
	return keys, nil
}

// ParsePublishers reads a signed publisher list file (shape only; plugins
// check the root signature).
func ParsePublishers(b []byte) (PublisherEnvelope, error) {
	var e PublisherEnvelope
	if strictJSON(b, &e, 8192) != nil || !e.wellFormed() {
		return PublisherEnvelope{}, errors.New("not a signed publisher list")
	}
	return e, nil
}

// SignPublishers signs a publisher list with the root key.
func SignPublishers(l PublisherList, rootID string, root ed25519.PrivateKey) (PublisherEnvelope, error) {
	l.Schema = PublishersSchema
	if _, ok := l.keys(); !ok || !profiles.ValidID(rootID) || len(root) != ed25519.PrivateKeySize {
		return PublisherEnvelope{}, errors.New("publisher list: 1 to 8 publishers with valid ids and Ed25519 public keys, version 1 or higher, and a valid root key id")
	}
	b, err := canonical(l)
	if err != nil {
		return PublisherEnvelope{}, err
	}
	return PublisherEnvelope{List: l, RootKey: rootID, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(root, append([]byte(PublishersSchema+"\n"), b...)))}, nil
}
