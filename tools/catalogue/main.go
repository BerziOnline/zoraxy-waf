// catalogue-tool prepares and signs local files only. It has no network client.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
)

func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("input exceeds size limit")
	}
	return b, nil
}
func write(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: catalogue-tool prepare|sign [flags]; use -h for each command")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := fs.String("out", "", "new output file (never overwritten)")
	input := fs.String("input", "", "baseline catalogue (prepare) or complete payload (sign)")
	hash := fs.String("approve-sha256", "", "SHA-256 of the exact reviewed input bytes")
	key := fs.String("key", "", "pinned base64 approval public key file (prepare) or PKCS8 Ed25519 private PEM (sign)")
	artifact := fs.String("artifact", "", "approved proposal + exact diff file")
	grant := fs.String("approval", "", "signed intake approval envelope file")
	audience := fs.String("audience", "", "expected broker approval audience")
	version := fs.Int64("version", 0, "new monotonic catalogue version")
	expires := fs.Int64("expires", 0, "expiry as Unix seconds, at most 30 days")
	keyID := fs.String("key-id", "", "operator catalogue trust-key ID")
	name := fs.String("name", "", "reviewer-curated name for a new service only")
	homepage := fs.String("homepage", "", "reviewer-curated HTTPS homepage for a new service only")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" || *input == "" || *key == "" || len(*hash) != 64 || len(fs.Args()) != 0 {
		return errors.New("input, key, out and exact approve-sha256 required")
	}
	b, err := read(*input, community.MaxCatalogueBytes)
	if err != nil {
		return err
	}
	kb, err := read(*key, 16384)
	if err != nil {
		return err
	}
	now := time.Now()
	switch args[0] {
	case "prepare":
		a, err := read(*artifact, 8192)
		if err != nil {
			return err
		}
		g, err := read(*grant, 4096)
		if err != nil {
			return err
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
		if err != nil {
			return err
		}
		var identity []profiles.Profile
		if *name != "" || *homepage != "" {
			var artifact community.ApprovedArtifact
			if json.Unmarshal(a, &artifact) != nil || *name == "" || *homepage == "" {
				return errors.New("new service needs both name and homepage")
			}
			identity = []profiles.Profile{{SchemaVersion: 1, ID: artifact.Proposal.Service, Name: *name, Homepage: *homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{}}}
		}
		payload, err := community.PrepareCatalogue(b, a, g, *hash, *audience, pub, *version, now, *expires, identity...)
		if err != nil {
			return err
		}
		if err = write(*out, payload); err != nil {
			return err
		}
		fmt.Println("Prepared; NOT signed or published. Review the entire replacement catalogue and every removal before signing.")
		fmt.Println("Payload SHA-256:", community.SHA256(payload))
	case "sign":
		if !profiles.ValidID(*keyID) {
			return errors.New("valid key-id required")
		}
		block, rest := pem.Decode(kb)
		if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
			return errors.New("one PKCS8 PEM required")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		private, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return errors.New("Ed25519 key required")
		}
		sig, err := community.SignCatalogue(b, *hash, private, now)
		if err != nil {
			return err
		}
		headers, _ := json.MarshalIndent(map[string]string{"X-WAF-Catalogue-Key": *keyID, "X-WAF-Catalogue-Signature": base64.StdEncoding.EncodeToString(sig)}, "", "  ")
		if err = write(*out, headers); err != nil {
			return err
		}
		fmt.Println("Signed local header file. Serve the exact input bytes over HTTPS with these headers only after separate publication approval. Nothing was published.")
	default:
		return errors.New("unknown command")
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
