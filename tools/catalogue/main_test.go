package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
)

// The dialog's final check: a catalogue that would blind a field is never
// signed, however it was produced. Withdrawals are checked the same way, so a
// run can chain several withdrawals to repair failing entries; the report
// lists the entries that fail.
func TestAttackTestRefusesACatalogueThatBlindsAField(t *testing.T) {
	dir := t.TempDir()
	line := func(rules ...int) profiles.Exception {
		return profiles.Exception{Rules: rules, Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "sqli", Reason: "This narrowly scoped exception requires explicit administrator review."}
	}
	notes := profiles.Profile{SchemaVersion: 1, ID: "notes", Name: "Notes", Version: 3, Homepage: "https://notes.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{line(942100), line(942190, 942270, 942360), line(942160, 942350, 942540)}}
	now := time.Now()
	_, list := testPublisher(t, dir)
	payload, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 1, IssuedAt: now.Unix() - 5, Profiles: []profiles.Profile{notes}, Publishers: list})
	if _, err := community.ValidateCataloguePayload(payload, now); err != nil {
		t.Fatalf("a valid catalogue apart from the attack test: %v", err)
	}
	if _, err := attackPayload(payload, now, func(string) bool { return true }); err == nil || !strings.Contains(err.Error(), "no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("must refuse: %v", err)
	}
	other := notes
	other.ID, other.Name = "other-notes", "Other notes"
	both, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 1, IssuedAt: now.Unix() - 5, Profiles: []profiles.Profile{notes, other}, Publishers: list})
	w := community.Withdrawal{Service: "notes", Method: "POST", Path: "/api/notes", Argument: "json.text", Rules: []int{942100}, Reason: "The app evaluates this field since version 9."}
	next, err := community.WithdrawLine(both, community.SHA256(both), w, list, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	report, err := attackPayload(next, now, func(string) bool { return false })
	if err != nil || !strings.Contains(report, "Attack test FAILS for these entries") || !strings.Contains(report, "other-notes: ") {
		t.Fatalf("the report must list the failing entry: %v\n%s", err, report)
	}
}

// Withdrawing the last line of an entry for an app the plugin does not ship
// leaves the entry without lines (its version keeps rising). It offers
// nothing, so it has nothing to test and must not block signing.
func TestWithdrawingTheLastLineKeepsTheCatalogueSignable(t *testing.T) {
	dir := t.TempDir()
	line := profiles.Exception{Rules: []int{942100}, Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "sqli", Reason: "This narrowly scoped exception requires explicit administrator review."}
	notes := profiles.Profile{SchemaVersion: 1, ID: "notes", Name: "Notes", Version: 3, Homepage: "https://notes.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{line}}
	now := time.Now()
	_, list := testPublisher(t, dir)
	base, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 1, IssuedAt: now.Unix() - 5, Profiles: []profiles.Profile{notes}, Publishers: list})
	w := community.Withdrawal{Service: "notes", Method: "POST", Path: "/api/notes", Argument: "json.text", Rules: []int{942100}, Reason: "The app evaluates this field since version 9."}
	next, err := community.WithdrawLine(base, community.SHA256(base), w, list, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	report, err := attackPayload(next, now, func(string) bool { return true })
	if err != nil || !strings.Contains(report, "nothing to test") {
		t.Fatalf("a catalogue whose entry lost its last line must stay signable: %v\n%s", err, report)
	}
}

// Catalogues are signed only in the dialog: the commands that signed or
// prepared one by hand are gone.
func TestNoManualCatalogueCommands(t *testing.T) {
	for _, cmd := range []string{"sign", "prepare", "withdraw"} {
		if err := run([]string{cmd, "-input", "x"}); err == nil || err.Error() != usage {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
}

// TestMain keeps every test away from the real user config and home: the
// tool remembers the key folder in os.UserConfigDir.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "catalogue-tool-test-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// stdout runs fn and returns what it printed.
func stdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = fn()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b), err
}

// testPublisher writes a publisher key (k.pem) whose own list names it
// "test-key" (publishers.json), as keygen would with one key.
func testPublisher(t *testing.T, dir string) (string, community.PublisherEnvelope) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	list, err := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"test-key": base64.StdEncoding.EncodeToString(pub)}}, "test-key", key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := community.CanonicalJSON(list)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyFile := filepath.Join(dir, "k.pem")
	if os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600) != nil || os.WriteFile(filepath.Join(dir, "publishers.json"), b, 0600) != nil {
		t.Fatal("write")
	}
	return keyFile, list
}

// keygen writes the root key, a publisher key and the first publisher list
// once (keys 0600) and prints only public halves.
func TestKeygenCreatesRootAndPublisherOnceAndShowsOnlyPublicHalves(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	text, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(filepath.Join(dir, "public-keys.txt"))
	keys := map[string]ed25519.PrivateKey{}
	for kind, line := range map[string]string{"root": "root key (id root-1): ", "publisher": "publisher key (id publisher-1): "} {
		file := filepath.Join(dir, kind+"-ed25519.pem")
		if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("%s: %v %v", kind, st, err)
		}
		private, err := privateKey(file)
		if err != nil {
			t.Fatal(err)
		}
		keys[kind] = private
		line += base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
		if !strings.Contains(text, line) || !strings.Contains(string(saved), line) {
			t.Fatalf("public key of %s missing:\n%s", kind, text)
		}
		pemText, _ := os.ReadFile(file)
		body := strings.Split(string(pemText), "\n")[1]
		if strings.Contains(text, body) || strings.Contains(string(saved), body) {
			t.Fatalf("private key of %s printed", kind)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	list, err := community.ParsePublishers(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := list.Verify(map[string]ed25519.PublicKey{"root-1": keys["root"].Public().(ed25519.PublicKey)})
	if err != nil || len(got) != 1 || !got["publisher-1"].Equal(keys["publisher"].Public()) {
		t.Fatalf("the first list must name the publisher key, signed by the root key: %v %v", got, err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "root-ed25519.pem"))
	if err := run([]string{"keygen", "-dir", dir}); err == nil {
		t.Fatal("keygen must never overwrite keys")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "root-ed25519.pem")); string(after) != string(before) {
		t.Fatal("root key changed")
	}
}

// The root key adds and removes publishers; each list is one version newer.
func TestPublishersAddsAndRemovesWithTheRootKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "root-ed25519.pem")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	second := filepath.Join(dir, "publishers-2.json")
	add := []string{"publishers", "-root", root, "-input", filepath.Join(dir, "publishers.json"), "-add", "publisher-2=" + base64.StdEncoding.EncodeToString(pub), "-out", second}
	if err := run([]string{"publishers", "-root", filepath.Join(dir, "publisher-ed25519.pem"), "-input", filepath.Join(dir, "publishers.json"), "-add", "publisher-2=" + base64.StdEncoding.EncodeToString(pub), "-out", second}); err == nil {
		t.Fatal("only the root key that signed the list may change it")
	}
	if _, err := stdout(t, func() error { return run(add) }); err != nil {
		t.Fatal(err)
	}
	third := filepath.Join(dir, "publishers-3.json")
	if _, err := stdout(t, func() error {
		return run([]string{"publishers", "-root", root, "-input", second, "-remove", "publisher-1", "-out", third})
	}); err != nil {
		t.Fatal(err)
	}
	rootKey, _ := privateKey(root)
	b, _ := os.ReadFile(third)
	list, err := community.ParsePublishers(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := list.Verify(map[string]ed25519.PublicKey{"root-1": rootKey.Public().(ed25519.PublicKey)})
	if err != nil || list.List.Version != 3 || len(got) != 1 || !got["publisher-2"].Equal(pub) {
		t.Fatalf("version 3 must name only publisher-2: %+v %v", list.List, err)
	}
	if err := run([]string{"publishers", "-root", root, "-input", third, "-remove", "publisher-2", "-out", filepath.Join(dir, "empty.json")}); err == nil {
		t.Fatal("the last publisher cannot be removed")
	}
	if err := run(add); err == nil {
		t.Fatal("publishers must never overwrite a file")
	}
}

func maintainerVectors(t *testing.T) (map[string]any, string) {
	t.Helper()
	b, err := os.ReadFile("../../community/testdata/maintainer-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v, t.TempDir()
}

// approve shows the change, the field totals and the hash; it signs only with
// the hash, and then writes exactly what the broker's own helper writes.
func TestApproveShowsTheChangeAndSignsOnlyWithItsHash(t *testing.T) {
	v, dir := maintainerVectors(t)
	put := func(name, text string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(text), 0600)
		return p
	}
	seed, _ := hex.DecodeString(v["key_seed_hex"].(string))
	der, _ := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
	artifact, challenge, key := put("artifact.json", v["artifact"].(string)), put("challenge.json", v["challenge"].(string)), put("approval.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	out := filepath.Join(dir, "approval-request.json")
	hash := v["approve_diff"].(string)
	text, err := stdout(t, func() error {
		return run([]string{"approve", "-artifact", artifact, "-challenge", challenge, "-issue", "7", "-nothing-published"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Issue #7 asks for new-service: POST /api/*/posts, field json.message, rules [942100]", "new-service v1: 1 community line", "    POST /api/*/posts json.message: shipped [], community [942100] (1 of at most 16)", "Attack test: passed", "Change hash: " + hash, "Not signed."} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("review must not write")
	}
	if err := run([]string{"approve", "-artifact", artifact, "-challenge", challenge, "-issue", "7"}); err == nil {
		t.Fatal("approve must name the published catalogue or say that nothing is published")
	}
	if err := run([]string{"approve", "-artifact", artifact, "-challenge", challenge, "-issue", "7", "-nothing-published", "-approve-diff", strings.Repeat("0", 64), "-key", key, "-out", out}); err == nil {
		t.Fatal("signed another hash")
	}
	if _, err := stdout(t, func() error {
		return run([]string{"approve", "-artifact", artifact, "-challenge", challenge, "-issue", "7", "-nothing-published", "-approve-diff", hash, "-key", key, "-out", out})
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != v["approval"].(string) {
		t.Fatalf("approval differs from the broker helper:\n%s", got)
	}
	rejection := filepath.Join(dir, "rejection-request.json")
	if _, err := stdout(t, func() error {
		return run([]string{"reject", "-challenge", challenge, "-issue", "7", "-reject-fingerprint", v["rejection_fingerprint"].(string), "-key", key, "-out", rejection})
	}); err != nil {
		t.Fatal(err)
	}
	var env community.ApprovalEnvelope
	raw, _ := os.ReadFile(rejection)
	if json.Unmarshal(raw, &env) != nil || env.Grant.Schema != "waf-profile-rejection/v1" || env.Grant.IssueNumber != 7 {
		t.Fatalf("rejection: %s", raw)
	}
}

// A line that together with the published lines would blind a field cannot be
// approved: the review already runs the plugin's attack test.
func TestApproveRefusesALineThatWouldBlindAField(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	reason := "This narrowly scoped exception requires explicit administrator review."
	line := func(rules ...int) profiles.Exception {
		return profiles.Exception{Rules: rules, Method: "POST", Path: "/api/notes", Argument: "json.text", TargetClass: "sqli", Reason: reason}
	}
	catalogue := func(lines ...profiles.Exception) []byte {
		notes := profiles.Profile{SchemaVersion: 1, ID: "notes", Name: "Notes", Version: 2, Homepage: "https://notes.example", Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: lines}
		b, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 2, IssuedAt: now.Unix() - 60, Profiles: []profiles.Profile{notes}})
		return b
	}
	p := community.Proposal{Schema: community.ProposalSchema, Service: "notes", Kind: "exception", Rules: []int{942160, 942350, 942540}, TargetClass: "sqli", Argument: "json.text", Method: "POST", Path: "/api/notes", ProfileVersion: 2}
	_, fp, err := community.Preview(p)
	if err != nil {
		t.Fatal(err)
	}
	change := community.ApprovedChange{Schema: "waf-profile-change/v1", Service: "notes", BaseVersion: 2, NextVersion: 3, AddException: line(942160, 942350, 942540)}
	diff, _ := community.CanonicalJSON(change)
	artifact, _ := community.CanonicalJSON(community.ApprovedArtifact{Proposal: p, Diff: change})
	challenge, _ := community.CanonicalJSON(community.Challenge{Schema: "waf-profile-approval/v1", Audience: "test-instance", Fingerprint: fp, DiffHash: community.SHA256(append([]byte("waf-profile-change/v1\n"), diff...)), Nonce: "1234567890abcdef1234567890abcdef", Expires: now.Unix() + 3600})
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0600)
		return p
	}
	args := []string{"approve", "-artifact", put("artifact.json", artifact), "-challenge", put("challenge.json", challenge), "-issue", "3"}
	if _, err := stdout(t, func() error { return run(append(args, "-catalogue", put("one.json", catalogue(line(942100))))) }); err != nil {
		t.Fatalf("on top of one earlier line the line passes: %v", err)
	}
	_, err = stdout(t, func() error {
		return run(append(args, "-catalogue", put("two.json", catalogue(line(942100), line(942190, 942270, 942360)))))
	})
	if err == nil || !strings.Contains(err.Error(), "not approvable") || !strings.Contains(err.Error(), "no SQL injection attack of the test set is blocked any more") {
		t.Fatalf("approve must refuse: %v", err)
	}
}
