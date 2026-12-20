package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
)

// proposalItem builds an intake proposal for new-service with its challenge,
// as the community service writes them into the issue.
func proposalItem(t *testing.T, issue int, argument string) reviewItem {
	t.Helper()
	p := community.Proposal{Schema: community.ProposalSchema, Service: "new-service", Kind: "exception", Rules: []int{942100}, TargetClass: "sqli", Argument: argument, Method: "POST", Path: "/api/*/posts"}
	_, fp, err := community.Preview(p)
	if err != nil {
		t.Fatal(err)
	}
	change := community.ApprovedChange{Schema: "waf-profile-change/v1", Service: p.Service, NextVersion: 1, AddException: profiles.Exception{Rules: p.Rules, Method: p.Method, Path: p.Path, Argument: p.Argument, TargetClass: p.TargetClass, Reason: "This narrowly scoped exception requires explicit administrator review."}}
	diff, _ := community.CanonicalJSON(change)
	artifact, _ := community.CanonicalJSON(community.ApprovedArtifact{Proposal: p, Diff: change})
	challenge, _ := community.CanonicalJSON(community.Challenge{Schema: "waf-profile-approval/v1", Audience: "test-instance", Fingerprint: fp, DiffHash: community.SHA256(append([]byte("waf-profile-change/v1\n"), diff...)), Nonce: fmt.Sprintf("%032x", issue), Expires: time.Now().Unix() + 3600})
	return reviewItem{Issue: issue, Artifact: artifact, Challenge: challenge, Recommend: "approve", Name: "New Service", Homepage: "https://service.example", Note: "reproduced with the real app"}
}

func writePackage(t *testing.T, path string, p reviewPackage) string {
	t.Helper()
	p.Schema, p.Created = packageSchema, time.Now().Unix()
	b, err := json.Marshal(p)
	if err != nil || os.WriteFile(path, b, 0600) != nil {
		t.Fatal("package", err)
	}
	return path
}

func readAnswer(t *testing.T, path string) reviewAnswer {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var a reviewAnswer
	if err = json.Unmarshal(b, &a); err != nil || a.Schema != answerSchema {
		t.Fatalf("answer: %v %s", err, b)
	}
	return a
}

func grantSigned(t *testing.T, envelope, domain string, key ed25519.PublicKey) community.ApprovalGrant {
	t.Helper()
	var e community.ApprovalEnvelope
	if err := json.Unmarshal([]byte(envelope), &e); err != nil {
		t.Fatal(err)
	}
	g, _ := community.CanonicalJSON(e.Grant)
	sig, _ := base64.StdEncoding.DecodeString(e.Signature)
	if !ed25519.Verify(key, append([]byte(domain+"\n"), g...), sig) {
		t.Fatalf("%s not signed by the publisher key", domain)
	}
	return e.Grant
}

// One run decides every item and signs exactly what it showed: the folder is
// asked once (dragged into the terminal: quoted, with spaces) and remembered,
// an approval and a rejection are signed, the catalogue is built here and
// signed after the final yes. A second package withdraws the line on top of
// the catalogue the first answer published.
func TestDialogDecidesEveryItemAndSignsInOneRun(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "Example Keys", "publisher keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	k, err := loadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.publisher.Public().(ed25519.PublicKey)
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	list, err := community.ParsePublishers(lb)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	approve, reject := proposalItem(t, 7, "json.message"), proposalItem(t, 8, "json.title")
	// Without a name and homepage for the new app, item 8 can only be rejected
	// or left for later.
	reject.Recommend, reject.Name, reject.Homepage = "reject", "", ""
	// A tampered note must not be able to clear or fake lines of the dialog.
	reject.Note = "x\x1b[2K\rApprove? [y]\u202e"
	pkg := writePackage(t, filepath.Join(work, "package-1.json"), reviewPackage{Publishers: list, Items: []reviewItem{reject, approve}})
	var out bytes.Buffer
	input := "'" + dir + "' \ny\nn\ny\ny\n"
	signedFrom := time.Now().Unix() // the run signs after this; a slow machine must not fail the window check
	if err := review(pkg, strings.NewReader(input), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	if strings.ContainsAny(text, "\x1b\r\u202e") {
		t.Fatalf("package text reached the terminal unfiltered:\n%q", text)
	}
	for _, want := range []string{"Remembered: " + dir, "Note: recommends reject – x?[2K?Approve? [y]?", "Issue #7: new-service POST /api/*/posts, field json.message", "New app: New Service (https://service.example)", "Note: recommends approve – reproduced with the real app", "Attack test: passed", "The package names no usable app name and HTTPS homepage for this new app.", "Reject? [n = reject / l = later]", "Result: 1 approved, 1 rejected, 0 withdrawn; new catalogue v1", "Done. Send this file back to whoever prepared the package:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	answer := readAnswer(t, strings.TrimSuffix(pkg, ".json")+"-signed.json")
	if len(answer.Approvals) != 1 || len(answer.Rejections) != 1 || answer.Catalogue == nil || answer.Catalogue.KeyID != "publisher-1" {
		t.Fatalf("%+v", answer)
	}
	if g := grantSigned(t, answer.Approvals[0], "waf-profile-approval/v1", pub); g.IssueNumber != 7 {
		t.Fatalf("approval of issue %d", g.IssueNumber)
	}
	var ch community.Challenge
	json.Unmarshal(reject.Challenge, &ch)
	if g := grantSigned(t, answer.Rejections[0], "waf-profile-rejection/v1", pub); g.IssueNumber != 8 || g.Expires < max(ch.Expires, signedFrom+community.RejectionWindow) {
		t.Fatalf("a rejection is valid as long as its challenge and at least seven days: %+v", g)
	}
	state := filepath.Join(t.TempDir(), "state.json")
	verifier, err := community.OpenCatalogueVerifier(state, map[string]ed25519.PublicKey{k.rootID: k.root}, 1)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(answer.Catalogue.Signature)
	cat, err := verifier.VerifyAndRemember([]byte(answer.Catalogue.Payload), answer.Catalogue.KeyID, sig)
	if err != nil || cat.Version != 1 || len(cat.Profiles) != 1 || cat.Profiles[0].Name != "New Service" || cat.Profiles[0].Homepage != "https://service.example" || len(cat.Profiles[0].Exceptions) != 1 || cat.Profiles[0].Exceptions[0].Argument != "json.message" {
		t.Fatalf("a plugin must accept the catalogue: %+v %v", cat, err)
	}

	// Second package: withdraw the line; the folder is not asked again.
	w := community.Withdrawal{Service: "new-service", Method: "POST", Path: "/api/*/posts", Argument: "json.message", Rules: []int{942100}, Reason: "The app evaluates this field as a template."}
	// Two withdrawals in one run are one version step.
	w2 := w
	w2.Argument = "json.unused"
	pkg2 := writePackage(t, filepath.Join(work, "package-2.json"), reviewPackage{Publishers: list, Published: answer.Catalogue, Items: []reviewItem{{Withdraw: &w, Note: "attack path found"}, {Withdraw: &w2}}})
	out.Reset()
	if err := review(pkg2, strings.NewReader("y\ny\ny\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if text := out.String(); strings.Contains(text, "Where is your key folder") || !strings.Contains(text, "builds on catalogue v1, the one you signed last") || !strings.Contains(text, "Withdraw from new-service: POST /api/*/posts, field json.message, protocol variant none, rules [942100]") {
		t.Fatalf("second run:\n%s", text)
	}
	answer2 := readAnswer(t, strings.TrimSuffix(pkg2, ".json")+"-signed.json")
	sig, _ = base64.StdEncoding.DecodeString(answer2.Catalogue.Signature)
	cat, err = verifier.VerifyAndRemember([]byte(answer2.Catalogue.Payload), answer2.Catalogue.KeyID, sig)
	if err != nil || cat.Version != 2 || len(cat.Withdrawn) != 2 || len(answer2.Approvals)+len(answer2.Rejections) != 0 {
		t.Fatalf("withdrawal: %+v %v", cat, err)
	}
	verifier.Close()

	// A package with an unknown recommendation is not a review package.
	bad := writePackage(t, filepath.Join(work, "bad.json"), reviewPackage{Publishers: list, Items: []reviewItem{{Withdraw: &w, Recommend: "approve\x1b"}}})
	out.Reset()
	if err := review(bad, strings.NewReader(""), &out); err == nil || err.Error() != "this is not a review package" || out.Len() != 0 {
		t.Fatalf("unknown recommendation: %v %q", err, out.String())
	}

	// After signing v2, whatever older state a package claims, the run builds
	// on v2 from the key folder.
	for name, c := range map[string]struct {
		published *signedCatalogue
		want      string
	}{"nothing published": {nil, "builds on catalogue v2, the one you signed last – not published yet: the package says nothing is published."}, "older catalogue": {answer.Catalogue, "builds on catalogue v2, the one you signed last – not published yet: the package shows the older v1 as published (not used)."}} {
		p := writePackage(t, filepath.Join(work, strings.ReplaceAll(name, " ", "-")+".json"), reviewPackage{Publishers: list, Published: c.published, Items: []reviewItem{proposalItem(t, 9, "json.body")}})
		out.Reset()
		if err := review(p, strings.NewReader("l\n"), &out); err != nil || !strings.Contains(out.String(), c.want) {
			t.Fatalf("%s: %v\n%s", name, err, out.String())
		}
	}
	// A different catalogue under the same version is only used if you say so.
	fork := strings.Replace(answer2.Catalogue.Payload, `"withdrawn":[`, `"withdrawn":[`, 1)
	var forked community.Catalogue
	json.Unmarshal([]byte(fork), &forked)
	forked.IssuedAt--
	fb, _ := community.CanonicalJSON(forked)
	other2 := &signedCatalogue{Payload: string(fb), KeyID: "publisher-1", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.publisher, append([]byte(community.CatalogueSchema+"\n"), fb...)))}
	p := writePackage(t, filepath.Join(work, "fork.json"), reviewPackage{Publishers: list, Published: other2, Items: []reviewItem{proposalItem(t, 9, "json.body")}})
	out.Reset()
	if err := review(p, strings.NewReader("n\nl\n"), &out); err != nil || !strings.Contains(out.String(), "There are two different catalogues v2") || !strings.Contains(out.String(), "builds on catalogue v2, the one you signed last.") {
		t.Fatalf("fork: %v\n%s", err, out.String())
	}
	// A newer catalogue signed elsewhere is only used after you confirm it.
	var v3 community.Catalogue
	json.Unmarshal([]byte(answer2.Catalogue.Payload), &v3)
	v3.Version = 3
	b3, _ := community.CanonicalJSON(v3)
	newer := &signedCatalogue{Payload: string(b3), KeyID: "publisher-1", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.publisher, append([]byte(community.CatalogueSchema+"\n"), b3...)))}
	p = writePackage(t, filepath.Join(work, "newer.json"), reviewPackage{Publishers: list, Published: newer, Items: []reviewItem{proposalItem(t, 9, "json.body")}})
	out.Reset()
	if err := review(p, strings.NewReader("n\n"), &out); err == nil || !strings.Contains(out.String(), "newer than v2, the one you signed last with this key folder") {
		t.Fatalf("newer: %v\n%s", err, out.String())
	}
	// A second run on the same key folder at the same time is refused.
	held, err := lockFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	p = writePackage(t, filepath.Join(work, "parallel.json"), reviewPackage{Publishers: list, Published: answer2.Catalogue, Items: []reviewItem{proposalItem(t, 9, "json.body")}})
	if err := review(p, strings.NewReader("y\n"), &out); err == nil || !strings.Contains(err.Error(), "another catalogue-tool run") {
		t.Fatalf("parallel run: %v", err)
	}
	held.Close()
	// A broken record in the key folder stops the run.
	rec := filepath.Join(dir, anchorName)
	good, _ := os.ReadFile(rec)
	os.WriteFile(rec, []byte("{"), 0600)
	p = writePackage(t, filepath.Join(work, "broken.json"), reviewPackage{Publishers: list, Published: answer2.Catalogue, Items: []reviewItem{proposalItem(t, 9, "json.body")}})
	if err := review(p, strings.NewReader("y\n"), &out); err == nil || !strings.Contains(err.Error(), anchorName+" in your key folder cannot be read") {
		t.Fatalf("broken record: %v", err)
	}
	os.WriteFile(rec, good, 0600)
	// The same proposal twice is refused before any question.
	twice := writePackage(t, filepath.Join(work, "twice.json"), reviewPackage{Publishers: list, Published: answer2.Catalogue, Items: []reviewItem{approve, approve}})
	if err := review(twice, strings.NewReader("y\nn\ny\n"), &out); err == nil || !strings.Contains(err.Error(), "same proposal twice") {
		t.Fatalf("duplicate: %v", err)
	}

	// Saying no at the end, or deciding nothing, writes nothing.
	other := w
	other.Argument = "json.other"
	for name, input := range map[string]string{"final-no": "y\nn\n", "nothing": "n\n"} {
		p := writePackage(t, filepath.Join(work, name+".json"), reviewPackage{Publishers: list, Published: answer2.Catalogue, Items: []reviewItem{{Withdraw: &other}}})
		out.Reset()
		if err := review(p, strings.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(strings.TrimSuffix(p, ".json") + "-signed.json"); !os.IsNotExist(err) || !strings.Contains(out.String(), "ritten") {
			t.Fatalf("%s must write nothing:\n%s", name, out.String())
		}
	}
}

// A package whose publisher list or published catalogue your root key did not
// sign is refused before any question.
func TestDialogRefusesWhatYourRootKeyDidNotSign(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	k, _ := loadKeys(dir)
	_, other, _ := ed25519.GenerateKey(nil)
	pub := base64.StdEncoding.EncodeToString(k.publisher.Public().(ed25519.PublicKey))
	foreign, err := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": pub}}, "root-1", other)
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	own, _ := community.ParsePublishers(lb)
	payload, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 1, IssuedAt: time.Now().Unix() - 5, Profiles: []profiles.Profile{}, Publishers: foreign})
	fake := &signedCatalogue{Payload: string(payload), KeyID: "publisher-1", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.publisher, append([]byte(community.CatalogueSchema+"\n"), payload...)))}
	item := proposalItem(t, 7, "json.message")
	// A catalogue on the right list whose bytes changed after signing.
	good, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 3, IssuedAt: time.Now().Unix() - 5, Profiles: []profiles.Profile{}, Publishers: own})
	changed := strings.Replace(string(good), `"version":3`, `"version":4`, 1)
	tampered := &signedCatalogue{Payload: changed, KeyID: "publisher-1", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.publisher, append([]byte(community.CatalogueSchema+"\n"), good...)))}
	for name, p := range map[string]reviewPackage{
		"list":      {Publishers: foreign, Items: []reviewItem{item}},
		"published": {Publishers: own, Published: fake, Items: []reviewItem{item}},
		"tampered":  {Publishers: own, Published: tampered, Items: []reviewItem{item}},
	} {
		path := writePackage(t, filepath.Join(t.TempDir(), name+".json"), p)
		var out bytes.Buffer
		err := review(path, strings.NewReader("'"+dir+"'\ny\ny\n"), &out)
		if err == nil || !strings.Contains(err.Error(), "nothing signed") || strings.Contains(out.String(), "Approve?") {
			t.Fatalf("%s: %v\n%s", name, err, out.String())
		}
	}
}

// A catalogue signed by a publisher the root key has since removed is never a
// baseline, whatever its version: the maintainer would sign its content on.
func TestDialogRefusesABaselineFromARemovedPublisher(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	k, _ := loadKeys(dir)
	root, _ := privateKey(filepath.Join(dir, "root-ed25519.pem"))
	leakedPub, leaked, _ := ed25519.GenerateKey(nil)
	mine := base64.StdEncoding.EncodeToString(k.publisher.Public().(ed25519.PublicKey))
	old, _ := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": mine, "publisher-x": base64.StdEncoding.EncodeToString(leakedPub)}}, "root-1", root)
	current, _ := community.SignPublishers(community.PublisherList{Version: 2, Publishers: map[string]string{"publisher-1": mine}}, "root-1", root)
	payload, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 999999, IssuedAt: time.Now().Unix() - 5, Profiles: []profiles.Profile{}, Publishers: old})
	published := &signedCatalogue{Payload: string(payload), KeyID: "publisher-x", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(leaked, append([]byte(community.CatalogueSchema+"\n"), payload...)))}
	path := writePackage(t, filepath.Join(t.TempDir(), "p.json"), reviewPackage{Publishers: current, Published: published, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	var out bytes.Buffer
	err := review(path, strings.NewReader(dir+"\ny\ny\n"), &out)
	if err == nil || !strings.Contains(err.Error(), "not on the current publisher list") || strings.Contains(out.String(), "Approve?") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	// Rolling the list back to v1 (which still names publisher-x) is refused
	// as soon as the signed list v2 lies in the key folder, before any
	// catalogue was signed under it.
	b2, _ := json.Marshal(current)
	if err := os.WriteFile(filepath.Join(dir, "publishers-v2.json"), b2, 0600); err != nil {
		t.Fatal(err)
	}
	path = writePackage(t, filepath.Join(t.TempDir(), "rolled-back.json"), reviewPackage{Publishers: old, Published: published, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	out.Reset()
	if err := review(path, strings.NewReader("y\ny\n"), &out); err == nil || !strings.Contains(err.Error(), "publisher list v1, but your key folder knows list v2") || strings.Contains(out.String(), "Approve?") {
		t.Fatalf("rolled-back list: %v\n%s", err, out.String())
	}
	// Without a record, a catalogue signed by a current key is only used after
	// you confirm it as the newest you know of.
	mineV3, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 3, IssuedAt: time.Now().Unix() - 5, Profiles: []profiles.Profile{}, Publishers: current})
	path = writePackage(t, filepath.Join(t.TempDir(), "no-record.json"), reviewPackage{Publishers: current, Published: &signedCatalogue{Payload: string(mineV3), KeyID: "publisher-1", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.publisher, append([]byte(community.CatalogueSchema+"\n"), mineV3...)))}, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	out.Reset()
	if err := review(path, strings.NewReader("n\n"), &out); err == nil || !strings.Contains(out.String(), "has no record of a catalogue you signed") || !strings.Contains(out.String(), "offers catalogue v3 of") {
		t.Fatalf("no record: %v\n%s", err, out.String())
	}
}

// A new publisher list written anywhere also lands in the key folder, so the
// dialog refuses the older list right away.
func TestNewPublisherListStaysInTheKeyFolder(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	elsewhere := filepath.Join(t.TempDir(), "publishers-new.json")
	if _, err := stdout(t, func() error {
		return run([]string{"publishers", "-root", filepath.Join(dir, "root-ed25519.pem"), "-input", filepath.Join(dir, "publishers.json"), "-add", "publisher-2=" + base64.StdEncoding.EncodeToString(pub), "-out", elsewhere})
	}); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(elsewhere)
	b, err := os.ReadFile(filepath.Join(dir, "publishers-v2.json"))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("copy in the key folder: %v", err)
	}
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	v1, _ := community.ParsePublishers(lb)
	path := writePackage(t, filepath.Join(t.TempDir(), "p.json"), reviewPackage{Publishers: v1, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	var out bytes.Buffer
	if err := review(path, strings.NewReader(dir+"\ny\ny\n"), &out); err == nil || !strings.Contains(err.Error(), "your key folder knows list v2") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// The key folder's lists are read literally and fail closed: a folder name
// with glob characters, an unreadable or foreign list file, or two different
// lists under one version.
func TestListFloorReadsTheKeyFolderLiterallyAndFailsClosed(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys[offline] *")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	k, err := loadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := privateKey(filepath.Join(dir, "root-ed25519.pem"))
	mine := base64.StdEncoding.EncodeToString(k.publisher.Public().(ed25519.PublicKey))
	v2, _ := community.SignPublishers(community.PublisherList{Version: 2, Publishers: map[string]string{"publisher-1": mine}}, "root-1", root)
	b2, _ := json.Marshal(v2)
	os.WriteFile(filepath.Join(dir, "publishers-v2.json"), b2, 0600)
	if v, h, err := listFloor(k, nil); err != nil || v != 2 || h != listSHA256(v2) {
		t.Fatalf("floor in a folder with glob characters: %d %v", v, err)
	}
	other, _ := community.SignPublishers(community.PublisherList{Version: 2, Publishers: map[string]string{"publisher-1": mine, "publisher-9": mine}}, "root-1", root)
	bo, _ := json.Marshal(other)
	for name, content := range map[string][]byte{"publishers-conflict.json": bo, "publishers-broken.json": []byte("{")} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, content, 0600)
		if _, _, err := listFloor(k, nil); err == nil || !strings.Contains(err.Error(), name) && !strings.Contains(err.Error(), "two different") {
			t.Fatalf("%s: %v", name, err)
		}
		os.Remove(p)
	}
	// Two different lists below the newest one are a conflict too.
	v3, _ := community.SignPublishers(community.PublisherList{Version: 3, Publishers: map[string]string{"publisher-1": mine}}, "root-1", root)
	b3, _ := json.Marshal(v3)
	os.WriteFile(filepath.Join(dir, "publishers-v3.json"), b3, 0600)
	os.WriteFile(filepath.Join(dir, "publishers-v2-b.json"), bo, 0600)
	if _, _, err := listFloor(k, nil); err == nil || !strings.Contains(err.Error(), "two different publisher lists v2") {
		t.Fatalf("conflict below the newest list: %v", err)
	}
	os.Remove(filepath.Join(dir, "publishers-v2-b.json"))
	unreadable := filepath.Join(dir, "publishers-dir.json")
	os.Mkdir(unreadable, 0700)
	if _, _, err := listFloor(k, nil); err == nil || !strings.Contains(err.Error(), "publishers-dir.json cannot be read") {
		t.Fatalf("unreadable: %v", err)
	}
}

// When the record cannot be written, no answer file is left behind.
func TestNoAnswerWithoutTheRecord(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	list, _ := community.ParsePublishers(lb)
	saveRecord = func(string, anchor) error { return errors.New("disk full") }
	defer func() { saveRecord = func(path string, a anchor) error { return saveJSON(path, a) } }()
	path := writePackage(t, filepath.Join(t.TempDir(), "p.json"), reviewPackage{Publishers: list, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	var out bytes.Buffer
	err := review(path, strings.NewReader(dir+"\ny\ny\ny\n"), &out)
	if err == nil || !strings.Contains(err.Error(), "could not record catalogue v1 in your key folder (disk full): nothing written") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := os.Stat(strings.TrimSuffix(path, ".json") + "-signed.json"); !os.IsNotExist(err) {
		t.Fatal("an answer was left without its record")
	}
}

// With the root key kept elsewhere (for example offline), the copy of a new
// list also lands in the remembered key folder the dialog reads.
func TestNewListReachesTheRememberedKeyFolder(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	offline := t.TempDir()
	os.Rename(filepath.Join(dir, "root-ed25519.pem"), filepath.Join(offline, "root-ed25519.pem"))
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	v1, _ := community.ParsePublishers(lb)
	var out bytes.Buffer
	// First run: remember the key folder (and stop at the first question).
	first := writePackage(t, filepath.Join(t.TempDir(), "first.json"), reviewPackage{Publishers: v1, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	review(first, strings.NewReader(dir+"\nn\n"), &out)
	pub, _, _ := ed25519.GenerateKey(nil)
	if _, err := stdout(t, func() error {
		return run([]string{"publishers", "-root", filepath.Join(offline, "root-ed25519.pem"), "-input", filepath.Join(dir, "publishers.json"), "-add", "publisher-2=" + base64.StdEncoding.EncodeToString(pub), "-out", filepath.Join(t.TempDir(), "v2.json")})
	}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{offline, dir} {
		if _, err := os.Stat(filepath.Join(d, "publishers-v2.json")); err != nil {
			t.Fatalf("copy in %s: %v", d, err)
		}
	}
	path := writePackage(t, filepath.Join(t.TempDir(), "old.json"), reviewPackage{Publishers: v1, Items: []reviewItem{proposalItem(t, 7, "json.message")}})
	out.Reset()
	if err := review(path, strings.NewReader("y\n"), &out); err == nil || !strings.Contains(err.Error(), "your key folder knows list v2") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// withVersion changes the version and nothing else.
func TestWithVersionChangesOnlyTheVersion(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	list, _ := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": pub}}, "root-1", key)
	// A payload as the dialog builds it: a withdrawal whose reason has
	// characters that JSON encoders like to escape.
	w := community.Withdrawal{Service: "new-service", Method: "POST", Path: "/api/*/posts", Argument: "json.message", Rules: []int{942100}, Reason: "The app evaluates this field as a template (“Café” – a<b & c>d)."}
	b, err := community.WithdrawLine(emptyBaseline, community.SHA256(emptyBaseline), w, list, 7, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := withVersion(b, 8, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if want := bytes.Replace(b, []byte(`"version":7`), []byte(`"version":8`), 1); !bytes.Equal(got, want) {
		t.Fatalf("withVersion changed more than the version:\n%s\n%s", b, got)
	}
}

// publishers fails closed on a broken config or a remembered key folder of
// another root key, and writes a copy that is also the output only once.
func TestPublishersFailsClosedOnTheRememberedFolder(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	dir := filepath.Join(t.TempDir(), "keys")
	other := filepath.Join(t.TempDir(), "other")
	for _, d := range []string{dir, other} {
		if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", d}) }); err != nil {
			t.Fatal(err)
		}
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	add := func(out string) error {
		_, err := stdout(t, func() error {
			return run([]string{"publishers", "-root", filepath.Join(dir, "root-ed25519.pem"), "-input", filepath.Join(dir, "publishers.json"), "-add", "publisher-2=" + base64.StdEncoding.EncodeToString(pub), "-out", out})
		})
		return err
	}
	path, _ := configFile()
	os.MkdirAll(filepath.Dir(path), 0700)
	for name, content := range map[string]string{"broken": "{", "null": "null", "empty": "{}", "other root": `{"keys":"` + other + `"}`} {
		os.WriteFile(path, []byte(content), 0600)
		out := filepath.Join(t.TempDir(), "v2.json")
		if err := add(out); err == nil {
			t.Fatalf("%s config: accepted", name)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s config: output written", name)
		}
	}
	os.Remove(path)
	os.Symlink(filepath.Join(cfg, "missing.json"), path)
	if err := add(filepath.Join(t.TempDir(), "v2.json")); err == nil {
		t.Fatal("dangling config link counts as no config")
	}
	os.Remove(path)
	// The output named as the key-folder copy, given relative to the working
	// directory: written once, no error.
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(filepath.Dir(dir))
	if err := add(filepath.Join("keys", "publishers-v2.json")); err != nil {
		t.Fatalf("output equal to the copy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "publishers-v2.json")); err != nil {
		t.Fatal(err)
	}
}

func TestWithVersionRefusesWhenMoreWouldChange(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	list, _ := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": pub}}, "root-1", key)
	b, _ := community.CanonicalJSON(community.Catalogue{Schema: community.CatalogueSchema, Version: 7, IssuedAt: time.Now().Unix() - 5, Profiles: []profiles.Profile{}, Publishers: list})
	extra := bytes.Replace(b, []byte(`"version":7`), []byte(`"version":7,"zz":1`), 1)
	if _, err := withVersion(extra, 8, time.Now()); err == nil || !strings.Contains(err.Error(), "more than the version") {
		t.Fatalf("a field the catalogue type drops must be noticed: %v", err)
	}
}

func TestShownTextIsAnAllowList(t *testing.T) {
	for _, s := range []string{"“Café” – 5 €", "The app evaluates this field."} {
		if !shown(s) {
			t.Errorf("%q must be shown", s)
		}
	}
	for _, s := range []string{"a\nb", "x\U000e0049", "x\ufe0f", "x\u3164", "x\u2800", "x\u202e", "x\u00ad", "x\u00a0", "x\x1b[2K"} {
		if shown(s) {
			t.Errorf("%q must not be shown", s)
		}
	}
}

// A proposal past its deadline can only be rejected (removed from the intake).
func TestDialogOffersOnlyRejectionPastTheDeadline(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "keys")
	if _, err := stdout(t, func() error { return run([]string{"keygen", "-dir", dir}) }); err != nil {
		t.Fatal(err)
	}
	lb, _ := os.ReadFile(filepath.Join(dir, "publishers.json"))
	list, _ := community.ParsePublishers(lb)
	item := proposalItem(t, 7, "json.message")
	var ch community.Challenge
	json.Unmarshal(item.Challenge, &ch)
	ch.Expires = time.Now().Unix() - 10
	item.Challenge, _ = community.CanonicalJSON(ch)
	path := writePackage(t, filepath.Join(t.TempDir(), "late.json"), reviewPackage{Publishers: list, Items: []reviewItem{item}})
	var out bytes.Buffer
	if err := review(path, strings.NewReader(dir+"\ny\ny\nn\ny\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if text := out.String(); !strings.Contains(text, "Its deadline has passed") || !strings.Contains(text, "Please answer one of: n, l") {
		t.Fatalf("approve must not be offered:\n%s", text)
	}
	k, _ := loadKeys(dir)
	answer := readAnswer(t, strings.TrimSuffix(path, ".json")+"-signed.json")
	if len(answer.Approvals) != 0 || len(answer.Rejections) != 1 || answer.Catalogue != nil {
		t.Fatalf("%+v", answer)
	}
	if g := grantSigned(t, answer.Rejections[0], "waf-profile-rejection/v1", k.publisher.Public().(ed25519.PublicKey)); g.Expires < time.Now().Unix()+community.RejectionWindow-10 || g.Expires > time.Now().Unix()+community.RejectionWindow {
		t.Fatalf("a late rejection is valid for seven days: %d", g.Expires)
	}
}

func TestCleanPathAcceptsTypedAndDraggedFolders(t *testing.T) {
	home, _ := os.UserHomeDir()
	for in, want := range map[string]string{
		"'/home/a/Example Keys/publisher keys' \n": "/home/a/Example Keys/publisher keys",
		`"/home/a/b c"`:                  "/home/a/b c",
		`/home/a/Example\ Keys/k` + "\n": "/home/a/Example Keys/k",
		"file:///home/a/b%20c/":          "/home/a/b c/",
		"~/keys":                         filepath.Join(home, "keys"),
		"  /plain/path  ":                "/plain/path",
	} {
		if got := cleanPath(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestDialogAnswersAreTheOnesThePromptShows(t *testing.T) {
	var out bytes.Buffer
	a, err := ask(bufio.NewReader(strings.NewReader("confirm\ndecline\nyes\n")), &out, "Approve? [y/n]", "yn")
	if err != nil || a != 'y' || strings.Count(out.String(), "Approve? [y/n]") != 3 {
		t.Fatalf("answer %q, err %v, output %q: only y/n/l and yes/no/later may count", a, err, out.String())
	}
}
