package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
)

// The maintainer's one-step flow: catalogue-tool <package.json>.
//
// The package (waf-review-package/v1) holds the proposals waiting in the
// intake, withdrawals to decide, the published catalogue and the current
// publisher list. The tool asks once per item, signs the approvals and
// rejections, builds the next catalogue on this device, runs the attack test
// and signs the catalogue after one final yes. Everything is signed in the same
// run that showed it, so nothing has to be copied between commands. The answer
// (waf-review-answer/v1) is written next to the package; whoever runs the
// community service sends it on. Nothing is sent from here.

const (
	packageSchema = "waf-review-package/v1"
	answerSchema  = "waf-review-answer/v1"
	configName    = "zoraxy-waf-catalogue-tool.json"
	maxItems      = 64
)

// emptyBaseline is the catalogue before anything was published.
var emptyBaseline = []byte(`{"issued_at":0,"profiles":[],"schema":"waf-profile-catalogue/v2","version":0}`)

type reviewItem struct {
	Issue     int                   `json:"issue,omitempty"`
	Artifact  json.RawMessage       `json:"artifact,omitempty"`
	Challenge json.RawMessage       `json:"challenge,omitempty"`
	Recommend string                `json:"recommend,omitempty"`
	Name      string                `json:"name,omitempty"`
	Homepage  string                `json:"homepage,omitempty"`
	Withdraw  *community.Withdrawal `json:"withdraw,omitempty"`
	Note      string                `json:"note"`
}

// signedCatalogue is a catalogue as the community service serves and accepts it.
type signedCatalogue struct {
	Payload   string `json:"payload"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type reviewPackage struct {
	Schema     string                      `json:"schema"`
	Created    int64                       `json:"created"`
	Publishers community.PublisherEnvelope `json:"publishers"`
	Published  *signedCatalogue            `json:"published"`
	Items      []reviewItem                `json:"items"`
}

type reviewAnswer struct {
	Schema     string           `json:"schema"`
	Approvals  []string         `json:"approvals"`
	Rejections []string         `json:"rejections"`
	Catalogue  *signedCatalogue `json:"catalogue"`
}

type keySet struct {
	dir       string
	rootID    string
	root      ed25519.PublicKey
	publisher ed25519.PrivateKey
}

// toolConfig only remembers where the key folder is.
type toolConfig struct {
	Keys string `json:"keys"`
}

// anchorName is the tool's memory, kept in the key folder so it is backed up
// with the keys: the exact catalogue signed last with them and the publisher
// list it was signed under. A run builds on that catalogue, or on a strictly
// newer one from a key on the current list; never on anything older.
const anchorName = "last-signed.json"

type anchor struct {
	Version     int64  `json:"catalogue_version"`
	SHA256      string `json:"catalogue_sha256"`
	Payload     string `json:"catalogue"`
	ListVersion int64  `json:"list_version"`
	ListSHA256  string `json:"list_sha256"`
}

func loadAnchor(dir string) (*anchor, error) {
	b, err := read(filepath.Join(dir, anchorName), 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a anchor
	var head struct {
		Version int64 `json:"version"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&a) != nil || community.SHA256([]byte(a.Payload)) != a.SHA256 || json.Unmarshal([]byte(a.Payload), &head) != nil || head.Version != a.Version || a.Version < 1 || a.ListVersion < 1 || len(a.ListSHA256) != 64 {
		return nil, errors.New("not a valid record")
	}
	return &a, nil
}

// listFloor is the newest publisher list your key folder knows: from the
// record and from every publishers*.json there (keygen writes publishers.json;
// publishers keeps publishers-v<N>.json next to the root key). Fail closed: a
// list file that cannot be read or is not signed by your root key, or two
// different lists under the same version, stop the run.
func listFloor(k keySet, last *anchor) (int64, string, error) {
	version, hash := int64(0), ""
	seen := map[int64]string{}
	if last != nil {
		version, hash = last.ListVersion, last.ListSHA256
		seen[version] = hash
	}
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return 0, "", err
	}
	for _, d := range entries {
		name := d.Name()
		if !strings.HasPrefix(name, "publishers") || !strings.HasSuffix(name, ".json") {
			continue
		}
		b, err := read(filepath.Join(k.dir, name), 1<<16)
		if err != nil {
			return 0, "", fmt.Errorf("%s cannot be read (%v)", name, err)
		}
		e, err := community.ParsePublishers(b)
		if err == nil {
			_, err = e.Verify(map[string]ed25519.PublicKey{k.rootID: k.root})
		}
		if err != nil {
			return 0, "", fmt.Errorf("%s is not a publisher list signed by your root key", name)
		}
		h := listSHA256(e)
		if other, ok := seen[e.List.Version]; ok && other != h {
			return 0, "", fmt.Errorf("there are two different publisher lists v%d (one is %s)", e.List.Version, name)
		}
		seen[e.List.Version] = h
		if e.List.Version > version {
			version, hash = e.List.Version, h
		}
	}
	return version, hash, nil
}

// replaceFile writes a new private file in the same folder, flushes it and
// renames it over path: an existing path (or a link placed there) is never
// opened for writing, and a crash leaves the old or the new content.
func replaceFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".catalogue-tool-*.json")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	syncDir(dir)
	return nil
}

// rememberedKeyFolder is the key folder the dialog uses, or "" when none is
// remembered. A config that exists but cannot be read is an error.
func rememberedKeyFolder() (string, error) {
	cfgPath, err := configFile()
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(cfgPath); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	b, err := os.ReadFile(cfgPath)
	var cfg *toolConfig
	if err != nil || json.Unmarshal(b, &cfg) != nil || cfg == nil || cfg.Keys == "" {
		return "", fmt.Errorf("%s cannot be read: nothing written", cfgPath)
	}
	return cfg.Keys, nil
}

// lockFolder keeps a second run from using the same key folder at the same
// time (both would build on the same record). The lock ends with the process.
func lockFolder(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".catalogue-tool.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another catalogue-tool run is using this key folder")
		}
		return nil, fmt.Errorf("cannot lock the key folder (%v)", err)
	}
	return f, nil
}

// saveRecord writes last-signed.json (a variable so a test can make it fail).
var saveRecord = func(path string, a anchor) error { return saveJSON(path, a) }

// syncDir makes a new or renamed entry in dir durable (best effort).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(path, append(b, '\n'))
}

// loadKeys reads the key folder keygen made: the root key's public half from
// public-keys.txt (the root private key is not needed here) and the publisher
// private key.
func loadKeys(dir string) (keySet, error) {
	k := keySet{dir: dir}
	text, err := read(filepath.Join(dir, "public-keys.txt"), 4096)
	if err != nil {
		return k, errors.New("public-keys.txt is missing")
	}
	for _, line := range strings.Split(string(text), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "root key (id ")
		id, key, found := strings.Cut(rest, "): ")
		b, err := base64.StdEncoding.DecodeString(key)
		if ok && found && err == nil && len(b) == ed25519.PublicKeySize && profiles.ValidID(id) {
			k.rootID, k.root = id, b
		}
	}
	if k.root == nil {
		return k, errors.New("public-keys.txt names no root key")
	}
	if k.publisher, err = privateKey(filepath.Join(dir, "publisher-ed25519.pem")); err != nil {
		return k, errors.New("publisher-ed25519.pem is missing or not a key")
	}
	return k, nil
}

// cleanPath accepts a typed path or a folder dragged into the terminal
// ('…' quotes, backslash-escaped spaces, file:// URLs, ~/).
func cleanPath(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	} else if strings.Contains(s, `\`) {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	if u, err := url.Parse(s); err == nil && u.Scheme == "file" && (u.Host == "" || u.Host == "localhost") {
		s = u.Path
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, rest)
		}
	}
	return s
}

func configFile() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, configName), nil
}

// keys returns the remembered key folder's keys, or asks for the folder once
// and remembers it for the next run.
func keys(in *bufio.Reader, out io.Writer) (keySet, error) {
	cfgPath, err := configFile()
	if err != nil {
		return keySet{}, err
	}
	var cfg toolConfig
	if b, err := os.ReadFile(cfgPath); err == nil && json.Unmarshal(b, &cfg) == nil && cfg.Keys != "" {
		k, err := loadKeys(cfg.Keys)
		if err == nil {
			return k, nil
		}
		fmt.Fprintf(out, "The remembered key folder %s cannot be used: %v.\n", plain(cfg.Keys), err)
	}
	for range 3 {
		fmt.Fprint(out, "Where is your key folder (the one keygen made)? Type the path or drag the folder here, then press Enter: ")
		line, err := in.ReadString('\n')
		if strings.TrimSpace(line) == "" && err != nil {
			break
		}
		dir := cleanPath(line)
		if dir == "" {
			fmt.Fprintln(out, "Not usable: no folder given.")
			continue
		}
		if st, err := os.Stat(dir); err == nil && !st.IsDir() {
			dir = filepath.Dir(dir)
		}
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		k, err := loadKeys(dir)
		if err != nil {
			fmt.Fprintf(out, "Not usable: %v.\n", err)
			continue
		}
		if err := saveJSON(cfgPath, toolConfig{Keys: dir}); err == nil {
			fmt.Fprintf(out, "Remembered: %s\n", plain(dir))
		} else {
			fmt.Fprintln(out, "Could not remember the folder; you will be asked again next time.")
		}
		return k, nil
	}
	return keySet{}, errors.New("no usable key folder: nothing signed")
}

// ask returns one of the allowed answers (yes, no and later count as y, n and l).
func ask(in *bufio.Reader, out io.Writer, question, allowed string) (byte, error) {
	for {
		// An answer counts only to a question that was shown.
		if _, err := fmt.Fprint(out, question+" "); err != nil {
			return 0, fmt.Errorf("the question could not be shown (%v): nothing signed or written", err)
		}
		line, err := in.ReadString('\n')
		a := strings.ToLower(strings.TrimSpace(line))
		switch a {
		case "yes":
			a = "y"
		case "no":
			a = "n"
		case "later":
			a = "l"
		}
		if len(a) == 1 && strings.Contains(allowed, a) {
			return a[0], nil
		}
		if err != nil {
			return 0, errors.New("input ended: nothing signed or written")
		}
		fmt.Fprintf(out, "Please answer one of: %s\n", strings.Join(strings.Split(allowed, ""), ", "))
	}
}

// verifyPublished checks that the catalogue the package calls published is
// signed by a key on a publisher list your root key signed.
func verifyPublished(c signedCatalogue, k keySet, now time.Time) (community.Catalogue, error) {
	cat, err := community.ValidateCataloguePayload([]byte(c.Payload), now)
	if err != nil {
		return cat, err
	}
	listed, err := cat.Publishers.Verify(map[string]ed25519.PublicKey{k.rootID: k.root})
	if err != nil {
		return cat, errors.New("its publisher list is not signed by your root key")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if key := listed[c.KeyID]; err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(community.CatalogueSchema+"\n"), c.Payload...), sig) {
		return cat, errors.New("it is not signed by a key on its publisher list")
	}
	return cat, nil
}

// shownRune is the allow-list for package text: printable ASCII, Latin
// letters with accents, common dashes and quotes, the euro sign. Everything
// else (control and format characters, terminal escapes, bidi overrides,
// invisible letters) could hide or fake lines of this dialog or text that
// admins later see.
func shownRune(r rune) bool {
	return r >= 0x20 && r <= 0x7e || r >= 0xa1 && r <= 0x24f && r != 0xad || r >= 0x2010 && r <= 0x2027 || r == 0x20ac
}

// plain shows package text with every character outside the allow-list
// replaced by "?".
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if !shownRune(r) {
			return '?'
		}
		return r
	}, s)
}

// shown: a signed text is refused rather than shown masked.
func shown(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !shownRune(r) }) < 0
}

// noteText is the package author's free text: one line, at most 160 characters.
func noteText(s string) string {
	s = strings.Join(strings.Fields(plain(s)), " ")
	if len([]rune(s)) > 160 {
		s = string([]rune(s)[:160]) + "…"
	}
	return s
}

// withVersion sets the catalogue version of a prepared payload and checks
// that nothing else changed.
func withVersion(payload []byte, v int64, now time.Time) ([]byte, error) {
	var c community.Catalogue
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, err
	}
	c.Version = v
	b, err := community.CanonicalJSON(c)
	if err != nil {
		return nil, err
	}
	var before, after map[string]any
	for _, x := range []struct {
		b []byte
		m *map[string]any
	}{{payload, &before}, {b, &after}} {
		dec := json.NewDecoder(bytes.NewReader(x.b))
		dec.UseNumber()
		if err := dec.Decode(x.m); err != nil {
			return nil, err
		}
	}
	before["version"] = after["version"]
	if !reflect.DeepEqual(before, after) {
		return nil, errors.New("setting the version would change more than the version")
	}
	if _, err := community.ValidateCataloguePayload(b, now); err != nil {
		return nil, err
	}
	return b, nil
}

func listSHA256(e community.PublisherEnvelope) string {
	b, _ := community.CanonicalJSON(e.List)
	return community.SHA256(b)
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n  ") + "\n"
}

func review(path string, stdin io.Reader, out io.Writer) error {
	in := bufio.NewReader(stdin)
	b, err := read(path, 1<<20)
	if err != nil {
		return err
	}
	var p reviewPackage
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.More() || p.Schema != packageSchema || len(p.Items) < 1 || len(p.Items) > maxItems {
		return errors.New("this is not a review package")
	}
	// One decision per proposal: a repeated issue, proposal or nonce could
	// get an approval and a rejection signed for the same thing.
	seen := map[string]bool{}
	for _, it := range p.Items {
		if it.Recommend != "" && it.Recommend != "approve" && it.Recommend != "reject" {
			return errors.New("this is not a review package")
		}
		var ch community.Challenge
		if it.Challenge != nil && json.Unmarshal(it.Challenge, &ch) != nil {
			return errors.New("this is not a review package")
		}
		for _, key := range []string{fmt.Sprint("issue ", it.Issue), "fingerprint " + ch.Fingerprint, "nonce " + ch.Nonce} {
			if it.Withdraw == nil && seen[key] {
				return fmt.Errorf("the package names the same proposal twice (%s): nothing signed", plain(key))
			}
			seen[key] = true
		}
	}
	k, err := keys(in, out)
	if err != nil {
		return err
	}
	lock, err := lockFolder(k.dir)
	if err != nil {
		return fmt.Errorf("%v: nothing signed", err)
	}
	defer lock.Close()
	last, err := loadAnchor(k.dir)
	if err != nil {
		return fmt.Errorf("%s in your key folder cannot be read (%v): nothing signed. Remove it (do not restore an older copy): the tool then asks which catalogue to build on", anchorName, err)
	}
	now := time.Now()
	listed, err := p.Publishers.Verify(map[string]ed25519.PublicKey{k.rootID: k.root})
	if err != nil {
		return errors.New("the publisher list in this package is not signed by your root key: nothing signed")
	}
	listHash := listSHA256(p.Publishers)
	floor, floorHash, err := listFloor(k, last)
	if err != nil {
		return fmt.Errorf("your key folder: %v: nothing signed", err)
	}
	if p.Publishers.List.Version < floor || p.Publishers.List.Version == floor && listHash != floorHash {
		return fmt.Errorf("the package carries publisher list v%d, but your key folder knows list v%d: nothing signed", p.Publishers.List.Version, floor)
	}
	myID := ""
	for id, pub := range listed {
		if pub.Equal(k.publisher.Public()) {
			myID = id
		}
	}
	if myID == "" {
		return errors.New("your publisher key is not on the publisher list in this package: nothing signed")
	}
	// The catalogue this run builds on: the one you signed last (kept in the
	// key folder), or a strictly newer one from a key on the current list.
	// Anything older the package offers is not used.
	chain, state := emptyBaseline, "starts a new catalogue"
	if last != nil {
		chain, state = []byte(last.Payload), fmt.Sprintf("builds on catalogue v%d, the one you signed last", last.Version)
	}
	if p.Published != nil {
		cat, err := verifyPublished(*p.Published, k, now)
		if err != nil {
			return fmt.Errorf("the published catalogue in this package does not verify (%w): nothing signed", err)
		}
		embedded, _ := cat.Publishers.Verify(map[string]ed25519.PublicKey{k.rootID: k.root})
		if current := listed[p.Published.KeyID]; current == nil || !current.Equal(embedded[p.Published.KeyID]) || cat.Publishers.List.Version > p.Publishers.List.Version {
			return fmt.Errorf("the published catalogue v%d is signed by %s, which is not on the current publisher list: nothing signed", cat.Version, plain(p.Published.KeyID))
		}
		offered := fmt.Sprintf("catalogue v%d of %s, signed by %s", cat.Version, time.Unix(cat.IssuedAt, 0).Format("2006-01-02 15:04"), plain(p.Published.KeyID))
		switch {
		case last != nil && community.SHA256([]byte(p.Published.Payload)) == last.SHA256:
		case last == nil:
			fmt.Fprintf(out, "Your key folder has no record of a catalogue you signed (first use with these keys, or the record was removed).\nThe package offers %s.\n", offered)
			if a, err := ask(in, out, "Is that the newest catalogue you know of? [y/n]", "yn"); err != nil || a != 'y' {
				return errors.New("baseline not confirmed: nothing signed")
			}
			chain, state = []byte(p.Published.Payload), "builds on "+offered
		case cat.Version > last.Version:
			fmt.Fprintf(out, "The package offers %s: newer than v%d, the one you signed last with this key folder (so it was signed elsewhere).\n", offered, last.Version)
			if a, err := ask(in, out, "Build on it? [y/n]", "yn"); err != nil || a != 'y' {
				return errors.New("baseline not confirmed: nothing signed")
			}
			chain, state = []byte(p.Published.Payload), "builds on "+offered
		case cat.Version == last.Version:
			fmt.Fprintf(out, "There are two different catalogues v%d: the package offers %s; you signed another one.\n", cat.Version, offered)
			a, err := ask(in, out, "Build on the offered one? [y = offered / n = yours]", "yn")
			if err != nil {
				return err
			}
			if a == 'y' {
				chain, state = []byte(p.Published.Payload), "builds on "+offered
			}
		default:
			state += fmt.Sprintf(" – not published yet: the package shows the older v%d as published (not used)", cat.Version)
		}
	} else if last != nil {
		state += " – not published yet: the package says nothing is published"
	} else {
		fmt.Fprintln(out, "Your key folder has no record of a catalogue you signed, and the package says nothing is published.")
		if a, err := ask(in, out, "Start a new, empty catalogue? [y/n]", "yn"); err != nil || a != 'y' {
			return errors.New("baseline not confirmed: nothing signed")
		}
	}
	var head struct {
		Version  int64              `json:"version"`
		Profiles []profiles.Profile `json:"profiles"`
	}
	json.Unmarshal(chain, &head)
	version := head.Version
	// One signed catalogue is one version step, however many changes it
	// holds: a catalogue built on an older state can never outrank the newest.
	baseVersion := version
	fmt.Fprintf(out, "Review package from %s: %d item(s); %s. Signing as %s under publisher list v%d.\n\n", time.Unix(p.Created, 0).Format("2006-01-02 15:04"), len(p.Items), state, myID, p.Publishers.List.Version)

	answer := reviewAnswer{Schema: answerSchema, Approvals: []string{}, Rejections: []string{}}
	withdrawn := 0
	for i, it := range p.Items {
		fmt.Fprintf(out, "[%d/%d] ", i+1, len(p.Items))
		var said []string
		if it.Recommend != "" {
			said = append(said, "recommends "+it.Recommend)
		}
		if t := noteText(it.Note); t != "" {
			said = append(said, t)
		}
		note := ""
		if len(said) > 0 {
			note = "  Note: " + strings.Join(said, " – ") + "\n"
		}
		switch {
		case it.Withdraw != nil && it.Artifact == nil && it.Challenge == nil && it.Issue == 0:
			w := *it.Withdraw
			field, variant := w.Argument, w.Protocol
			if field == "" {
				field = "whole request"
			}
			if variant == "" {
				variant = "none"
			}
			fmt.Fprintf(out, "Withdraw from %s: %s %s, field %s, protocol variant %s, rules %v.\n  Reason shown to admins: %s\n%s", plain(w.Service), plain(w.Method), plain(w.Path), plain(field), plain(variant), w.Rules, plain(w.Reason), note)
			if !shown(w.Service + w.Method + w.Path + w.Argument + w.Protocol + w.Reason) {
				fmt.Fprint(out, "  It contains characters that cannot be shown. It stays open.\n\n")
				continue
			}
			next, err := community.WithdrawLine(chain, community.SHA256(chain), w, p.Publishers, version+1, now)
			if err != nil {
				fmt.Fprintf(out, "  Cannot be applied (%v). It stays open.\n\n", err)
				continue
			}
			var after struct {
				Profiles []profiles.Profile `json:"profiles"`
			}
			json.Unmarshal(next, &after)
			if before, _ := json.Marshal(head.Profiles); func() bool { b, _ := json.Marshal(after.Profiles); return bytes.Equal(before, b) }() {
				fmt.Fprintln(out, "  No catalogue entry has this line: withdrawing only tells admins to remove it where they still have it (for example a line the plugin ships).")
			}
			a, err := ask(in, out, "  Withdraw this line? [y/n]", "yn")
			if err != nil {
				return err
			}
			if a == 'y' {
				chain, version, withdrawn = next, version+1, withdrawn+1
				json.Unmarshal(chain, &head)
			}
		case it.Withdraw == nil && it.Issue > 0 && it.Artifact != nil && it.Challenge != nil:
			art, ch, err := community.CheckApprovalRequest(it.Artifact, it.Challenge, now)
			expired := false
			if err != nil {
				// A proposal past its deadline can still be rejected (removed
				// from the intake), never approved.
				if _, fp, perr := community.Preview(art.Proposal); perr == nil && ch.Fingerprint == fp && ch.Expires > 0 && ch.Expires <= now.Unix() {
					expired = true
				} else {
					fmt.Fprintf(out, "Issue #%d cannot be decided (%v). Skipped.\n\n", it.Issue, err)
					continue
				}
			}
			line := art.Diff.AddException
			if expired {
				line = profiles.Exception{Rules: art.Proposal.Rules, Method: art.Proposal.Method, Path: art.Proposal.Path, Argument: art.Proposal.Argument, Protocol: art.Proposal.Protocol, TargetClass: art.Proposal.TargetClass}
			}
			field := line.Argument
			if field == "" {
				field = "whole request"
			}
			fmt.Fprintf(out, "Issue #%d: %s %s %s, field %s, rules %v (%s)", it.Issue, plain(art.Proposal.Service), plain(line.Method), plain(line.Path), plain(field), line.Rules, plain(line.TargetClass))
			if line.Protocol != "" {
				fmt.Fprintf(out, ", protocol variant %s", plain(line.Protocol))
			}
			fmt.Fprintf(out, ", on top of version %d.\n", art.Proposal.ProfileVersion)
			if line.Reason != "" {
				fmt.Fprintf(out, "  Reason shown to admins: %s\n", plain(line.Reason))
			}
			service := art.Proposal.Service
			_, bundled := profiles.Get(service)
			var identity []profiles.Profile
			if !expired && !bundled && !slices.ContainsFunc(head.Profiles, func(p profiles.Profile) bool { return p.ID == service }) {
				fmt.Fprintf(out, "  New app: %s (%s)\n", plain(it.Name), plain(it.Homepage))
				identity = []profiles.Profile{{SchemaVersion: 1, ID: service, Name: it.Name, Homepage: it.Homepage, Detect: profiles.Detect{Paths: []string{}}, Methods: json.RawMessage(`"website"`), Exceptions: []profiles.Exception{}}}
			}
			fmt.Fprint(out, note)
			approvable := !expired
			switch {
			case expired:
				fmt.Fprintln(out, "  Its deadline has passed: it can only be rejected (removed from the intake) or left.")
			case !shown(art.Proposal.Service + line.Method + line.Path + line.Argument + line.Protocol + line.TargetClass + line.Reason):
				approvable = false
				fmt.Fprintln(out, "  It contains characters that cannot be shown plainly.")
			case identity != nil && (it.Name == "" || !strings.HasPrefix(it.Homepage, "https://") || !shown(it.Name+it.Homepage)):
				approvable = false
				fmt.Fprintln(out, "  The package names no usable app name and HTTPS homepage for this new app.")
			default:
				if preview, err := community.PreviewAddition(chain, it.Artifact, now); err != nil {
					approvable = false
					fmt.Fprintf(out, "  Cannot be added to the catalogue (%v).\n", err)
				} else if report, err := attackTest(preview, service, func(string) bool { return true }); err != nil {
					approvable = false
					fmt.Fprintf(out, "  %v\n", err)
				} else {
					fmt.Fprint(out, indent(report))
				}
			}
			question, allowed := "  Approve? [y = approve / n = reject / l = later]", "ynl"
			if !approvable {
				question, allowed = "  Reject? [n = reject / l = later]", "nl"
			}
			a, err := ask(in, out, question, allowed)
			if err != nil {
				return err
			}
			switch a {
			case 'y':
				env, err := community.SignApproval(it.Artifact, it.Challenge, it.Issue, ch.DiffHash, k.publisher, time.Now())
				if err != nil {
					fmt.Fprintf(out, "  Cannot be signed (%v). It stays open.\n\n", err)
					continue
				}
				next, err := community.PrepareCatalogue(chain, it.Artifact, env, community.SHA256(chain), ch.Audience, p.Publishers, version+1, now, identity...)
				if err != nil {
					return fmt.Errorf("issue #%d: %w; nothing written", it.Issue, err)
				}
				answer.Approvals = append(answer.Approvals, string(env))
				chain, version = next, version+1
				json.Unmarshal(chain, &head)
			case 'n':
				env, err := community.SignRejection(it.Challenge, it.Issue, ch.Fingerprint, k.publisher, time.Now())
				if err != nil {
					fmt.Fprintf(out, "  Cannot be signed (%v). It stays open.\n\n", err)
					continue
				}
				answer.Rejections = append(answer.Rejections, string(env))
			}
		default:
			return fmt.Errorf("item %d is neither a proposal nor a withdrawal", i+1)
		}
		fmt.Fprintln(out)
	}
	changed := len(answer.Approvals)+withdrawn > 0
	if !changed && len(answer.Rejections) == 0 {
		fmt.Fprintln(out, "Nothing to sign. Nothing was written.")
		return nil
	}
	summary := fmt.Sprintf("%d approved, %d rejected, %d withdrawn", len(answer.Approvals), len(answer.Rejections), withdrawn)
	if changed && version > baseVersion+1 {
		if chain, err = withVersion(chain, baseVersion+1, now); err != nil {
			return fmt.Errorf("the new catalogue cannot be built (%w): nothing written", err)
		}
		version = baseVersion + 1
	}
	if changed {
		// Every entry must pass: older plugin builds offer entries without
		// running the attack test themselves.
		report, err := attackPayload(chain, now, func(string) bool { return true })
		if err != nil {
			return fmt.Errorf("the new catalogue cannot be signed (%w): nothing written", err)
		}
		fmt.Fprint(out, "The new catalogue:\n"+indent(report))
		summary += fmt.Sprintf("; new catalogue v%d", version)
	}
	a, err := ask(in, out, "Result: "+summary+". Sign and write the answer file? [y/n]", "yn")
	if err != nil {
		return err
	}
	if a != 'y' {
		fmt.Fprintln(out, "No answer file written; nothing from this run can be sent.")
		return nil
	}
	if changed {
		sig, err := community.SignCatalogue(chain, community.SHA256(chain), myID, k.publisher, time.Now())
		if err != nil {
			return err
		}
		answer.Catalogue = &signedCatalogue{Payload: string(chain), KeyID: myID, Signature: base64.StdEncoding.EncodeToString(sig)}
	}
	result, err := json.MarshalIndent(answer, "", " ")
	if err != nil {
		return err
	}
	target := strings.TrimSuffix(path, ".json") + "-signed.json"
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("%s already exists: nothing written. If you did not send it yet and the last run did not end with \"Done\", delete it and run again", target)
	}
	// The answer file first (new file only, flushed), then the record. If the
	// record cannot be written, the answer is removed again. (A crash between
	// the two leaves an answer the record does not know; the next run then
	// stops at the existing file and says so.)
	if err := write(target, append(result, '\n')); err != nil {
		return fmt.Errorf("cannot write %s (%w): nothing written", target, err)
	}
	syncDir(filepath.Dir(target))
	if changed {
		if err := saveRecord(filepath.Join(k.dir, anchorName), anchor{Version: version, SHA256: community.SHA256(chain), Payload: string(chain), ListVersion: p.Publishers.List.Version, ListSHA256: listHash}); err != nil {
			if rerr := os.Remove(target); rerr != nil {
				return fmt.Errorf("could not record catalogue v%d in your key folder (%w), and %s could not be removed: delete it, do not send it", version, err, target)
			}
			syncDir(filepath.Dir(target))
			return fmt.Errorf("could not record catalogue v%d in your key folder (%w): nothing written", version, err)
		}
	}
	fmt.Fprintf(out, "Done. Send this file back to whoever prepared the package:\n  %s\nNothing was sent from here.\n", target)
	return nil
}
