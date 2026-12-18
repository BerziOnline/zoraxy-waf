// catalogue-tool works on local files only; it has no network client.
//
// The maintainer commands run on the maintainer's own device, where the
// private keys stay. The everyday step is catalogue-tool <package>.json
// (dialog.go): one dialog decides every waiting item and signs the result.
// It is the only way this tool signs a catalogue: the key folder keeps the
// record of the catalogue signed last, which every run builds on. keygen
// creates the root key and a publisher key, publishers lets the root key add or
// remove publisher keys, approve and reject answer one intake issue by hand
// (they sign no catalogue). Nothing that fails the plugin's own attack test is
// signed.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"zoraxy-waf-plugin/internal/community"
	"zoraxy-waf-plugin/internal/profiles"
	"zoraxy-waf-plugin/internal/profiles/attackgate"
)

const usage = "usage: catalogue-tool <review package>.json, or catalogue-tool keygen|publishers|approve|reject [flags]; use -h for each command"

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
	// A file that could not be written completely is removed again, so a
	// half-written file never blocks the next try.
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// privateKey reads one PKCS8 Ed25519 private key in PEM form.
func privateKey(path string) (ed25519.PrivateKey, error) {
	kb, err := read(path, 16384)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(kb)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("one PKCS8 PEM required")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("Ed25519 key required")
	}
	return private, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if len(args) == 1 && strings.HasSuffix(args[0], ".json") {
		return review(args[0], os.Stdin, os.Stdout)
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:])
	case "publishers":
		return publishers(args[1:])
	case "approve":
		return approve(args[1:])
	case "reject":
		return reject(args[1:])
	}
	return errors.New(usage)
}

// keygen creates the maintainer keys on this device: the root key (signs only
// the publisher list, used rarely) and a first publisher key (approves intake
// proposals and signs catalogues), plus the first publisher list. Only public
// halves and the signed list ever leave the device.
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dir := fs.String("dir", "", "folder for the new keys (created if missing; existing keys are never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || len(fs.Args()) != 0 {
		return errors.New("usage: catalogue-tool keygen -dir <folder>")
	}
	if err := os.MkdirAll(*dir, 0700); err != nil {
		return err
	}
	names := []string{"root-ed25519.pem", "publisher-ed25519.pem", "publishers.json", "public-keys.txt"}
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(*dir, n)); !os.IsNotExist(err) {
			return fmt.Errorf("%s already exists in %s: keys are never overwritten", n, *dir)
		}
	}
	files, public := map[string][]byte{}, map[string]ed25519.PublicKey{}
	private := map[string]ed25519.PrivateKey{}
	for _, kind := range []string{"root", "publisher"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		files[kind+"-ed25519.pem"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		public[kind], private[kind] = pub, key
	}
	list, err := community.SignPublishers(community.PublisherList{Version: 1, Publishers: map[string]string{"publisher-1": base64.StdEncoding.EncodeToString(public["publisher"])}}, "root-1", private["root"])
	if err != nil {
		return err
	}
	if files["publishers.json"], err = community.CanonicalJSON(list); err != nil {
		return err
	}
	lines := "root key (id root-1): " + base64.StdEncoding.EncodeToString(public["root"]) + "\npublisher key (id publisher-1): " + base64.StdEncoding.EncodeToString(public["publisher"]) + "\n"
	files["public-keys.txt"] = []byte(lines)
	// All files or none: a half-written set would block the next try.
	var written []string
	for _, n := range names {
		if err := write(filepath.Join(*dir, n), files[n]); err != nil {
			for _, w := range written {
				os.Remove(w)
			}
			return err
		}
		written = append(written, filepath.Join(*dir, n))
	}
	fmt.Printf("Created root-ed25519.pem, publisher-ed25519.pem and publishers.json in %s.\n", *dir)
	fmt.Println("Public keys (safe to share; also saved in public-keys.txt):")
	fmt.Print(lines)
	fmt.Println("The root key goes into every plugin's community settings. publishers.json is public: hand it to whoever prepares catalogues.")
	fmt.Println("The two .pem files are the private keys: keep them only on this device and in your own encrypted backup. Never send them.")
	return nil
}

// publishers signs a new version of the publisher list with the root key: one
// publisher key added (-add id=key) or removed (-remove id). Plugins accept a
// catalogue only from a key on its list and never go back to an older list.
func publishers(args []string) error {
	fs := flag.NewFlagSet("publishers", flag.ContinueOnError)
	root := fs.String("root", "", "root private key (PEM)")
	input := fs.String("input", "", "current signed publisher list (publishers.json)")
	add := fs.String("add", "", "publisher to add: <id>=<base64 public key>")
	remove := fs.String("remove", "", "publisher id to remove")
	out := fs.String("out", "", "new file for the signed list (never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *root == "" || *input == "" || *out == "" || (*add == "") == (*remove == "") || len(fs.Args()) != 0 {
		return errors.New("usage: catalogue-tool publishers -root <root key> -input <publishers.json> (-add <id>=<public key> | -remove <id>) -out <new file>")
	}
	key, err := privateKey(*root)
	if err != nil {
		return err
	}
	b, err := read(*input, 8192)
	if err != nil {
		return err
	}
	current, err := community.ParsePublishers(b)
	if err != nil {
		return err
	}
	if _, err := current.Verify(map[string]ed25519.PublicKey{current.RootKey: key.Public().(ed25519.PublicKey)}); err != nil {
		return errors.New("this root key did not sign the current publisher list")
	}
	next := map[string]string{}
	for id, k := range current.List.Publishers {
		next[id] = k
	}
	if *add != "" {
		id, k, ok := strings.Cut(*add, "=")
		if _, exists := next[id]; !ok || exists {
			return errors.New("add: <id>=<base64 public key> with an id not on the list")
		}
		next[id] = k
	} else {
		if _, exists := next[*remove]; !exists || len(next) == 1 {
			return errors.New("remove: an id on the list, and at least one publisher stays")
		}
		delete(next, *remove)
	}
	list, err := community.SignPublishers(community.PublisherList{Version: current.List.Version + 1, Publishers: next}, current.RootKey, key)
	if err != nil {
		return err
	}
	signed, err := community.CanonicalJSON(list)
	if err != nil {
		return err
	}
	// Copies stay next to the root key and in the remembered key folder (if
	// it belongs to this root key) before the output file: from then on the
	// review dialog refuses any older publisher list, before a catalogue is
	// signed under it.
	name := fmt.Sprintf("publishers-v%d.json", list.List.Version)
	folders := []string{filepath.Dir(*root)}
	remembered, err := rememberedKeyFolder()
	if err != nil {
		return err
	}
	if remembered != "" {
		if k, err := loadKeys(remembered); err != nil || !k.root.Equal(key.Public()) {
			return fmt.Errorf("the remembered key folder %s does not hold this root key: nothing written", remembered)
		}
		folders = append(folders, remembered)
	}
	// Every target resolved before the first write (absolute, links
	// resolved); a copy that is also the output is written once, under the
	// folder lock like every copy.
	real := func(p string) (string, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(abs)
	}
	outDir, err := real(filepath.Dir(*out))
	if err != nil {
		return fmt.Errorf("%v: nothing written", err)
	}
	outPath := filepath.Join(outDir, filepath.Base(*out))
	var targets []string
	for _, dir := range folders {
		d, err := real(dir)
		if err != nil {
			return fmt.Errorf("%v: nothing written", err)
		}
		if t := filepath.Join(d, name); !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
	}
	var kept []string
	for _, t := range targets {
		lock, err := lockFolder(filepath.Dir(t))
		if err != nil {
			return fmt.Errorf("%s: %v (written so far: %v)", filepath.Dir(t), err, kept)
		}
		err = write(t, signed)
		lock.Close()
		if err != nil && t != outPath {
			if old, rerr := os.ReadFile(t); rerr == nil && bytes.Equal(old, signed) {
				err = nil
			}
		}
		if err != nil {
			return fmt.Errorf("no copy could be kept as %s (%v); written so far: %v", t, err, kept)
		}
		kept = append(kept, t)
	}
	if !slices.Contains(targets, outPath) {
		if err = write(*out, signed); err != nil {
			return fmt.Errorf("%v; copies already kept: %v", err, kept)
		}
	}
	if remembered == "" {
		fmt.Printf("No key folder of the review dialog is known on this device. Before the next review, put %s into the key folder you review with.\n", name)
	}
	ids := slices.Sorted(maps.Keys(next))
	fmt.Printf("Publisher list v%d: %s. Written to %s. It takes effect with the next catalogue that carries it.\n", list.List.Version, strings.Join(ids, ", "), *out)
	return nil
}

// approve shows one intake proposal with the field totals it leads to and the
// attack test, and signs the approval only with -approve-diff.
func approve(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	artifact := fs.String("artifact", "", "artifact JSON from the intake issue (proposal and exact change)")
	challenge := fs.String("challenge", "", "approval challenge JSON from the intake issue")
	issue := fs.Int("issue", 0, "intake issue number")
	current := fs.String("catalogue", "", "currently published catalogue")
	none := fs.Bool("nothing-published", false, "no catalogue is published yet (instead of -catalogue)")
	hash := fs.String("approve-diff", "", "change hash you reviewed; signs the approval (without it the change is only shown)")
	key := fs.String("key", "", "publisher private key (PEM)")
	out := fs.String("out", "", "new file for the signed approval (never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *artifact == "" || *challenge == "" || *issue < 1 || len(fs.Args()) != 0 || *hash != "" && (*key == "" || *out == "") || (*current == "") == !*none {
		return errors.New("usage: catalogue-tool approve -artifact <file> -challenge <file> -issue <n> (-catalogue <published catalogue> | -nothing-published) [-approve-diff <hash> -key <publisher key> -out <new file>]")
	}
	a, err := read(*artifact, 8192)
	if err != nil {
		return err
	}
	c, err := read(*challenge, 4096)
	if err != nil {
		return err
	}
	var cur []byte
	if *current != "" {
		if cur, err = read(*current, community.MaxCatalogueBytes); err != nil {
			return err
		}
	}
	now := time.Now()
	art, ch, err := community.CheckApprovalRequest(a, c, now)
	if err != nil {
		return err
	}
	line := art.Diff.AddException
	field := line.Argument
	if field == "" {
		field = "whole request"
	}
	// Shown exactly as signed: text that cannot be shown plainly is refused.
	if !shown(art.Proposal.Service + line.Method + line.Path + line.Argument + line.Protocol + line.TargetClass + line.Reason) {
		return errors.New("the proposal contains characters that cannot be shown plainly: not approvable")
	}
	fmt.Printf("Issue #%d asks for %s: %s %s, field %s, rules %v", *issue, art.Proposal.Service, line.Method, line.Path, field, line.Rules)
	if line.Protocol != "" {
		fmt.Printf(", protocol variant %s", line.Protocol)
	}
	fmt.Printf(" (on top of version %d).\nReason shown to admins: %s\n", art.Proposal.ProfileVersion, line.Reason)
	if *none {
		fmt.Println("Nothing published yet: the totals count the lines shipped with the plugin and this line.")
	}
	preview, err := community.PreviewAddition(cur, a, now)
	if err != nil {
		return err
	}
	report, err := attackTest(preview, art.Proposal.Service, func(string) bool { return true })
	if err != nil {
		return fmt.Errorf("not approvable: %w", err)
	}
	fmt.Print(report)
	fmt.Println("Change hash:", ch.DiffHash)
	if *hash == "" {
		fmt.Println("Not signed. To approve exactly this change run again with -approve-diff <change hash> -key <publisher key> -out <new file>.")
		return nil
	}
	private, err := privateKey(*key)
	if err != nil {
		return err
	}
	env, err := community.SignApproval(a, c, *issue, *hash, private, now)
	if err != nil {
		return err
	}
	if err = write(*out, env); err != nil {
		return err
	}
	fmt.Printf("Signed approval written to %s. Nothing was sent: hand this file to whoever runs the broker.\n", *out)
	return nil
}

// reject signs the rejection of one intake issue (the broker then deletes the
// proposal text from the issue).
func reject(args []string) error {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	challenge := fs.String("challenge", "", "approval challenge JSON from the intake issue")
	issue := fs.Int("issue", 0, "intake issue number")
	fp := fs.String("reject-fingerprint", "", "fingerprint of the proposal you reviewed")
	key := fs.String("key", "", "publisher private key (PEM)")
	out := fs.String("out", "", "new file for the signed rejection (never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *challenge == "" || *issue < 1 || *fp == "" || *key == "" || *out == "" || len(fs.Args()) != 0 {
		return errors.New("usage: catalogue-tool reject -challenge <file> -issue <n> -reject-fingerprint <fingerprint> -key <publisher key> -out <new file>")
	}
	c, err := read(*challenge, 4096)
	if err != nil {
		return err
	}
	private, err := privateKey(*key)
	if err != nil {
		return err
	}
	env, err := community.SignRejection(c, *issue, *fp, private, time.Now())
	if err != nil {
		return err
	}
	if err = write(*out, env); err != nil {
		return err
	}
	fmt.Printf("Signed rejection written to %s. Nothing was sent: hand this file to whoever runs the broker.\n", *out)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// attackPayload checks a catalogue payload and runs attackTest on all of it.
func attackPayload(payload []byte, now time.Time, mustPass func(id string) bool) (string, error) {
	cat, err := community.ValidateCataloguePayload(payload, now)
	if err != nil {
		return "", err
	}
	return attackTest(cat, "", mustPass)
}

// attackTest runs the plugin's own attack test on every entry of a catalogue
// (only: one service) and returns what the reviewer checks before signing:
// the catalogue's frame and, per tested request, the rules switched off in its
// field (the same counting as the 16-rule cap). An entry this build ships
// itself is tested with this build's lines (older builds offer it). A failing
// entry mustPass names stops the command; any other failing entry is listed.
func attackTest(cat community.Catalogue, only string, mustPass func(id string) bool) (string, error) {
	var b strings.Builder
	var refused, failing []string
	if only == "" {
		fmt.Fprintf(&b, "Catalogue v%d, %d entries, %d withdrawn lines, publisher list v%d (%s). It stays valid until a newer catalogue replaces it.\n", cat.Version, len(cat.Profiles), len(cat.Withdrawn), cat.Publishers.List.Version, strings.Join(slices.Sorted(maps.Keys(cat.Publishers.List.Publishers)), ", "))
		for _, w := range cat.Withdrawn {
			variant := w.Protocol
			if variant == "" {
				variant = "none"
			}
			fmt.Fprintf(&b, "  withdrawn: %s %s %s %s, protocol variant %s, rules %v – %s\n", plain(w.Service), plain(w.Method), plain(w.Path), plain(w.Argument), plain(variant), w.Rules, plain(w.Reason))
		}
	}
	b.WriteString("Rules switched off per tested field (shipped with the plugin + community lines). Check every field:\n")
	for _, p := range cat.Profiles {
		if only != "" && p.ID != only {
			continue
		}
		fail := func(reason string) {
			if mustPass(p.ID) {
				refused = append(refused, p.ID+": "+reason)
			} else {
				failing = append(failing, p.ID+": "+reason)
			}
		}
		if _, shipped := profiles.Get(p.ID); !shipped && len(p.Exceptions) == 0 {
			fmt.Fprintf(&b, "  %s v%d: no lines\n    nothing to test: every line was withdrawn, the entry offers nothing\n", p.ID, p.Version)
			continue
		}
		offered, added, ok := community.CatalogueLines(p)
		if !ok {
			fail("the entry does not form a valid profile with the plugin's own lines")
			continue
		}
		note := ""
		if _, ok := community.OfferedProfile(p); !ok {
			note = " (this build ships this version itself; older builds offer the entry)"
		}
		count := fmt.Sprintf("%d community lines", len(added))
		if len(added) == 1 {
			count = "1 community line"
		}
		fmt.Fprintf(&b, "  %s v%d: %s%s\n", p.ID, p.Version, count, note)
		if len(added) == 0 {
			b.WriteString("    nothing to test: this build ships every line of the entry itself\n")
			continue
		}
		if err := attackgate.CheckCommunity(context.Background(), offered, added); err != nil {
			fail(err.Error())
			continue
		}
		totals, err := attackgate.Totals(offered, added)
		if err != nil {
			fail(err.Error())
			continue
		}
		for _, t := range totals {
			fmt.Fprintf(&b, "    %s %s %s: shipped %v, community %v (%d of at most %d)\n", t.Method, t.Path, t.Argument, t.Shipped, t.Community, len(t.Community), attackgate.MaxCommunityRulesPerField)
		}
	}
	if len(refused) > 0 {
		return "", errors.New("catalogue refused, nothing written or signed: " + strings.Join(refused, " | "))
	}
	if only != "" && !slices.ContainsFunc(cat.Profiles, func(p profiles.Profile) bool { return p.ID == only }) {
		return "", errors.New("the change does not appear in the catalogue it leads to")
	}
	if len(failing) > 0 {
		b.WriteString("Attack test FAILS for these entries; plugins with the test do not offer them, and the catalogue cannot be signed until they pass (withdraw their lines):\n")
		for _, f := range failing {
			b.WriteString("  " + f + "\n")
		}
	} else {
		b.WriteString("Attack test: passed (the same test each plugin runs before offering an entry).\n")
	}
	b.WriteString("Before signing, confirm for every new line: 1) you reproduced the false alarm with the real app – the number of reports is no evidence; 2) the app treats the field as data (no SQL, shell, file or template use); 3) the field totals above are still narrow.\n")
	return b.String(), nil
}
