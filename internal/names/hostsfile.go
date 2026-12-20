package names

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
)

// HostsFile answers from a file in /etc/hosts form ("10.0.0.5 nas.home.arpa")
// instead of DNS. The browser tests use it (ZORAXY_WAF_HOSTS_FILE), so
// names do not depend on the machine's DNS.
type HostsFile struct {
	byAddr map[string][]string
	byName map[string][]string
}

// ReadHostsFile reads path.
func ReadHostsFile(path string) (*HostsFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := &HostsFile{byAddr: map[string][]string{}, byName: map[string][]string{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, n := range fields[1:] {
			n = strings.ToLower(n)
			h.byAddr[fields[0]] = append(h.byAddr[fields[0]], n)
			h.byName[n] = append(h.byName[n], fields[0])
		}
	}
	return h, sc.Err()
}

var errNotListed = errors.New("not in the hosts file")

func (h *HostsFile) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v := h.byAddr[addr]; len(v) > 0 {
		return v, nil
	}
	return nil, errNotListed
}

func (h *HostsFile) LookupHost(_ context.Context, host string) ([]string, error) {
	if v := h.byName[host]; len(v) > 0 {
		return v, nil
	}
	return nil, errNotListed
}
