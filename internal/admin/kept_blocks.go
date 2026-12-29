package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// keptBlocks remembers the request patterns the admin decided to keep
// blocked, so that a decided request leaves To do, the false-block alert and
// the limit notices for good. It changes no protection: these requests are blocked either way.
type keptBlocks struct {
	mu   sync.Mutex
	path string
	gen  uint64
	m    map[string]keptBlock
}

type keptBlock struct {
	Key    string    `json:"key"`
	Host   string    `json:"host"`
	Method string    `json:"method"`
	Path   string    `json:"path"` // IDs replaced by *
	At     time.Time `json:"at"`
	// Before belongs to the security tests of one device (Key "probe:…"):
	// what it sent up to At is decided; Undo goes back to Before.
	Before *time.Time `json:"before,omitempty"`
}

type keptFile struct {
	Version int         `json:"version"`
	Blocks  []keptBlock `json:"blocks"`
}

const maxKeptBlocks = 1000 // the oldest decision goes first; its request would be asked about again

// openKeptBlocks reads the decisions. Without a readable file the requests
// are simply asked about again.
func openKeptBlocks(dir string) *keptBlocks {
	k := &keptBlocks{path: filepath.Join(dir, "kept-blocks.json"), m: map[string]keptBlock{}}
	b, err := os.ReadFile(k.path)
	var f keptFile
	if err == nil && json.Unmarshal(b, &f) == nil && f.Version == 1 {
		for _, x := range f.Blocks {
			if x.Key != "" && len(k.m) < maxKeptBlocks {
				k.m[x.Key] = x
			}
		}
	}
	return k
}

// snapshot returns all decisions of one moment and their generation,
// read-only: set replaces the map and never changes it.
func (k *keptBlocks) snapshot() (map[string]keptBlock, uint64) {
	if k == nil {
		return nil, 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.m, k.gen
}

var errKeptChanged = errors.New("the decisions changed")

// set stores or removes a decision; a failed write changes nothing. gen is the
// generation the decision was based on.
func (k *keptBlocks) set(x keptBlock, keep bool, gen uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.gen != gen {
		return errKeptChanged
	}
	next := make(map[string]keptBlock, len(k.m)+1)
	for key, v := range k.m {
		next[key] = v
	}
	delete(next, x.Key)
	if keep {
		if len(next) >= maxKeptBlocks {
			oldest := ""
			for key, v := range next {
				if oldest == "" || v.At.Before(next[oldest].At) {
					oldest = key
				}
			}
			delete(next, oldest)
		}
		next[x.Key] = x
	}
	f := keptFile{Version: 1, Blocks: make([]keptBlock, 0, len(next))}
	for _, v := range next {
		f.Blocks = append(f.Blocks, v)
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("save decision: %w", err)
	}
	if err := os.Rename(tmp, k.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save decision: %w", err)
	}
	k.m = next
	k.gen++
	return nil
}
