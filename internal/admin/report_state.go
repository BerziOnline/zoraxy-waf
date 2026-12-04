package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
)

const reportStateUnavailable = "Scheduled report delivery state unreadable or unsupported; automatic reports paused (receipt status unknown). Repair the state and restart."
const maxReportStateBytes = 16 * 1024 * 1024

// loadReportState decodes into a temporary value, never a live receipt map.
// Only an absent regular path is a fresh state. Symlinks (including dangling
// ones), non-regular files and all other read/decode failures fail closed.
func loadReportState(path string) reportState {
	blocked := reportState{loadBlocked: true}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return reportState{}
	}
	if err != nil || !info.Mode().IsRegular() {
		return blocked
	}
	f, err := os.Open(path)
	if err != nil {
		return blocked
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReportStateBytes+1))
	if err != nil || len(b) > maxReportStateBytes {
		return blocked
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(b, &object) != nil || object == nil {
		return blocked
	}
	for _, value := range object {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return blocked
		}
	}
	var st reportState
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&st) != nil || st.Version < 0 || st.Version > reportDeliveryVersion {
		return blocked
	}
	// A target journal without its version cannot be interpreted as legacy state.
	if st.Version == 0 && len(st.Delivered) > 0 {
		return blocked
	}
	return st
}
