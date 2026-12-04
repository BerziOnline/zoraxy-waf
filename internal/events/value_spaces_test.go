package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"zoraxy-waf-plugin/internal/engine"
)

func TestValueSpacesSurvivesDiskWithoutValues(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir, 10, 1<<20, 2)
	for _, tc := range []struct {
		id   string
		flag *bool
	}{{"true", new(true)}, {"false", new(false)}, {"old", nil}} {
		r := &engine.Request{ID: tc.id, Method: "POST", Host: "chat.example", RawURI: "/api/v4/posts", Body: []byte(`{"message":"https://secret.example/private can you check this?"}`), Header: map[string][]string{"Content-Type": {"application/json"}}}
		s.Add(FromRequest(r, []engine.Match{{RuleID: 931120, Message: "RFI", Targets: []string{"ARGS:json.message"}, ValueSpaces: tc.flag}}))
	}
	s.Close()
	b, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "secret.example") || strings.Contains(string(b), "check this") {
		t.Fatal("matched value leaked to disk")
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 {
		t.Fatal("missing stored events")
	}
	for _, line := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		flag := ev.Matches[0].ValueSpaces
		if ev.ID == "old" {
			if flag != nil || strings.Contains(line, "value_spaces") {
				t.Fatal("legacy flag was invented")
			}
		} else if flag == nil || *flag != (ev.ID == "true") {
			t.Fatal("tri-state lost")
		}
	}
}
