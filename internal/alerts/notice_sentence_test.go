package alerts

import (
	"strings"
	"testing"
	"time"
)

func TestNoticeSentence(t *testing.T) {
	for _, n := range []uint64{1, 2} {
		a := reportAlert("blocked", []LimitRow{{Host: "shop.example", Method: "POST", Path: "/", Reason: "fields", Action: "blocked", Counted: 4800, Limit: 1000, Count: n}}, 0, time.Time{}, time.Time{})
		want := ". · 1 request,"
		if n == 2 {
			want = ". · 2 requests,"
		}
		if !strings.Contains(a.Message, want) {
			t.Error(a.Message)
		}
	}
}

func TestUncheckedNoticeTitle(t *testing.T) {
	a := reportAlert("partial", []LimitRow{{Reason: "time", Action: "fail_open", Count: 1}}, 0, time.Time{}, time.Time{})
	if strings.Contains(a.Title, "partly inspected") {
		t.Fatal(a.Title)
	}
}
