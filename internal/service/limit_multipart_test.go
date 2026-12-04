package service

import (
	"testing"
	"zoraxy-waf-plugin/internal/wire"
)

func TestLimitTruncatedMultipartCannotHideFileClass(t *testing.T) {
	p := wire.InspectPayload{BodyIncluded: true, BodyTruncated: true, Body: []byte("--b\r\nContent-Disposition: form-data; name=x\r\n\r\nvalue"), Header: map[string][]string{"Content-Type": {"multipart/form-data; boundary=b"}}}
	got := countLimitInput(p)
	if !got.Incomplete || got.ContentClass != "upload" {
		t.Fatalf("unseen tail might contain a file: %+v", got)
	}
}
