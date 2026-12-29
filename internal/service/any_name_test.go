package service

import (
	"testing"
	"time"

	"zoraxy-waf-plugin/internal/config"
	"zoraxy-waf-plugin/internal/wire"
)

// One setting for any name lets the large uploads of every album pass, also of
// one added later; the next level down stays strict, and attacks in the
// checked part are still blocked.
func TestAnyNameSettingLetsLargeUploadsPass(t *testing.T) {
	s := newSvc(t, Options{})
	now := time.Now()
	setMode(t, s, config.ModeBlock, func(c *config.Config) {
		c.MaxBodyKB, c.UploadOversize, c.StructuredOversize = 48, config.OversizeReject, config.OversizeReject
		c.PathBudgets = append(c.PathBudgets, config.PathBudget{ID: "any", Host: "shop.example", Method: "POST", Path: "/photo/albums/{any}/upload", UploadOversize: config.OversizePrefix, CreatedAt: now, ExpiresAt: now.Add(1000 * time.Hour)})
	})
	upload := func(path, note string) ipcResp {
		body := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + note + "\r\n--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"cat.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"
		b := append([]byte(body), make([]byte, 48<<10)...)
		return callInspect(t, s, payload("POST", path, string(b), truncated(), withCType("multipart/form-data; boundary=b"), func(p *wire.InspectPayload) { p.BodyIncluded = true }))
	}
	for path, want := range map[string]string{"/photo/albums/summer/upload": "allow", "/photo/albums/new-album/upload?x=1": "allow", "/photo/albums/a/b/upload": "deny", "/photo/albums/a%2fb/upload": "deny", "/photo/albums/upload": "deny"} {
		if r := upload(path, "hello"); r.result.Action != want {
			t.Errorf("%s: %+v, want %s", path, r.result, want)
		}
	}
	if r := upload("/photo/albums/summer/upload", "<script>alert(document.cookie)</script>"); r.result.Action != "deny" || r.result.Status != 403 {
		t.Errorf("attack in the form fields: %+v", r.result)
	}
}
