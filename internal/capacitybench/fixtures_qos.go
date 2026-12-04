//go:build capacitybench

package capacitybench

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"mime/multipart"
	"strings"
)

func addQoSFixtures(fs map[string]Fixture) {
	fs["value8k"] = Make("value8k", "/api/import", "application/json", []byte(`{"message":"`+strings.Repeat("a", 8192)+`"}`), 1, true)
	fs["values64k"] = Make("values64k", "/api/import", "application/json", []byte(`["`+strings.Repeat(strings.Repeat("a", 1024)+`","`, 63)+strings.Repeat("a", 1024)+`"]`), 64, true)
	f := Make("cookies1000", "/api/users", "", nil, 1000, false)
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "c%d=1; ", i)
	}
	f.Payload.Header["Cookie"] = []string{b.String()}
	fs[f.Name] = f
	fs["path60k"] = Make("path60k", "/"+strings.Repeat("a", 60<<10), "", nil, 0, false)
	for _, n := range []int{1400, 2000} {
		f := Fields("json", n)
		fs[f.Name] = f
	}
	for _, n := range []int{64 << 10, 128 << 10} {
		for _, cut := range []bool{false, true} {
			var b bytes.Buffer
			w := multipart.NewWriter(&b)
			w.SetBoundary("QoSPhotoBoundary")
			w.WriteField("deviceAssetId", "synthetic")
			f, _ := w.CreateFormFile("assetData", "photo.jpg")
			f.Write([]byte{255, 216, 255, 224})
			f.Write(bytes.Repeat([]byte("p"), n))
			f.Write([]byte{255, 217})
			w.Close()
			body := b.Bytes()
			name := fmt.Sprintf("photo%dk", n/1024)
			if cut {
				body = body[:n]
				name += "cut"
			}
			q := Make(name, "/api/assets", w.FormDataContentType(), body, 1, true)
			q.Payload.BodyTruncated = cut
			q.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256(body))
			fs[name] = q
		}
	}
}
