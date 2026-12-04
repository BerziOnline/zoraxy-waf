//go:build capacitybench

// Package capacitybench contains synthetic, secret-free measurement fixtures.
package capacitybench

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"mime/multipart"
	"net/url"
	"strconv"
	"strings"
	"zoraxy-waf-plugin/internal/wire"
)

type Fixture struct {
	Name       string              `json:"name"`
	Fields     int                 `json:"fields"`
	BodyBytes  int                 `json:"body_bytes"`
	BodySHA256 string              `json:"body_sha256"`
	Payload    wire.InspectPayload `json:"-"`
}

// Short, distinct keys keep 5000 JSON leaves within the production 64 KiB cap.
// Three nested objects resemble an ingest document, without an ARG exclusion.
func FieldBody(kind string, n int) []byte {
	if kind == "form" {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte('&')
			}
			fmt.Fprintf(&b, "r.d.f%04d=%d", i, i%10)
		}
		return []byte(b.String())
	}
	var b strings.Builder
	b.WriteString(`{"r":{"d":{`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"f%04d":%d`, i, i%10)
	}
	b.WriteString("}}}")
	return []byte(b.String())
}

func Make(name, path, ct string, body []byte, n int, login bool) Fixture {
	h := map[string][]string{
		"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"},
		"Accept":     {"application/json, text/plain, */*"}, "Accept-Language": {"de-DE,de;q=0.9,en;q=0.8"},
		"Accept-Encoding": {"gzip, deflate, br"}, "Sec-Fetch-Dest": {"empty"}, "Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Site": {"same-origin"},
		"Referer": {"https://app.example/"},
	}
	if login {
		h["Cookie"] = []string{"MMAUTHTOKEN=" + strings.Repeat("ab12cd34", 60) + "; authentik_session=" + strings.Repeat("ef56gh78", 60) + "; immich_access_token=" + strings.Repeat("jk90mn12", 60) + "; theme=dark"}
	}
	method := "GET"
	if body != nil {
		method = "POST"
		h["Content-Type"] = []string{ct}
		h["Content-Length"] = []string{strconv.Itoa(len(body))}
		h["Origin"] = []string{"https://app.example"}
	}
	p := wire.InspectPayload{SniffRequest: wire.SniffRequest{Method: method, Hostname: "app.example", URL: path, Header: h, RemoteAddr: "198.18.0.1:5555", ClientIP: "198.18.0.1", Host: "app.example", RequestURI: path, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, BodyIncluded: body != nil, Body: body, ProtocolVersion: 1, RouteID: "app.example"}
	return Fixture{name, n, len(body), fmt.Sprintf("%x", sha256.Sum256(body)), p}
}
func Fields(kind string, n int) Fixture {
	ct := "application/json"
	if kind == "form" {
		ct = "application/x-www-form-urlencoded"
	}
	return Make(fmt.Sprintf("%s%d", kind, n), "/api/ingest", ct, FieldBody(kind, n), n, true)
}
func Fixtures() map[string]Fixture {
	fs := map[string]Fixture{}
	paths := []string{"/api/v4/users/me", "/api/v4/channels", "/static/main.js", "/static/main.css", "/api/v3/core/users/me/", "/if/flow/default-authentication-flow/", "/static/dist/authentik.js", "/api/server/config", "/api/assets", "/_app/immutable/entry/app.js"}
	for i, p := range paths {
		f := Make(fmt.Sprintf("get%d", i), p, "", nil, 0, true)
		fs[f.Name] = f
	}
	small, _ := json.Marshal(map[string]string{"channel_id": "abcdefghijklmnopqrstuvwxyz", "message": strings.Repeat("Guten Tag Team. ", 14), "root_id": ""})
	fs["chat"] = Make("chat", "/api/v4/posts", "application/json", small, 3, true)
	for _, size := range []int{128, 256, 512, 1024} {
		leaves := (size - 8) / 2
		body := []byte(`{"r":[` + strings.Repeat("0,", leaves-1) + "0]}")
		body = append(body, bytes.Repeat([]byte(" "), size-len(body))...)
		name := fmt.Sprintf("dense%d", size)
		fs[name] = Make(name, "/api/ingest", "application/json", body, leaves, true)
	}
	for _, k := range []string{"json", "form"} {
		var body []byte
		if k == "json" {
			body = []byte(`{"message":"` + strings.Repeat("a", 65536-len(`{"message":""}`)) + `"}`)
		} else {
			body = []byte("message=" + strings.Repeat("a", 65536-len("message=")))
		}
		fs[k+"64k"] = Make(k+"64k", "/api/import", "application/"+map[string]string{"json": "json", "form": "x-www-form-urlencoded"}[k], body, 1, true)
		for _, n := range []int{100, 500, 1000, 1001, 2000, 3000, 5000} {
			f := Fields(k, n)
			fs[f.Name] = f
		}
	}
	// Real encoded JPEG in a complete multipart message below 64 KiB. Large photos
	// exceed the default reject policy; their prefix is a separate control.
	img := image.NewRGBA(image.Rect(0, 0, 128, 128))
	for y := 0; y < 128; y++ {
		for x := 0; x < 128; x++ {
			img.Set(x, y, color.RGBA{uint8(x * 2), uint8(y * 2), uint8(x + y), 255})
		}
	}
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, img, &jpeg.Options{Quality: 85}); err != nil {
		panic(err)
	}
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	if err := mw.SetBoundary("CapacityPhotoBoundary"); err != nil {
		panic(err)
	}
	if err := mw.WriteField("deviceAssetId", "synthetic-photo-001"); err != nil {
		panic(err)
	}
	fw, err := mw.CreateFormFile("assetData", "photo.jpg")
	if err != nil {
		panic(err)
	}
	fw.Write(photo.Bytes())
	mw.Close()
	fs["photo"] = Make("photo", "/api/assets", mw.FormDataContentType(), b.Bytes(), 1, true)
	flood := []byte(`{"r":[` + strings.Repeat("0,", 29999) + "0]}")
	flood = append(flood, bytes.Repeat([]byte(" "), 65536-len(flood))...)
	fs["flood"] = Make("flood", "/api/public/ingest", "application/json", flood, 30000, false)
	fs["sqli"] = Make("sqli", "/api/search", "application/x-www-form-urlencoded", []byte("q="+url.QueryEscape("1 UNION SELECT username,password FROM users")), 1, false)
	fs["binary64k"] = Make("binary64k", "/api/upload", "application/octet-stream", bytes.Repeat([]byte("a"), 65536), 0, true)
	addQoSFixtures(fs)
	return fs
}
