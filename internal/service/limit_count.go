package service

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"zoraxy-waf-plugin/internal/wire"
)

// Counts are observations of the captured input, not a second WAF transaction.
// No decoded values are retained. Truncated bodies give lower bounds only.
type limitInput struct {
	UploadConfirmed   bool
	WaitMS, InspectMS float64
	URLFields         int
	BodyFields        int
	BodyBytes         int
	ContentClass      string
	Incomplete        bool
	BodyFieldCapped   bool
	// For the notice: the stored event of this request (empty when none is
	// stored under one ID) and the status the client got or would get.
	EventID string
	Status  int
}

// Duplicate case variants or multiple values are ambiguous, regardless of
// map iteration order. Their unseen body is conservatively an upload.
func limitContentType(h map[string][]string) (value string, ambiguous bool) {
	seen := false
	for k, v := range h {
		if !strings.EqualFold(k, "Content-Type") {
			continue
		}
		if seen || len(v) != 1 {
			return "", true
		}
		seen = true
		value = v[0]
	}
	return value, false
}

func countPairs(s string) int {
	n := 0
	for s != "" {
		var part string
		part, s, _ = strings.Cut(s, "&")
		if part != "" {
			n++
		}
	}
	return n
}
func countLimitInput(p wire.InspectPayload) limitInput {
	_, q, _ := strings.Cut(p.RequestURI, "?")
	out := limitInput{URLFields: countPairs(q), BodyBytes: len(p.Body), ContentClass: "upload", Incomplete: p.BodyTruncated}
	if len(p.Body) == 0 && !p.BodyTruncated && !declaresBody(p.Header) {
		out.ContentClass = "none"
		return out
	}
	// The same IPC bound limits the work; do not allocate a decoded object tree.
	ct, ambiguous := limitContentType(p.Header)
	if ambiguous {
		out.Incomplete = true
		return out
	}
	media, _, _ := strings.Cut(ct, ";")
	media = strings.ToLower(strings.TrimSpace(media))
	if media == "multipart/form-data" || media == "application/octet-stream" || media == "application/pdf" || media == "application/zip" || media == "application/gzip" || strings.HasPrefix(media, "image/") || strings.HasPrefix(media, "audio/") || strings.HasPrefix(media, "video/") {
		_, params, err := mime.ParseMediaType(ct)
		out.UploadConfirmed = err == nil && (media != "multipart/form-data" || params["boundary"] != "")
	}
	switch {
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		out.BodyFieldCapped = true
		out.ContentClass = "structured"
		d := json.NewDecoder(bytes.NewReader(p.Body))
		d.UseNumber()
		// Track object key/value position, arrays do not have keys. Container
		// opening consumes its parent's value slot; scalars count individually.
		type frame struct{ object, key bool }
		var stack []frame
		for {
			tok, err := d.Token()
			if err != nil {
				if err != io.EOF || len(stack) != 0 {
					out.Incomplete = true
				}
				break
			}
			if delim, ok := tok.(json.Delim); ok {
				switch delim {
				case '{', '[':
					if len(stack) > 0 && stack[len(stack)-1].object {
						stack[len(stack)-1].key = true
					}
					stack = append(stack, frame{object: delim == '{', key: delim == '{'})
				case '}', ']':
					if len(stack) > 0 {
						stack = stack[:len(stack)-1]
					}
				}
				continue
			}
			if len(stack) > 0 && stack[len(stack)-1].object {
				f := &stack[len(stack)-1]
				if f.key {
					f.key = false
					continue
				}
				f.key = true
			}
			out.BodyFields++
		}
	case media == "application/x-www-form-urlencoded":
		out.BodyFieldCapped = true
		out.ContentClass = "structured"
		inside := false
		for _, b := range p.Body {
			if b == '&' {
				inside = false
			} else if !inside {
				out.BodyFields++
				inside = true
			}
		}
	case media == "multipart/form-data":
		out.ContentClass = "structured"
		_, params, err := mime.ParseMediaType(ct)
		if err != nil || params["boundary"] == "" {
			out.Incomplete = true
			out.ContentClass = "upload"
			return out
		}
		r := multipart.NewReader(bytes.NewReader(p.Body), params["boundary"])
		for {
			part, err := r.NextPart()
			if err != nil {
				if err != io.EOF {
					out.Incomplete = true
				}
				break
			}
			_, disposition, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			_, hasFilename := disposition["filename"]
			if hasFilename {
				out.ContentClass = "upload"
			} else if part.FormName() != "" {
				out.BodyFields++
			}
			if err := part.Close(); err != nil {
				out.Incomplete = true
				break
			}
		}
		if out.Incomplete {
			// The unseen suffix can contain a file even when every captured
			// part is text. Never let structured-prefix policy approve it.
			out.ContentClass = "upload"
		}
	case strings.HasPrefix(media, "text/") || media == "application/xml" || strings.HasSuffix(media, "+xml"):
		out.ContentClass = "structured"
	}
	return out
}
