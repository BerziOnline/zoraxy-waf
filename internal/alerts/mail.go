package alerts

// Mail receivers: alerts and reports by SMTP. One mail server for all
// receivers of type "email"; each receiver names its recipients.
//
// Rules: a login is never sent over an unencrypted connection (except to
// the machine itself), STARTTLS is required when chosen (no silent
// downgrade), certificates are verified, and nothing from an alert can add
// a header (subject and addresses are single lines by construction).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SMTP is the mail server used for receivers of type "email".
type SMTP struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Security: "starttls" (usually port 587), "tls" (usually port 465) or
	// "none" (a relay on your own network; a login then only to loopback).
	Security string `json:"security"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// From is the sender address, "waf@example.com" or "WAF <waf@example.com>".
	From string `json:"from"`
}

const (
	mailTimeout       = 15 * time.Second
	maxMailRecipients = 10
)

var mailSecurity = map[string]bool{"starttls": true, "tls": true, "none": true}

func loopbackName(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// loopbackPeer: the connection really ends on this machine, whatever the
// configured name resolved to.
func loopbackPeer(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.IP.IsLoopback()
}

// partialDelivery: the message went out, but not to every address.
type partialDelivery struct {
	sent, total int
	refused     string
}

func (p *partialDelivery) Error() string {
	return fmt.Sprintf("sent to %d of %d addresses; %s", p.sent, p.total, p.refused)
}

// mailDeliveryUnknown means no final DATA acknowledgement was received. Never
// call this a rejection or a successful delivery: retry can duplicate it.
type mailDeliveryUnknown struct{ detail string }

func (e *mailDeliveryUnknown) Error() string {
	return "mail delivery unknown (final acknowledgement missing): " + e.detail
}

// helloName is the name given to the mail server: the sender's domain
// (servers that check the greeting refuse "localhost").
func helloName(from *mail.Address) string {
	i := strings.LastIndex(from.Address, "@")
	if i < 0 || i+1 >= len(from.Address) {
		return "localhost"
	}
	d := from.Address[i+1:]
	if len(d) > 253 || strings.ContainsFunc(d, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-')
	}) {
		return "localhost"
	}
	return d
}

// tlsError says what is wrong with the server's certificate in words an
// admin can act on.
func tlsError(err error, host string) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return "the server's certificate is not from an authority this system trusts"
	case errors.As(err, &name):
		return "the server's certificate is for another name than " + host
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "the server's certificate has expired or is not valid yet"
	}
	return err.Error() // caller scrubs secrets before shortening the message
}

func oneLine(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func (m SMTP) validate() error {
	switch {
	case m.Host == "" || len(m.Host) > 253 || !oneLine(m.Host) || strings.ContainsAny(m.Host, " /@"):
		return errors.New("alerts: mail server host required (name or IP address, without a port)")
	case m.Port < 1 || m.Port > 65535:
		return errors.New("alerts: mail server port must be 1..65535")
	case !mailSecurity[m.Security]:
		return errors.New("alerts: mail server encryption must be starttls, tls or none")
	case len(m.Username) > 256 || !oneLine(m.Username) || len(m.Password) > 512 || !oneLine(m.Password):
		return errors.New("alerts: mail login too long or multi-line")
	case m.Username == "" && m.Password != "":
		return errors.New("alerts: a mail password needs a user name")
	case m.Security == "none" && m.Username != "" && !loopbackName(m.Host):
		return errors.New("alerts: a mail login needs STARTTLS or TLS (without encryption only to localhost)")
	}
	if a, err := mail.ParseAddress(m.From); err != nil || len(m.From) > 320 || !oneLine(m.From) || !oneLine(a.Name) {
		return errors.New("alerts: mail sender must be one address, like waf@example.com")
	}
	return nil
}

// recipients parses a receiver's "to" list.
func recipients(to string) ([]*mail.Address, error) {
	if to == "" || len(to) > 1024 || !oneLine(to) {
		return nil, errors.New("alerts: an e-mail receiver needs at least one address")
	}
	list, err := mail.ParseAddressList(to)
	if err != nil || len(list) == 0 {
		return nil, errors.New("alerts: e-mail addresses must look like name@example.com, separated by commas")
	}
	if len(list) > maxMailRecipients {
		return nil, fmt.Errorf("alerts: at most %d addresses per e-mail receiver", maxMailRecipients)
	}
	// A name written as an encoded word can decode to a line break.
	for _, a := range list {
		if !oneLine(a.Name) || !oneLine(a.Address) {
			return nil, errors.New("alerts: e-mail addresses must look like name@example.com, separated by commas")
		}
	}
	return list, nil
}

// sendMail delivers one alert. roots nil means the system certificates.
// One refused address does not hold the message back from the others: the
// result is then a *partialDelivery.
func sendMail(ctx context.Context, m SMTP, to string, a Alert, roots *x509.CertPool) error {
	// The settings were validated when saved; the send path does not rely on it.
	if err := m.validate(); err != nil {
		return err
	}
	// A server may repeat what it was sent: no error carries the password.
	say := func(err error) string { return mailError(errors.New(scrubSecret(err.Error(), m))) }
	rcpts, err := recipients(to)
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return errors.New("mail sender is not a valid address")
	}
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	addr := net.JoinHostPort(m.Host, strconv.Itoa(m.Port))
	tlsConfig := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	var conn net.Conn
	conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mail server %s not reachable: %v", addr, say(err))
	}
	defer conn.Close()
	// Cancelling (shutdown, the admin leaving a test) ends the session at once.
	// The callback closes the socket itself; conn is replaced below for TLS.
	tcp := conn
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	local, encrypted := loopbackPeer(conn.RemoteAddr()), false
	if m.Security == "tls" {
		secure := tls.Client(conn, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("mail server encryption failed: %s", say(errors.New(tlsError(err, m.Host))))
		}
		conn, encrypted = secure, true
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return fmt.Errorf("mail server %s did not answer as a mail server: %v", addr, say(err))
	}
	defer c.Close()
	if err := c.Hello(helloName(from)); err != nil {
		return fmt.Errorf("mail server %s did not answer as a mail server: %v", addr, say(err))
	}
	if m.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("mail server offers no STARTTLS; choose TLS, or None for a relay on your own network")
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("mail server encryption failed: %s", say(errors.New(tlsError(err, m.Host))))
		}
		encrypted = true
	}
	if m.Username != "" {
		// Decided by where the connection ends, not by the configured name.
		if !encrypted && !local {
			return errors.New("a mail login needs STARTTLS or TLS; without encryption only to this machine")
		}
		auth, err := mailAuth(c, m, local)
		if err != nil {
			return err
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("mail server rejected the login: %v", say(err))
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("mail server rejected the sender: %v", say(err))
	}
	var accepted []*mail.Address
	var refused []string
	for _, r := range rcpts {
		if err := c.Rcpt(r.Address); err != nil {
			refused = append(refused, fmt.Sprintf("%s refused: %v", r.Address, say(err)))
			continue
		}
		accepted = append(accepted, r)
	}
	if len(accepted) == 0 {
		return errors.New("mail server accepted no recipient; " + strings.Join(refused, "; "))
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mail server rejected the message: %v", say(err))
	}
	if _, err := w.Write(mailMessage(from, rcpts, a)); err != nil {
		return fmt.Errorf("mail not sent: %v", say(err))
	}
	if err := w.Close(); err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) {
			return fmt.Errorf("mail server rejected the message: %v", say(err))
		}
		return &mailDeliveryUnknown{detail: say(err)}
	}
	_ = c.Quit() // the message is accepted; a failed goodbye changes nothing
	if len(refused) > 0 {
		return &partialDelivery{sent: len(accepted), total: len(rcpts), refused: strings.Join(refused, "; ")}
	}
	return nil
}

// mailError keeps a server or network error to one short line: it is shown
// in the UI and must never carry more than the server said.
func mailError(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160]) + "…"
	}
	return s
}

// scrubSecret removes the mail password from a text, also in the forms it
// travels in (base64, alone or inside the PLAIN login).
func scrubSecret(text string, m SMTP) string {
	if m.Password == "" {
		return text
	}
	b64 := base64.StdEncoding.EncodeToString
	for _, secret := range []string{b64([]byte("\x00" + m.Username + "\x00" + m.Password)), b64([]byte(m.Password)), m.Password} {
		text = strings.ReplaceAll(text, secret, "[removed]")
	}
	return text
}

// mailAuth picks PLAIN, else LOGIN (older Exchange and some providers).
func mailAuth(c *smtp.Client, m SMTP, local bool) (smtp.Auth, error) {
	ok, mechs := c.Extension("AUTH")
	if !ok {
		return nil, errors.New("mail server offers no login; leave user name and password empty, or check the encryption setting")
	}
	list := strings.Fields(strings.ToUpper(mechs))
	has := func(name string) bool {
		for _, x := range list {
			if x == name {
				return true
			}
		}
		return false
	}
	switch {
	case has("PLAIN"):
		return smtp.PlainAuth("", m.Username, m.Password, m.Host), nil
	case has("LOGIN"):
		return loginAuth{m.Username, m.Password, local}, nil
	}
	return nil, errors.New("mail server offers no login method this plugin supports (PLAIN, LOGIN)")
}

type loginAuth struct {
	user, pass string
	local      bool // the connection ends on this machine
}

func (a loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS && !a.local {
		return "", nil, errors.New("unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSuffix(strings.TrimSpace(string(from)), ":")) {
	case "username":
		return []byte(a.user), nil
	case "password":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected login prompt")
}

// headerText makes a value safe for one header line.
func headerText(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }), " ")
}

// mailMessage builds a multipart/alternative message: plain text and HTML.
func mailMessage(from *mail.Address, to []*mail.Address, a Alert) []byte {
	plain, htmlBody := renderMailLinks(a.withLinkLine(), linkPageOf(a.Link))
	var id [12]byte
	_, _ = rand.Read(id[:])
	domain := "localhost"
	if i := strings.LastIndex(from.Address, "@"); i >= 0 && i+1 < len(from.Address) {
		domain = from.Address[i+1:]
	}
	list := make([]string, len(to))
	for i, r := range to {
		list[i] = r.String()
	}
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	head := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	head("From", from.String())
	head("To", strings.Join(list, ",\r\n ")) // one address per line: no header line near the 998-byte limit
	// The encoder cuts a long subject into words of at most 75 bytes but
	// leaves them on one line: one word per line keeps every line short.
	head("Subject", strings.ReplaceAll(mime.QEncoding.Encode("utf-8", headerText(a.origin()+" – "+a.Title)), "?= =?", "?=\r\n =?"))
	head("Date", a.Time.Format(time.RFC1123Z))
	head("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+headerText(domain)+">")
	head("Auto-Submitted", "auto-generated")
	if a.Severity == "critical" {
		head("Importance", "high")
	}
	head("MIME-Version", "1.0")
	head("Content-Type", `multipart/alternative; boundary="`+mw.Boundary()+`"`)
	b.WriteString("\r\n")
	part := func(ctype, body string) {
		w, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {ctype + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		q := quotedprintable.NewWriter(w)
		_, _ = q.Write([]byte(body)) // the writer ends lines with CRLF itself
		_ = q.Close()
	}
	part("text/plain", plain)
	part("text/html", htmlBody)
	_ = mw.Close()
	return b.Bytes()
}

// renderMail turns the small Markdown subset of alerts and reports (bold,
// code, "- " lists, one table, _note_ lines) into plain text and HTML.
func renderMail(md string) (plain, htmlBody string) { return renderMailLinks(md, "") }

// renderMailLinks turns "[label](url)" into a link only when url points into
// allow (the plugin page, "<base>#…"); any other link text, for example from
// a request path, stays text.
func renderMailLinks(md, allow string) (plain, htmlBody string) {
	md = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(md)
	var p, h strings.Builder
	h.WriteString(`<div style="font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;font-size:14px;line-height:1.5;color:#1b1c1d">`)
	start := h.Len()
	const cell = `padding:4px 12px 4px 0;border-bottom:1px solid #e3e4e5`
	var inList, inTable, tableHead bool
	var heads []string // column heads of the running table, for the plain text
	closeBlocks := func() {
		if inList {
			h.WriteString("</ul>")
			inList = false
		}
		if inTable {
			h.WriteString("</table>")
			inTable = false
		}
	}
	for _, line := range strings.Split(strings.TrimRight(md, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "|"):
			cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
			for i := range cells {
				cells[i] = strings.TrimSpace(cells[i])
			}
			if len(cells) > 0 && strings.HasPrefix(strings.Trim(cells[0], ":"), "--") {
				continue // the |---| row
			}
			if !inTable {
				closeBlocks()
				h.WriteString(`<table style="border-collapse:collapse;margin:14px 0 8px">`)
				inTable, tableHead = true, true
			}
			h.WriteString("<tr>")
			for i, c := range cells {
				tag, align := "td", "left"
				if tableHead {
					tag = "th"
				}
				if i > 0 {
					align = "right"
				}
				fmt.Fprintf(&h, `<%s style="%s;text-align:%s">%s</%s>`, tag, cell, align, inlineHTMLLinks(allow, c), tag)
			}
			h.WriteString("</tr>")
			if tableHead {
				tableHead, heads = false, cells
				continue // the plain text names the columns in each row
			}
			if len(cells) > 0 {
				// "Attacks: 12 · 25–31 May: 9": the first number is this period.
				values := slices.Clone(cells[1:])
				for i := range values {
					if i > 0 && values[i] != "" && i+1 < len(heads) && heads[i+1] != "" {
						values[i] = heads[i+1] + ": " + values[i]
					}
				}
				p.WriteString(inlinePlainLinks(allow, cells[0]) + ": " + inlinePlainLinks(allow, strings.Join(nonEmpty(values), " · ")) + "\n")
			}
		case strings.HasPrefix(line, "- "):
			if !inList {
				closeBlocks()
				h.WriteString(`<ul style="margin:4px 0;padding-left:20px">`)
				inList = true
			}
			h.WriteString(`<li style="margin:3px 0">` + inlineHTMLLinks(allow, line[2:]) + "</li>")
			p.WriteString("- " + inlinePlainLinks(allow, line[2:]) + "\n")
		case strings.TrimSpace(line) == "":
			closeBlocks()
			p.WriteString("\n")
		default:
			closeBlocks()
			text, note := line, false
			if len(line) > 2 && strings.HasPrefix(line, "_") && strings.HasSuffix(line, "_") {
				text, note = line[1:len(line)-1], true
			}
			style := "" // blank lines leave no gap in HTML: section headings carry their own
			switch {
			case note:
				style = ` style="color:#6b6f73;margin:4px 0"`
			case h.Len() > start && len(line) > 4 && strings.HasPrefix(line, "**") && strings.HasSuffix(line, "**"):
				style = ` style="margin-top:16px"`
			}
			h.WriteString("<div" + style + ">" + inlineHTMLLinks(allow, text) + "</div>")
			p.WriteString(inlinePlainLinks(allow, text) + "\n")
		}
	}
	closeBlocks()
	h.WriteString("</div>")
	return p.String(), h.String()
}

func nonEmpty(in []string) []string {
	out := in[:0:0]
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// inlinePlain drops the markers; inlineHTML escapes everything first, so a
// value from a request can never become markup. Links ("[label](https://…)")
// are recognised only outside backticks, where all text is the plugin's own.
func inlinePlain(s string) string { return inlinePlainLinks("", s) }

func ownLink(allow, u string) bool { return allow != "" && strings.HasPrefix(u, allow+"#") }

func inlinePlainLinks(allow, s string) string {
	var b strings.Builder
	for i, seg := range strings.Split(s, "`") {
		if i%2 == 0 {
			seg = mailLink.ReplaceAllStringFunc(seg, func(m string) string {
				p := mailLink.FindStringSubmatch(m)
				if !ownLink(allow, p[2]) {
					return m
				}
				return p[1] + ": " + p[2]
			})
		}
		b.WriteString(seg)
	}
	return strings.NewReplacer("**", "").Replace(b.String())
}

var mailLink = regexp.MustCompile(`\[([^\[\]` + "`" + `]{1,200})\]\((https?://[^\s()<>"'` + "`" + `]+)\)`)

func inlineHTML(s string) string { return inlineHTMLLinks("", s) }

func inlineHTMLLinks(allow, s string) string {
	var b strings.Builder
	bold := func(seg string) {
		for j, part := range strings.Split(html.EscapeString(seg), "**") {
			if j%2 == 1 {
				b.WriteString("<strong>" + part + "</strong>")
			} else {
				b.WriteString(part)
			}
		}
	}
	for i, seg := range strings.Split(s, "`") {
		if i%2 == 1 { // inside backticks: shown as is
			b.WriteString(`<code style="font-family:ui-monospace,Menlo,Consolas,monospace;background:#f3f4f5;padding:1px 4px;border-radius:3px">` + html.EscapeString(seg) + "</code>")
			continue
		}
		at := 0
		for _, m := range mailLink.FindAllStringSubmatchIndex(seg, -1) {
			if !ownLink(allow, seg[m[4]:m[5]]) {
				continue
			}
			bold(seg[at:m[0]])
			b.WriteString(`<a href="` + html.EscapeString(seg[m[4]:m[5]]) + `">` + html.EscapeString(seg[m[2]:m[3]]) + "</a>")
			at = m[1]
		}
		bold(seg[at:])
	}
	return b.String()
}

// linkPageOf: the page address of an alert link ("<base>" of "<base>#…").
func linkPageOf(link string) string {
	if base, _, ok := strings.Cut(link, "#"); ok {
		return base
	}
	return ""
}
