package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"
)

// mailServer is a small SMTP server for the tests: optional STARTTLS or
// implicit TLS, AUTH PLAIN and/or LOGIN, one fixed login.
type mailServer struct {
	ln       net.Listener
	tls      *tls.Config
	implicit bool   // TLS from the first byte
	starttls bool   // offers STARTTLS
	auth     string // advertised mechanisms, "" = none
	refuse   string // this address is answered with 550
	echo     bool   // a refused login repeats what was sent

	mu       sync.Mutex
	messages []string
	rcpts    []string
	logins   []string // "user:pass" as received
	hellos   []string // names given with EHLO
	plainTLS []bool   // per login: was the connection encrypted
}

func newMailServer(t *testing.T, configure func(*mailServer)) (*mailServer, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mailServer{ln: ln, tls: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	if configure != nil {
		configure(s)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s, pool
}

func (s *mailServer) settings(security string) SMTP {
	return SMTP{Host: "127.0.0.1", Port: s.ln.Addr().(*net.TCPAddr).Port, Security: security, From: "WAF <waf@example.com>"}
}

func (s *mailServer) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	encrypted := false
	if s.implicit {
		c, encrypted = tls.Server(c, s.tls), true
	}
	r := bufio.NewReader(c)
	say := func(line string) { _, _ = io.WriteString(c, line+"\r\n") }
	read := func() string { l, _ := r.ReadString('\n'); return strings.TrimRight(l, "\r\n") }
	say("220 test ESMTP")
	for {
		line := read()
		cmd := strings.ToUpper(line)
		switch {
		case line == "":
			return
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			s.mu.Lock()
			s.hellos = append(s.hellos, strings.TrimSpace(line[4:]))
			s.mu.Unlock()
			say("250-test")
			if s.starttls && !encrypted {
				say("250-STARTTLS")
			}
			if s.auth != "" {
				say("250-AUTH " + s.auth)
			}
			say("250 OK")
		case cmd == "STARTTLS":
			say("220 go ahead")
			c, encrypted = tls.Server(c, s.tls), true
			r = bufio.NewReader(c)
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
			parts := strings.Split(string(raw), "\x00")
			s.login(parts[len(parts)-2]+":"+parts[len(parts)-1], encrypted, say)
		case cmd == "AUTH LOGIN":
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			u, _ := base64.StdEncoding.DecodeString(read())
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			p, _ := base64.StdEncoding.DecodeString(read())
			s.login(string(u)+":"+string(p), encrypted, say)
		case strings.HasPrefix(cmd, "MAIL FROM"):
			say("250 OK")
		case strings.HasPrefix(cmd, "RCPT TO"):
			rcpt := strings.Trim(line[len("RCPT TO:"):], "<> ")
			if s.refuse != "" && rcpt == s.refuse {
				say("550 5.1.1 user unknown")
				continue
			}
			s.mu.Lock()
			s.rcpts = append(s.rcpts, rcpt)
			s.mu.Unlock()
			say("250 OK")
		case cmd == "DATA":
			say("354 send")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.mu.Lock()
			s.messages = append(s.messages, b.String())
			s.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}

func (s *mailServer) login(got string, encrypted bool, say func(string)) {
	s.mu.Lock()
	s.logins, s.plainTLS = append(s.logins, got), append(s.plainTLS, encrypted)
	s.mu.Unlock()
	switch {
	case got == "waf:correct horse":
		say("235 welcome")
	case s.echo:
		user, pass, _ := strings.Cut(got, ":")
		say("535 no: " + got + " " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pass)) + " " + base64.StdEncoding.EncodeToString([]byte(pass)))
	default:
		say("535 authentication failed")
	}
}

func (s *mailServer) last(t *testing.T) (*mail.Message, string, string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.messages) == 0 {
		t.Fatal("no mail arrived")
	}
	raw := s.messages[len(s.messages)-1]
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("not a mail message: %v\n%s", err, raw)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var parts []string
	for {
		p, err := mr.NextRawPart()
		if err != nil {
			break
		}
		if p.Header.Get("Content-Transfer-Encoding") != "quoted-printable" || !strings.Contains(p.Header.Get("Content-Type"), "charset=utf-8") {
			t.Fatalf("part headers: %v", p.Header)
		}
		b, _ := io.ReadAll(quotedprintable.NewReader(p))
		parts = append(parts, strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	if len(parts) != 2 {
		t.Fatalf("want a plain and an HTML part, got %d", len(parts))
	}
	return m, parts[0], parts[1]
}

var testAlert = Alert{Source: "Zoraxy WAF", Title: "Exception expires soon", Severity: "warning", Time: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC),
	Message: "rule 930120 on app.example /api/* expires in 13 days; it keeps applying afterwards.\nSources: `203.0.113.7 <script>` 5\n**To do:** nothing & more"}

func TestMailThroughALocalRelay(t *testing.T) {
	srv, _ := newMailServer(t, nil)
	if err := sendMail(context.Background(), srv.settings("none"), "ops@example.com, Second <b@example.org>", testAlert, nil); err != nil {
		t.Fatal(err)
	}
	m, plain, htmlBody := srv.last(t)
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if subject != "Zoraxy WAF – Exception expires soon" {
		t.Fatalf("subject %q", subject)
	}
	if from, _ := mail.ParseAddress(m.Header.Get("From")); from == nil || from.Address != "waf@example.com" || from.Name != "WAF" {
		t.Fatalf("from %q", m.Header.Get("From"))
	}
	if to, _ := m.Header.AddressList("To"); len(to) != 2 || to[1].Address != "b@example.org" || strings.Join(srv.rcpts, ",") != "ops@example.com,b@example.org" {
		t.Fatalf("recipients: header %v, envelope %v", to, srv.rcpts)
	}
	if m.Header.Get("Auto-Submitted") != "auto-generated" || m.Header.Get("Message-ID") == "" || m.Header.Get("Date") == "" {
		t.Fatalf("headers %v", m.Header)
	}
	if !strings.Contains(plain, "expires in 13 days") || strings.Contains(plain, "`") || strings.Contains(plain, "**") || !strings.Contains(plain, "203.0.113.7 <script> 5") {
		t.Fatalf("plain part must be readable text without markers:\n%s", plain)
	}
	if !strings.Contains(htmlBody, "203.0.113.7 &lt;script&gt;</code>") || strings.Contains(htmlBody, "<script>") || !strings.Contains(htmlBody, "<strong>To do:</strong> nothing &amp; more") {
		t.Fatalf("HTML part must escape request values and format the rest:\n%s", htmlBody)
	}
}

func TestMailStartTLSAndLogin(t *testing.T) {
	srv, roots := newMailServer(t, func(s *mailServer) { s.starttls, s.auth = true, "PLAIN LOGIN" })
	m := srv.settings("starttls")
	m.Username, m.Password = "waf", "correct horse"
	if err := sendMail(context.Background(), m, "ops@example.com", testAlert, roots); err != nil {
		t.Fatal(err)
	}
	if len(srv.logins) != 1 || srv.logins[0] != "waf:correct horse" || !srv.plainTLS[0] || len(srv.messages) != 1 {
		t.Fatalf("login must arrive once, encrypted: %v %v", srv.logins, srv.plainTLS)
	}
	// An unknown certificate is refused before anything is sent.
	if err := sendMail(context.Background(), m, "ops@example.com", testAlert, nil); err == nil || !strings.Contains(err.Error(), "encryption failed") || len(srv.logins) != 1 {
		t.Fatalf("a certificate the system does not trust must fail: %v", err)
	}
	m.Password = "wrong"
	if err := sendMail(context.Background(), m, "ops@example.com", testAlert, roots); err == nil || !strings.Contains(err.Error(), "rejected the login") || len(srv.messages) != 1 {
		t.Fatalf("a wrong password must fail and send nothing: %v", err)
	}
	if strings.Contains(sendMail(context.Background(), m, "ops@example.com", testAlert, roots).Error(), "wrong") {
		t.Fatal("the error must never repeat the password")
	}
	// STARTTLS chosen, server offers none: no downgrade, no login in clear text.
	bare, _ := newMailServer(t, func(s *mailServer) { s.auth = "PLAIN" })
	b := bare.settings("starttls")
	b.Username, b.Password = "waf", "correct horse"
	if err := sendMail(context.Background(), b, "ops@example.com", testAlert, roots); err == nil || !strings.Contains(err.Error(), "no STARTTLS") || len(bare.logins) != 0 || len(bare.messages) != 0 {
		t.Fatalf("missing STARTTLS must stop the delivery: %v logins=%v", err, bare.logins)
	}
}

func TestMailImplicitTLSWithLoginMethod(t *testing.T) {
	srv, roots := newMailServer(t, func(s *mailServer) { s.implicit, s.auth = true, "LOGIN" })
	m := srv.settings("tls")
	m.Username, m.Password = "waf", "correct horse"
	if err := sendMail(context.Background(), m, "ops@example.com", testAlert, roots); err != nil {
		t.Fatal(err)
	}
	if len(srv.logins) != 1 || srv.logins[0] != "waf:correct horse" || len(srv.messages) != 1 {
		t.Fatalf("LOGIN over TLS: %v", srv.logins)
	}
}

// One dead address must not keep an alert from the others; the refusal is
// reported, and a report is not repeated to the mailbox that has it.
func TestMailOneRefusedAddressDoesNotHoldBackTheOthers(t *testing.T) {
	srv, _ := newMailServer(t, func(s *mailServer) { s.refuse = "gone@example.com" })
	err := sendMail(context.Background(), srv.settings("none"), "ops@example.com, gone@example.com", testAlert, nil)
	var partial *partialDelivery
	if !errors.As(err, &partial) || !strings.HasPrefix(err.Error(), "sent to 1 of 2 addresses; gone@example.com refused: 550 ") || !strings.Contains(err.Error(), "user unknown") {
		t.Fatalf("want a partial delivery that names the refused address, got %v", err)
	}
	if len(srv.messages) != 1 || strings.Join(srv.rcpts, ",") != "ops@example.com" {
		t.Fatalf("the accepted address must get the mail: %v %v", srv.messages, srv.rcpts)
	}
	if err := sendMail(context.Background(), srv.settings("none"), "gone@example.com", testAlert, nil); err == nil || errors.As(err, &partial) || !strings.Contains(err.Error(), "accepted no recipient; gone@example.com refused") || len(srv.messages) != 1 {
		t.Fatalf("no accepted address is a failure and sends nothing: %v", err)
	}
	n := New("Zoraxy WAF", nil)
	s := Defaults()
	s.Enabled, s.SMTP = true, srv.settings("none")
	s.Sinks = []Sink{{ID: "m", Name: "ops mail", Format: "email", To: "ops@example.com, gone@example.com"}}
	n.Apply(s)
	if err := n.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "ops mail (<gone@example.com>)") || !strings.Contains(err.Error(), "gone@example.com refused") {
		t.Fatalf("the test must tell which address was refused: %v", err)
	}
	if st := n.Stats(); st.Sent != 1 || st.Failed != 1 || !strings.Contains(st.LastError, "gone@example.com refused") {
		t.Fatalf("delivered, with the refusal visible in the status: %+v", st)
	}
	sent, err := n.ReportTo(context.Background(), "Weekly report", "**Weekly report**", nil, func(string) bool { return false })
	if err == nil || len(sent) != 1 || sent[0] != "m" {
		t.Fatalf("a report that reached the mailbox counts as sent there (no repeat), the refusal is returned: %v %v", sent, err)
	}
}

// A server that repeats the login in its refusal must not get the password
// into the error (it is shown in the UI and kept in the delivery status).
func TestMailErrorNeverCarriesThePassword(t *testing.T) {
	srv, roots := newMailServer(t, func(s *mailServer) { s.starttls, s.auth, s.echo = true, "PLAIN", true })
	m := srv.settings("starttls")
	m.Username, m.Password = "waf", "S3cret-Pa55"
	err := sendMail(context.Background(), m, "ops@example.com", testAlert, roots)
	if err == nil || !strings.Contains(err.Error(), "rejected the login") {
		t.Fatalf("want a refused login, got %v", err)
	}
	for _, secret := range []string{"S3cret-Pa55", base64.StdEncoding.EncodeToString([]byte("S3cret-Pa55")), base64.StdEncoding.EncodeToString([]byte("\x00waf\x00S3cret-Pa55"))} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("the error repeats the password (%q): %v", secret, err)
		}
	}
}

// What an admin reads when the certificate is the problem, also with TLS
// from the first byte; and the session ends when the caller gives up.
func TestMailTLSFailureIsNamedAndCancelEndsTheSession(t *testing.T) {
	srv, _ := newMailServer(t, func(s *mailServer) { s.implicit = true })
	err := sendMail(context.Background(), srv.settings("tls"), "ops@example.com", testAlert, nil)
	if err == nil || !strings.Contains(err.Error(), "mail server encryption failed: the server's certificate is not from an authority this system trusts") || strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("an untrusted certificate must be named as such: %v", err)
	}
	// A server that accepts the connection and then says nothing.
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)
	start := time.Now()
	silent := SMTP{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Security: "none", From: "waf@example.com"}
	if err := sendMail(ctx, silent, "ops@example.com", testAlert, nil); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("cancelling must end a hanging session at once: %v after %v", err, time.Since(start))
	}
}

// A login in clear text is decided by where the connection ends, the name
// given to the server is the sender's domain, and long address lists stay
// within the line limit.
func TestMailLoginPeerHelloAndLongRecipientList(t *testing.T) {
	for addr, want := range map[net.Addr]bool{
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}: true, &net.TCPAddr{IP: net.ParseIP("::1")}: true,
		&net.TCPAddr{IP: net.ParseIP("192.0.2.10")}: false, &net.UnixAddr{Name: "x"}: false,
	} {
		if loopbackPeer(addr) != want {
			t.Fatalf("loopbackPeer(%v) must be %v", addr, want)
		}
	}
	if _, _, err := (loginAuth{"u", "p", false}).Start(&smtp.ServerInfo{Name: "localhost"}); err == nil {
		t.Fatal("LOGIN without TLS must be refused when the connection does not end on this machine, whatever the name")
	}
	srv, _ := newMailServer(t, nil)
	var to []string
	for i := range maxMailRecipients {
		to = append(to, fmt.Sprintf("\"%s %d\" <%s%d@example.com>", strings.Repeat("N", 40), i, strings.Repeat("a", 40), i))
	}
	a := testAlert
	a.Title = strings.Repeat("a long title with an accent é ", 30) // 900 bytes: the subject must be folded
	a.Message = "first line\r\nsecond line\rthird line"
	if err := sendMail(context.Background(), srv.settings("none"), strings.Join(to, ", "), a, nil); err != nil {
		t.Fatal(err)
	}
	if len(srv.hellos) != 1 || srv.hellos[0] != "example.com" {
		t.Fatalf("the greeting must carry the sender's domain: %v", srv.hellos)
	}
	for _, line := range strings.Split(srv.messages[0], "\r\n") {
		if len(line) > 200 {
			t.Fatalf("header or body line of %d bytes: %.80s", len(line), line)
		}
	}
	m, plain, _ := srv.last(t)
	if subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil || subject != "Zoraxy WAF – "+a.Title {
		t.Fatalf("the folded subject must read back unchanged: %q %v", subject, err)
	}
	if list, err := m.Header.AddressList("To"); err != nil || len(list) != maxMailRecipients {
		t.Fatalf("the folded To header must still list every address: %v %v", list, err)
	}
	if plain != "first line\nsecond line\nthird line\n" || strings.Contains(srv.messages[0], "=0D") {
		t.Fatalf("line ends must be normalised once: %q", plain)
	}
}

func TestMailCannotAddHeaders(t *testing.T) {
	srv, _ := newMailServer(t, nil)
	a := testAlert
	a.Title = "Attack\r\nBcc: evil@example.com\r\n\r\nbody"
	if err := sendMail(context.Background(), srv.settings("none"), "ops@example.com", a, nil); err != nil {
		t.Fatal(err)
	}
	m, _, _ := srv.last(t)
	if m.Header.Get("Bcc") != "" || len(srv.rcpts) != 1 {
		t.Fatalf("a title must never add a header or a recipient: %v %v", m.Header, srv.rcpts)
	}
	// A receiver or sender name that decodes to a line break is refused outright.
	hidden := "=?utf-8?q?Ops=0D=0ABcc:_evil@example.com?= <ops@example.com>"
	if err := sendMail(context.Background(), srv.settings("none"), hidden, testAlert, nil); err == nil || len(srv.messages) != 1 {
		t.Fatalf("an address name with an encoded line break must be refused: %v", err)
	}
	bad := srv.settings("none")
	bad.From = "=?utf-8?q?WAF=0D=0ABcc:_evil@example.com?= <waf@example.com>"
	if err := sendMail(context.Background(), bad, "ops@example.com", testAlert, nil); err == nil || len(srv.messages) != 1 {
		t.Fatalf("a sender name with an encoded line break must be refused: %v", err)
	}
}

func TestMailSettingsValidation(t *testing.T) {
	good := SMTP{Host: "smtp.example.com", Port: 587, Security: "starttls", Username: "waf", Password: "x", From: "waf@example.com"}
	base := func() Settings {
		s := Defaults()
		s.SMTP = good
		s.Sinks = []Sink{{ID: "m", Name: "ops", Format: "email", To: "ops@example.com"}}
		return s
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Settings){
		"no mail server":              func(s *Settings) { s.SMTP = SMTP{} },
		"host with port":              func(s *Settings) { s.SMTP.Host = "smtp.example.com/x" },
		"port":                        func(s *Settings) { s.SMTP.Port = 0 },
		"encryption":                  func(s *Settings) { s.SMTP.Security = "maybe" },
		"login in clear text":         func(s *Settings) { s.SMTP.Security = "none" },
		"sender":                      func(s *Settings) { s.SMTP.From = "not an address" },
		"two senders":                 func(s *Settings) { s.SMTP.From = "a@example.com, b@example.com" },
		"password without user":       func(s *Settings) { s.SMTP.Username = "" },
		"multi-line password":         func(s *Settings) { s.SMTP.Password = "a\r\nb" },
		"no recipient":                func(s *Settings) { s.Sinks[0].To = "" },
		"bad recipient":               func(s *Settings) { s.Sinks[0].To = "ops" },
		"recipient with a line break": func(s *Settings) { s.Sinks[0].To = "ops@example.com\r\nBcc: x@example.com" },
		"mail receiver with a URL":    func(s *Settings) { s.Sinks[0].URL = "https://x" },
		"webhook with addresses": func(s *Settings) {
			s.Sinks = append(s.Sinks, Sink{ID: "w", Format: "json", URL: "https://x", To: "a@example.com"})
		},
		"eleven recipients": func(s *Settings) { s.Sinks[0].To = strings.TrimSuffix(strings.Repeat("a@example.com,", 11), ",") },
	} {
		s := base()
		change(&s)
		if s.Validate() == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	// A relay on the machine itself may take a login without encryption.
	local := base()
	local.SMTP.Host, local.SMTP.Security = "127.0.0.1", "none"
	if err := local.Validate(); err != nil {
		t.Fatalf("login to loopback without encryption: %v", err)
	}
	// A half-entered mail server is checked even before the first receiver.
	draft := Defaults()
	draft.SMTP = SMTP{Host: "smtp.example.com"}
	if draft.Validate() == nil {
		t.Fatal("an incomplete mail server must be rejected, not stored")
	}
	if p := base().Public(); p.SMTP.Password != "stored" || good.Password != "x" {
		t.Fatalf("Public must mask the mail password: %+v", p.SMTP)
	}
}

// Through the notifier: the test alert reaches the mailbox, a failure names
// the receiver, and a corrected mail server clears it.
func TestNotifierSendsMail(t *testing.T) {
	srv, _ := newMailServer(t, nil)
	n := New("Zoraxy WAF", nil)
	s := Defaults()
	s.Enabled = true
	s.SMTP = srv.settings("none")
	s.SMTP.Port++ // nothing listens there
	s.Sinks = []Sink{{ID: "m", Name: "ops mail", Format: "email", To: "ops@example.com"}}
	n.Apply(s)
	if err := n.Test(context.Background()); err == nil || !strings.Contains(n.Stats().LastError, "ops mail (<ops@example.com>): mail server 127.0.0.1:") {
		t.Fatalf("a dead mail server must show as the receiver's failure: %v %q", err, n.Stats().LastError)
	}
	s.SMTP.Port--
	n.Apply(s)
	if n.Stats().LastError != "" {
		t.Fatalf("a changed mail server no longer carries the old failure: %q", n.Stats().LastError)
	}
	if err := n.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, plain, _ := srv.last(t); !strings.Contains(plain, "Zoraxy WAF alerting works") || n.Stats().Sent != 1 {
		t.Fatalf("test alert not in the mailbox: %q", plain)
	}
	if sent, err := n.ReportTo(context.Background(), "Weekly report", "✅ **No attacks from outside.**\nAll hosts block.\n\n| Requests | 2–8 Nov | 26 Oct – 1 Nov |\n|---|---:|---:|\n| Attacks | 12 | 9 |\n| Blocked | 12 | 9 |\n\n**By host**\n- `shop.example` **7**\n\n_Recorded since 2 Nov._", nil, func(string) bool { return false }); err != nil || len(sent) != 1 {
		t.Fatal(sent, err)
	}
	m, plain, htmlBody := srv.last(t)
	if subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); subject != "Zoraxy WAF – Weekly report" {
		t.Fatalf("subject %q", subject)
	}
	if !strings.Contains(plain, "Attacks: 12 · 26 Oct – 1 Nov: 9\n") || strings.Contains(plain, "|") || !strings.Contains(plain, "- shop.example 7\n") || !strings.Contains(plain, "Recorded since 2 Nov.") {
		t.Fatalf("report as plain text:\n%s", plain)
	}
	if !strings.Contains(htmlBody, "<table") || !strings.Contains(htmlBody, ">Attacks</td>") || !strings.Contains(htmlBody, `<li style="margin:3px 0"><code`) || !strings.Contains(htmlBody, `<div style="margin-top:16px"><strong>By host`) || strings.Contains(htmlBody, "|") {
		t.Fatalf("report as HTML:\n%s", htmlBody)
	}
}
