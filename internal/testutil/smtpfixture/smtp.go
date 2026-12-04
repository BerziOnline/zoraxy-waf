// Package smtpfixture provides a loopback-only SMTP server for delivery tests.
// No authentication, external DNS or upstream delivery is involved.
package smtpfixture

import (
	"bufio"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

type Server struct {
	ln        net.Listener
	wg        sync.WaitGroup
	mu        sync.Mutex
	replies   map[string][]int
	attempts  map[string]int
	delivered map[string]int
	onData    func()
	loseReply bool
	messages  map[string][]string
}

// New scripts RCPT responses per address; once the script ends, RCPT succeeds.
func New(t testing.TB, replies map[string][]int) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln, replies: replies, attempts: map[string]int{}, delivered: map[string]int{}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.serve(conn) }()
		}
	}()
	t.Cleanup(func() { ln.Close(); s.wg.Wait() })
	return s
}

func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }
func (s *Server) Counts(address string) (attempts, delivered int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts[address], s.delivered[address]
}

// OnData runs once, just before the next successful DATA reply. It can inject a
// persistence failure or a concurrent settings change without sleeps or races.
func (s *Server) OnData(fn func()) { s.mu.Lock(); s.onData = fn; s.mu.Unlock() }

// LoseNextReply accepts DATA but disconnects before its final acknowledgement.
func (s *Server) LoseNextReply() { s.mu.Lock(); s.loseReply = true; s.mu.Unlock() }
func (s *Server) Messages(address string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.messages[address]...)
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	r := textproto.NewReader(bufio.NewReader(c))
	say := func(line string) { fmt.Fprint(c, line+"\r\n") }
	say("220 local synthetic SMTP fixture")
	var accepted []string
	for {
		line, err := r.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 localhost")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			accepted = nil
			say("250 sender accepted")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			addr := strings.Trim(line[len("RCPT TO:"):], " <>")
			s.mu.Lock()
			s.attempts[addr]++
			code := 250
			if seq := s.replies[addr]; len(seq) > 0 {
				code = seq[0]
				s.replies[addr] = seq[1:]
			}
			s.mu.Unlock()
			if code == 250 {
				accepted = append(accepted, addr)
				say("250 recipient accepted")
			} else {
				say(fmt.Sprintf("%d synthetic recipient refusal", code))
			}
		case cmd == "DATA":
			say("354 send message")
			body, err := r.ReadDotBytes()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.messages == nil {
				s.messages = map[string][]string{}
			}
			for _, addr := range accepted {
				s.delivered[addr]++
				s.messages[addr] = append(s.messages[addr], string(body))
			}
			lose := s.loseReply
			s.loseReply = false
			fn := s.onData
			s.onData = nil
			s.mu.Unlock()
			if fn != nil {
				fn()
			}
			if lose {
				return
			}
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		case cmd == "RSET":
			accepted = nil
			say("250 reset")
		default:
			say("500 unsupported fixture command")
		}
	}
}
