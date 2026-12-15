package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Zoraxy stops a plugin the way StopPlugin does: GET <ui>/term, then SIGTERM
// right away. It counts a process killed by that signal as a crash ("fatal
// error ... signal: terminated") and force-kills it after 5 s. The plugin has
// to keep handling the signal after /term and exit by itself, after it has
// saved its state.
func TestStopsTheWayZoraxyStopsPlugins(t *testing.T) {
	if spec := os.Getenv("ZWP_TEST_CONFIGURE"); spec != "" {
		if err := run([]string{"-configure=" + spec}, io.Discard); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStopsTheWayZoraxyStopsPlugins$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("ZWP_TEST_CONFIGURE={\"port\":%d}", port), "ZORAXY_WAF_DATA_DIR="+t.TempDir())
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	ready := time.Now().Add(60 * time.Second)
	for {
		if r, err := http.Get(base + "/ui/term-not-yet"); err == nil {
			r.Body.Close()
			break
		}
		if time.Now().After(ready) {
			t.Fatal("plugin did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// A request still in flight keeps the shutdown busy, as Zoraxy's own
	// sniff calls do on a busy instance; SIGTERM then arrives mid-shutdown.
	busy, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	fmt.Fprintf(busy, "POST /sniff/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
	time.Sleep(100 * time.Millisecond)
	r, err := http.Get(base + "/ui/term")
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("term: %v %v", r, err)
	}
	r.Body.Close()
	time.Sleep(100 * time.Millisecond) // the handler has started the shutdown
	cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil || !cmd.ProcessState.Exited() || cmd.ProcessState.ExitCode() != 0 {
			t.Fatalf("Zoraxy reads this as a crash: %v (%v)", err, cmd.ProcessState)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still running after 5 s: Zoraxy kills it")
	}
}
