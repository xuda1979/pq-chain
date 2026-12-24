package plugin

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandshakeEndpoints(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "plugin.sock")
	for _, tc := range []struct{ line, want string }{
		{"PQPLUGIN1|stdio|1\n", "stdio"},
		{"PQPLUGIN1|" + socket + "|1\r\n", socket},
		{"PQPLUGIN1|stdio|1trailing\n", ""},
		{"PQPLUGIN1|stdio|2\n", ""},
		{"PQPLUGIN1|stdio|1|extra\n", ""},
		{"PQPLUGIN1|stdio|1", ""},
		{"PQPLUGIN1|tcp|1\n", ""},
		{"PQPLUGIN1|" + dir + "/../outside|1\n", ""},
		{strings.Repeat("X", maxHandshakeLine) + "\n", ""},
	} {
		got, err := readHandshake(bufio.NewReaderSize(strings.NewReader(tc.line), maxHandshakeLine), dir)
		if got != tc.want || (tc.want == "" && !errors.Is(err, ErrHandshake)) || (tc.want != "" && err != nil) {
			t.Fatalf("greeting %.80q: got %q, %v, want %q", tc.line, got, err, tc.want)
		}
	}
}

func stdioHelper(t *testing.T, body string) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if c.conn != c.pipes {
		t.Fatal("expected inherited pipes")
	}
	return c
}

func TestStdioNodeEOF(t *testing.T) {
	if os.Getenv("PQPLUGIN_TEST_CHILD") == "1" {
		if err := Serve(&testHandler{scheme: 2}); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Setenv("PQPLUGIN_TEST_BINARY", os.Args[0])
	c := stdioHelper(t, "PQPLUGIN_TEST_CHILD=1 exec \"$PQPLUGIN_TEST_BINARY\" -test.run='^TestStdioNodeEOF$'")
	if got, err := c.Scheme(); err != nil || got != 2 {
		t.Fatalf("scheme %d, %v", got, err)
	}
	// Simulate loss of the parent without sending a shutdown RPC or signal.
	if err := c.pipes.stdin.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.waitCh:
		if !c.cmd.ProcessState.Success() {
			t.Fatal("plugin returned an error at EOF")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("plugin did not exit on stdin EOF")
	}
	c.Close()
	c.Close()
	if _, err := os.Stat(c.sockDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary directory remained: %v", err)
	}
}

func TestStdioDeadlines(t *testing.T) {
	c := stdioHelper(t, "echo 'PQPLUGIN1|stdio|1'\nwhile read -r line; do :; done")
	if err := c.conn.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := c.conn.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
	if _, err := c.conn.Write(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write deadline: %v", err)
	}
}

func TestStdioRetireOnIDMismatch(t *testing.T) {
	c := stdioHelper(t, "echo 'PQPLUGIN1|stdio|1'\nread -r request\necho '{\"id\":999,\"result\":{\"scheme\":2}}'\nwhile read -r line; do :; done")
	if _, err := c.Scheme(); err == nil {
		t.Fatal("mismatched response accepted")
	}
	if _, err := os.Stat(c.sockDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("channel not retired: %v", err)
	}
	if _, err := c.Scheme(); err == nil {
		t.Fatal("retired channel reused")
	}
}

func TestServerRefusesUnsupportedOffer(t *testing.T) {
	t.Setenv("PLUGIN_UNIX_SOCKET_DIR", t.TempDir())
	t.Setenv(transportEnv, "unsupported")
	if err := Serve(&testHandler{scheme: 2}); err == nil || !strings.Contains(err.Error(), "unsupported RPC transport") {
		t.Fatalf("unexpected negotiation: %v", err)
	}
}
