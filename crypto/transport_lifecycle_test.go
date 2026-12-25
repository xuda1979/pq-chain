package crypto

import (
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

func assertTransportRetired(t *testing.T, tr *Transport) {
	t.Helper()
	if tr.sendKey != [sessionKeyLen]byte{} || tr.recvKey != [sessionKeyLen]byte{} {
		t.Fatal("retired session retained keys")
	}
	if err := tr.WriteFrame(nil); !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("write on retired session: %v", err)
	}
	if pt, err := tr.ReadFrame(); !errors.Is(err, ErrTransportClosed) || pt != nil {
		t.Fatalf("read on retired session: %q, %v", pt, err)
	}
}

// Simulate a writer that fails at any boundary, including after accepting
// the entire ciphertext but before signalling a successful flush.
type failingFrameWriter struct {
	DeadlineIO
	failAt string
	writes int
}

func (w *failingFrameWriter) SetWriteDeadline(time.Time) error {
	if w.failAt == "deadline" {
		return io.ErrClosedPipe
	}
	return nil
}

func (w *failingFrameWriter) Write(b []byte) (int, error) {
	w.writes++
	if (w.failAt == "header" && w.writes == 1) || (w.failAt == "body" && w.writes == 2) {
		return len(b) - 1, nil
	}
	if w.failAt == "partial" && w.writes == 2 {
		return 1, io.ErrClosedPipe
	}
	return w.DeadlineIO.Write(b)
}

func (w *failingFrameWriter) Flush() error {
	return io.ErrClosedPipe
}

func TestTransportRetiresOnWriteFailure(t *testing.T) {
	for _, at := range []string{"deadline", "header", "body", "partial", "flush"} {
		t.Run(at, func(t *testing.T) {
			client, server, _, _ := newSession(t)
			defer client.Close()
			defer server.Close()
			writer := &failingFrameWriter{DeadlineIO: client.dio, failAt: at}
			client.dio = writer
			want := io.ErrClosedPipe
			if at == "header" || at == "body" {
				want = io.ErrShortWrite
			}
			if err := client.WriteFrame([]byte("first")); !errors.Is(err, want) {
				t.Fatalf("write: %v, want %v", err, want)
			}
			writes := writer.writes
			assertTransportRetired(t, client)
			if client.sendSeq != 1 || writer.writes != writes {
				t.Fatal("failed write must spend exactly one counter and refuse later I/O")
			}
		})
	}
}

func TestTransportUsageLimits(t *testing.T) {
	for _, tc := range []string{"counter", "bytes"} {
		t.Run(tc, func(t *testing.T) {
			client, server, rec, _ := newSession(t)
			defer client.Close()
			defer server.Close()
			if tc == "counter" {
				client.sendSeq, server.recvSeq = seqLimit-1, seqLimit-1
			} else {
				client.sendBytes, server.recvBytes = byteLimit-1, byteLimit-1
			}
			if err := client.WriteFrame([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if pt, err := server.ReadFrame(); err != nil || string(pt) != "x" {
				t.Fatalf("last allowed frame: %q, %v", pt, err)
			}
			rec.to.Close()
			n := len(rec.log)
			if err := client.WriteFrame(nil); !errors.Is(err, ErrFraming) || len(rec.log) != n {
				t.Fatalf("write past limit: %v", err)
			}
			if _, err := server.ReadFrame(); !errors.Is(err, ErrFraming) {
				t.Fatalf("read past limit: %v", err)
			}
			assertTransportRetired(t, server)
			assertTransportRetired(t, client)
		})
	}
}

func TestTransportReadConcurrency(t *testing.T) {
	client, server, rec, _ := newSession(t)
	defer client.Close()
	defer server.Close()
	const n = 64
	for i := range n {
		if err := client.WriteFrame([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	rec.to.Close()
	var wg sync.WaitGroup
	results := make(chan byte, n)
	for range n {
		wg.Go(func() {
			pt, err := server.ReadFrame()
			if err != nil || len(pt) != 1 {
				t.Errorf("read: %q, %v", pt, err)
				return
			}
			results <- pt[0]
		})
	}
	wg.Wait()
	close(results)
	var seen [n]bool
	for b := range results {
		if b >= n || seen[b] {
			t.Fatalf("invalid or duplicate payload: %d", b)
		}
		seen[b] = true
	}
}

type waitingFrameReader struct {
	DeadlineIO
	started chan struct{}
	once    sync.Once
}

func (r *waitingFrameReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.DeadlineIO.Read(p)
}

func TestTransportCloseDuringRead(t *testing.T) {
	client, server, rec, _ := newSession(t)
	defer client.Close()
	defer server.Close()
	defer rec.to.Close()
	if err := server.SetMaxRecv(64); err != nil {
		t.Fatal(err)
	}
	if err := server.SetMaxRecv(65); err == nil {
		t.Fatal("raised receive limit")
	}
	r := &waitingFrameReader{DeadlineIO: server.dio, started: make(chan struct{})}
	server.dio = r
	done := make(chan error, 1)
	go func() {
		_, err := server.ReadFrame()
		done <- err
	}()
	<-r.started
	if server.SetMaxRecv(32) == nil || server.SetFrameTimeout(time.Second, time.Second) == nil {
		t.Fatal("changed session configuration while reading")
	}
	// A blocked read must not prevent an opposite-direction write or Close.
	if err := server.WriteFrame(nil); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err := client.WriteFrame([]byte("pending")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("pending read: %v", err)
	}
	assertTransportRetired(t, server)
}
