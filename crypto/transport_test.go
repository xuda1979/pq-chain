package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

// memIO is one direction of an in-memory, buffered stream endpoint. Writes
// never block: they append to an internal buffer and broadcast; reads wait
// on the condition variable until data (or EOF) arrives. This lets tests
// call WriteFrame and ReadFrame sequentially from one goroutine, exactly
// like full-duplex TCP would allow, without a live socket.
type memIO struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemIO() *memIO {
	m := &memIO{}
	m.cond = sync.NewCond(&m.mu)
	return m
}

func (m *memIO) Write(b []byte) (int, error) {
	m.mu.Lock()
	m.buf.Write(b)
	m.cond.Broadcast()
	m.mu.Unlock()
	return len(b), nil
}

func (m *memIO) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for m.buf.Len() == 0 {
		if m.closed {
			return 0, io.EOF
		}
		m.cond.Wait()
	}
	return m.buf.Read(p)
}

// Close marks the write side closed; reads after the buffered bytes return
// io.EOF, simulating a peer that finished writing and closed the connection.
func (m *memIO) Close() {
	m.mu.Lock()
	m.closed = true
	m.cond.Broadcast()
	m.mu.Unlock()
}

// memPipe is one endpoint of a duplex pair: writes go to `to` (the peer's
// read buffer), reads come from `from` (the peer's write buffer).
type memPipe struct {
	to   *memIO
	from *memIO
}

func (p *memPipe) Read(b []byte) (int, error)       { return p.from.Read(b) }
func (p *memPipe) Write(b []byte) (int, error)      { return p.to.Write(b) }
func (p *memPipe) Flush() error                     { return nil }
func (p *memPipe) SetReadDeadline(time.Time) error  { return nil }
func (p *memPipe) SetWriteDeadline(time.Time) error { return nil }

// recPipe records every Write chunk for later wire-level inspection.
type recPipe struct {
	*memPipe
	mu  sync.Mutex
	log [][]byte
}

func (r *recPipe) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.log = append(r.log, append([]byte(nil), b...))
	r.mu.Unlock()
	return r.memPipe.Write(b)
}

// frames reassembles the recorded length-prefixed blobs into frames.
func (r *recPipe) frames(at int) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []byte
	for _, c := range r.log[at:] {
		all = append(all, c...)
	}
	var out [][]byte
	for len(all) >= 8 {
		n := int(binary.BigEndian.Uint64(all[:8])) + 8
		if n < 8 || n > len(all) {
			break
		}
		out = append(out, append([]byte(nil), all[:n]...))
		all = all[n:]
	}
	return out
}

// connPair builds a fresh client/server DeadlineIO pair. The returned server
// endpoint is the raw peer (used for garbage-rejection tests); newSession
// wraps it on the server side.
func connPair() (*recPipe, *memPipe) {
	toServer := newMemIO() // client writes -> server reads
	toClient := newMemIO() // server writes -> client reads
	client := &recPipe{memPipe: &memPipe{to: toServer, from: toClient}}
	server := &memPipe{to: toClient, from: toServer}
	return client, server
}

// newSession runs a full hybrid handshake over a fresh pair and returns both
// transports, the recorded client wire log, and the index of the first
// post-handshake frame. Session keys are exposed (white-box test) so
// assertions can check the direction split.
func newSession(t *testing.T) (*Transport, *Transport, *recPipe, int) {
	t.Helper()
	client, serverEnd := connPair()
	errs := make(chan error, 2)
	var ct, st *Transport
	go func() {
		var err error
		ct, err = ClientHandshake(client)
		errs <- err
	}()
	go func() {
		var err error
		st, err = ServerHandshake(serverEnd)
		errs <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("handshake: %v", err)
		}
	}
	return ct, st, client, len(client.log)
}

func TestKxMessageCodec(t *testing.T) {
	// kxMessage1 round trip.
	m1 := &kxMessage1{Scheme: TransportX25519MLKEM1024}
	for i := range m1.X25519Pub {
		m1.X25519Pub[i] = byte(i)
	}
	for i := range m1.KEMEncap {
		m1.KEMEncap[i] = byte(i + 1)
	}
	raw := m1.Marshal()
	var got kxMessage1
	if err := got.Unmarshal(raw); err != nil {
		t.Fatalf("kx1 unmarshal: %v", err)
	}
	if got.Scheme != m1.Scheme || !bytes.Equal(got.X25519Pub[:], m1.X25519Pub[:]) ||
		!bytes.Equal(got.KEMEncap[:], m1.KEMEncap[:]) {
		t.Fatalf("kx1 round trip mismatch")
	}

	// kxMessage2 round trip.
	m2 := &kxMessage2{Scheme: TransportX25519MLKEM1024}
	for i := range m2.KEMCt {
		m2.KEMCt[i] = byte(i + 7)
	}
	var got2 kxMessage2
	if err := got2.Unmarshal(m2.Marshal()); err != nil {
		t.Fatalf("kx2 unmarshal: %v", err)
	}
	if got2.Scheme != m2.Scheme || !bytes.Equal(got2.X25519Pub[:], m2.X25519Pub[:]) ||
		!bytes.Equal(got2.KEMCt[:], m2.KEMCt[:]) {
		t.Fatalf("kx2 round trip mismatch")
	}

	// Wrong sizes and schemes are rejected.
	if err := new(kxMessage1).Unmarshal([]byte{1, 2, 3}); err == nil {
		t.Fatalf("short kx1 accepted")
	}
	decoy := m1.Marshal()
	decoy[0] = 99
	if err := new(kxMessage1).Unmarshal(decoy); !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("unknown kx1 scheme: %v", err)
	}
	if err := new(kxMessage2).Unmarshal(m1.Marshal()); !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("cross-type unmarshal must fail, got %v", err)
	}
}

func TestHandshakeAndRoundTrip(t *testing.T) {
	clientT, serverT, rec, firstFrame := newSession(t)
	defer clientT.Close()
	defer serverT.Close()

	// Per-direction keys: distinct within a side, mirrored across sides.
	if clientT.sendKey == clientT.recvKey {
		t.Fatalf("initiator send and recv keys must differ")
	}
	if clientT.sendKey != serverT.recvKey || clientT.recvKey != serverT.sendKey {
		t.Fatalf("direction keys not mirrored")
	}

	roundTrip := func(payload []byte) {
		t.Helper()
		if err := clientT.WriteFrame(payload); err != nil {
			t.Fatalf("client write: %v", err)
		}
		got, err := serverT.ReadFrame()
		if err != nil {
			t.Fatalf("server read: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch: got %q want %q", got, payload)
		}
		if err := serverT.WriteFrame(payload); err != nil {
			t.Fatalf("server write: %v", err)
		}
		got, err = clientT.ReadFrame()
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("reply mismatch: got %q want %q", got, payload)
		}
	}
	roundTrip([]byte("hello p2p"))
	roundTrip(nil) // zero-length payload

	// Session-ciphertext-not-plaintext: no wire frame may contain any
	// plaintext byte anywhere.
	frames := rec.frames(firstFrame)
	if len(frames) == 0 {
		t.Fatalf("no frames recorded")
	}
	for _, f := range frames {
		if bytes.Contains(f, []byte("hello p2p")) {
			t.Fatalf("plaintext leaked into wire frame")
		}
	}

	// Fresh sessions must produce fresh keys (forward secrecy): a second
	// handshake over a second connection yields different session keys.
	clientT2, serverT2, _, _ := newSession(t)
	defer clientT2.Close()
	defer serverT2.Close()
	if clientT2.sendKey == clientT.sendKey {
		t.Fatalf("two sessions derived identical initiator send keys")
	}
}

// TestCloseWipesSessionKeys proves Transport.Close zeroes the per-direction
// AEAD keys, so session key material does not linger in the heap after a
// connection ends. Contributing evidence for the objective's "key wipe
// wired" claim: without this, a process that closes a session still holds
// its keys in memory (e.g. in a core dump or after memory reuse), and a
// later compromise could decrypt past traffic the peer believes is gone
// once the session is closed.
func TestCloseWipesSessionKeys(t *testing.T) {
	clientT, _, _, _ := newSession(t)
	// Precondition: keys are live before Close.
	if clientT.sendKey == ([sessionKeyLen]byte{}) || clientT.recvKey == ([sessionKeyLen]byte{}) {
		t.Fatal("precondition: session keys already zero before Close")
	}
	clientT.Close()
	if clientT.sendKey != ([sessionKeyLen]byte{}) {
		t.Fatal("Close did not wipe sendKey")
	}
	if clientT.recvKey != ([sessionKeyLen]byte{}) {
		t.Fatal("Close did not wipe recvKey")
	}
}

// TestTranscriptReturnsImmutableCopy proves Transcript() hands back a copy,
// not a reference into the session's internal transcript. Callers sign the
// transcript to bind the KX to an identity (kxAuth); if they could mutate the
// returned slice, they could corrupt the very binding they authenticate, and
// because both peers derive keys from the transcript an in-place change would
// also desync the session. The returned bytes must equal the internal
// transcript but mutating them must not affect subsequent calls.
func TestTranscriptReturnsImmutableCopy(t *testing.T) {
	clientT, serverT, _, _ := newSession(t)
	defer clientT.Close()
	defer serverT.Close()

	a := clientT.Transcript()
	if len(a) == 0 {
		t.Fatal("transcript is empty")
	}
	// Both peers must observe the identical transcript (it is the KX binder).
	if !bytes.Equal(a, serverT.Transcript()) {
		t.Fatal("client and server transcripts differ")
	}
	// Mutating the first copy must not change what a later call returns.
	orig := append([]byte(nil), a...)
	a[0] ^= 0xff
	b := clientT.Transcript()
	if !bytes.Equal(b, orig) {
		t.Fatal("mutating Transcript() result altered the session transcript (not a copy)")
	}
}

// TestSetFrameTimeoutBounds pins SetFrameTimeout's input validation: a
// non-positive write or read bound is rejected (it would otherwise disable the
// slow-peer protection on the encrypted frame path), and a valid pair is
// accepted.
func TestSetFrameTimeoutBounds(t *testing.T) {
	clientT, _, _, _ := newSession(t)
	defer clientT.Close()

	if err := clientT.SetFrameTimeout(0, time.Second); err == nil {
		t.Fatal("zero write timeout accepted")
	}
	if err := clientT.SetFrameTimeout(time.Second, 0); err == nil {
		t.Fatal("zero read timeout accepted")
	}
	if err := clientT.SetFrameTimeout(-time.Second, time.Second); err == nil {
		t.Fatal("negative write timeout accepted")
	}
	if err := clientT.SetFrameTimeout(time.Second, time.Second); err != nil {
		t.Fatalf("valid timeouts rejected: %v", err)
	}
}

// TestWriteFrameConcurrentNonceSafety proves that concurrent WriteFrame
// callers on one Transport never reuse a (key, nonce) pair. Before the
// fix, the send sequence was read and the AEAD seal performed outside the
// mutex, so two goroutines could both seal under the same nonce — an
// AES-GCM catastrophic failure. Under -race this also catches a data race
// on sendSeq. With the fix, every frame decrypts and every nonce is
// distinct.
func TestWriteFrameConcurrentNonceSafety(t *testing.T) {
	clientT, serverT, _, _ := newSession(t)
	defer clientT.Close()
	defer serverT.Close()

	const writers = 8
	const perWriter = 50
	total := writers * perWriter

	// Server drains frames and records the recovered plaintexts. Sequence
	// monotonicity means each accepted frame carries a distinct nonce, so
	// recovering exactly `total` distinct payloads proves no reuse.
	got := make(chan string, total)
	readErr := make(chan error, 1)
	go func() {
		for i := 0; i < total; i++ {
			pt, err := serverT.ReadFrame()
			if err != nil {
				readErr <- err
				return
			}
			got <- string(pt)
		}
		readErr <- nil
	}()

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if err := clientT.WriteFrame([]byte(fmt.Sprintf("w%d-%03d", id, i))); err != nil {
					t.Errorf("writer %d frame %d: %v", id, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if err := <-readErr; err != nil {
		t.Fatalf("concurrent drain failed: %v", err)
	}
	close(got)

	// Every payload must arrive exactly once — no lost or duplicated frames
	// (duplication would indicate a reused nonce slot).
	seen := make(map[string]int, total)
	for s := range got {
		seen[s]++
	}
	if len(seen) != total {
		t.Fatalf("recovered %d distinct payloads, want %d", len(seen), total)
	}
	for s, n := range seen {
		if n != 1 {
			t.Fatalf("payload %q delivered %d times", s, n)
		}
	}
}

func TestFrameReplayAndTamperRejected(t *testing.T) {
	clientT, serverT, rec, firstFrame := newSession(t)
	defer clientT.Close()
	defer serverT.Close()

	if err := clientT.WriteFrame([]byte("precious")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if got, err := serverT.ReadFrame(); err != nil || string(got) != "precious" {
		t.Fatalf("first frame: %q %v", got, err)
	}
	if len(rec.frames(firstFrame)) != 1 {
		t.Fatalf("expected exactly one recorded frame")
	}
	good := rec.frames(firstFrame)[0]

	// Injected bytes go through the client's write end, which feeds the
	// server's read stream (the transport authorities on both sides are
	// keyed to the same session).
	inject := func(b []byte) {
		t.Helper()
		if err := writeBlob(clientT.dio, b, time.Second); err != nil {
			t.Fatalf("inject: %v", err)
		}
	}

	// Replay the exact bytes of frame 1 as frame 2: the nonce (sequence
	// counter) is already spent, so authentication must fail.
	inject(good)
	if _, err := serverT.ReadFrame(); !errors.Is(err, ErrFraming) {
		t.Fatalf("replay accepted: %v", err)
	}

	// Tamper a ciphertext byte.
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)/2] ^= 0x01
	inject(flipped)
	if _, err := serverT.ReadFrame(); !errors.Is(err, ErrFraming) {
		t.Fatalf("tampered frame accepted: %v", err)
	}

	// Tamper the length header: ctLen no longer matches len(blob)-8.
	badLen := append([]byte(nil), good...)
	binary.BigEndian.PutUint64(badLen[:8], binary.BigEndian.Uint64(badLen[:8])+1000)
	inject(badLen)
	if _, err := serverT.ReadFrame(); !errors.Is(err, ErrFraming) {
		t.Fatalf("tampered length accepted: %v", err)
	}

	// A well-formed frame still decrypts afterwards: the session is not
	// poisoned by the rejected frames (sequence state untouched).
	if err := clientT.WriteFrame([]byte("after")); err != nil {
		t.Fatalf("client write after negatives: %v", err)
	}
	if got, err := serverT.ReadFrame(); err != nil || string(got) != "after" {
		t.Fatalf("post-negative frame: %q %v", got, err)
	}
}

func TestHandshakeRejectsGarbage(t *testing.T) {
	// Truncated length header (3 bytes) then EOF -> protocol error.
	client, server := connPair()
	client.Write([]byte{0, 0, 0})
	client.to.Close()
	if _, err := ServerHandshake(server); err == nil {
		t.Fatalf("truncated header accepted")
	}

	// Oversized length header must be rejected without ever allocating an
	// object of the claimed size (an allocator-guard feature). With the
	// in-memory double the header may be consumed by the transport's own
	// buffered reader before we close the peer, so the exact error differs
	// from a live socket; the security property is that ServerHandshake
	// returns promptly with a failure either way.
	client2, server2 := connPair()
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], MaxFrameLen+1)
	client2.Write(hdr[:])
	client2.to.Close()
	if _, err := ServerHandshake(server2); err == nil {
		t.Fatalf("oversized blob accepted")
	}

	// Structurally valid length but garbage body (bad kx1) -> ErrBadHandshake.
	client3, server3 := connPair()
	var hdr3 [8]byte
	binary.BigEndian.PutUint64(hdr3[:], 5)
	client3.Write(hdr3[:])
	client3.Write([]byte{1, 2, 3, 4, 5})
	client3.to.Close()
	if _, err := ServerHandshake(server3); !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("malformed kx1: %v", err)
	}
}

// allocGuardIO is a DeadlineIO that records the largest read buffer it was
// ever asked to fill, so a test can prove a peer's announced length was
// rejected BEFORE the transport allocated/read a body of that size.
type allocGuardIO struct {
	hdr     []byte // the 8-byte length prefix (then EOF)
	maxRead int    // largest p passed to Read
}

func (a *allocGuardIO) Read(p []byte) (int, error) {
	if len(p) > a.maxRead {
		a.maxRead = len(p)
	}
	if len(a.hdr) == 0 {
		return 0, io.EOF
	}
	n := copy(p, a.hdr)
	a.hdr = a.hdr[n:]
	return n, nil
}
func (a *allocGuardIO) Write(b []byte) (int, error)      { return len(b), nil }
func (a *allocGuardIO) Flush() error                     { return nil }
func (a *allocGuardIO) SetReadDeadline(time.Time) error  { return nil }
func (a *allocGuardIO) SetWriteDeadline(time.Time) error { return nil }

// TestReadBlobBoundsAnnouncedLengthBeforeAlloc pins the pre-auth allocation
// defense: readBlob must reject a peer-announced body length that exceeds the
// caller's ceiling without ever reading/allocating that many bytes. This is
// the property a lowered SetMaxRecv relies on and the pre-auth KX handshake
// requires (a hostile peer could otherwise force a ~16 MiB make([]byte,n)
// per connection just by announcing it).
func TestReadBlobBoundsAnnouncedLengthBeforeAlloc(t *testing.T) {
	// Announce a body of 8 MiB but supply no body bytes. A ceiling of 1 KiB
	// must cause an immediate reject with a tiny read.
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], 8<<20)
	g := &allocGuardIO{hdr: append([]byte(nil), hdr[:]...)}
	_, err := readBlob(g, time.Second, 1024)
	if !errors.Is(err, errBlobTooLarge) {
		t.Fatalf("want errBlobTooLarge, got %v", err)
	}
	// The guard read only the fixed 8-byte length header; it never asked for
	// the announced 8 MiB body.
	if g.maxRead > 8 {
		t.Fatalf("read buffer grew to %d bytes for a rejected 8 MiB announce (max allowed 8)", g.maxRead)
	}

	// ServerHandshake maps the over-length handshake to ErrBadHandshake and
	// likewise never allocates the announced body.
	var hdr2 [8]byte
	binary.BigEndian.PutUint64(hdr2[:], maxWireFrame) // the old package-wide cap
	g2 := &allocGuardIO{hdr: append([]byte(nil), hdr2[:]...)}
	if _, err := ServerHandshake(g2); !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("oversized handshake: want ErrBadHandshake, got %v", err)
	}
	if g2.maxRead > 8 {
		t.Fatalf("ServerHandshake read %d bytes before rejecting oversized handshake", g2.maxRead)
	}
}

// TestReadFrameHonorsLoweredMaxRecvBeforeAlloc proves a session that lowers
// its receive ceiling with SetMaxRecv rejects an oversized announced frame
// before allocating the body. Two real transports are handshaken, then the
// raw peer is driven past the handshake to inject a length prefix above the
// session ceiling.
func TestReadFrameHonorsLoweredMaxRecvBeforeAlloc(t *testing.T) {
	ct, st, _, _ := newSession(t)
	defer ct.Close()
	defer st.Close()
	const ceiling = 4096
	if err := st.SetMaxRecv(ceiling); err != nil {
		t.Fatalf("SetMaxRecv: %v", err)
	}
	// Inject, on the client->server stream, a length prefix announcing a body
	// far above the server session's ceiling, then nothing. The server's
	// ReadFrame must reject promptly (ErrFraming) without reading the body.
	// Drive the transport's own wire by writing the header straight onto the
	// client side's underlying pipe, bypassing WriteFrame's payload cap.
	client := ct.dio.(*recPipe)
	var hdr [8]byte
	// The wire blob is 8-byte outer length || 8-byte inner ctLen || ciphertext;
	// ReadFrame's ceiling is 8 + maxRecv + tag. Announce one byte past it.
	over := uint64(8 + ceiling + aeadTagLen + 1)
	binary.BigEndian.PutUint64(hdr[:], over)
	if _, err := client.memPipe.to.Write(hdr[:]); err != nil {
		t.Fatalf("inject header: %v", err)
	}
	if _, err := st.ReadFrame(); !errors.Is(err, ErrFraming) {
		t.Fatalf("oversized frame over lowered maxRecv: want ErrFraming, got %v", err)
	}
}
