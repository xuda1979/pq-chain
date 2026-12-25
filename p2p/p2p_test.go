package p2p

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

// memChain is an in-memory chain backend for tests.
type memChain struct {
	blocks  []*protocol.Block
	headers []protocol.BlockHeader
}

func newMemChain(n int) *memChain {
	m := &memChain{}
	for i := 1; i <= n; i++ {
		h := protocol.BlockHeader{Version: 1, Height: uint64(i), Timestamp: 1730000000000 + uint64(i*1000)}
		if i > 1 {
			h.PrevHash = m.blocks[i-2].Header.Hash()
		} else {
			h.PrevHash = protocol.ZeroHash
		}
		b := &protocol.Block{Header: h}
		b.Transactions = []*protocol.Transaction{
			{Nonce: uint64(i), Kind: protocol.TxTransfer, Amount: uint64(i), Fee: 5, SigScheme: protocol.SchemeMLDSA65},
		}
		h.TxRoot = b.ComputeTxRoot()
		h.ProposerSig = []byte{0x11, 0x22}
		b.Header = h
		m.blocks = append(m.blocks, b)
		m.headers = append(m.headers, h)
	}
	return m
}

// Height implements Chain.
func (m *memChain) Height() uint64 { return uint64(len(m.blocks)) }

// Headers implements Chain.
func (m *memChain) Headers(start uint64, count uint32) ([]protocol.BlockHeader, error) {
	if start < 1 || start > uint64(len(m.headers)) {
		return nil, fmt.Errorf("start %d out of range", start)
	}
	end := start + uint64(count)
	if end > uint64(len(m.headers)) {
		end = uint64(len(m.headers))
	}
	return m.headers[start-1 : end], nil
}

// Block implements Chain.
func (m *memChain) Block(height uint64) (*protocol.Block, error) {
	if height < 1 || height > uint64(len(m.blocks)) {
		return nil, fmt.Errorf("block %d out of range", height)
	}
	return m.blocks[height-1], nil
}

func testRegistry(t *testing.T) (*crypto.Registry, func() crypto.Signer) {
	t.Helper()
	suite := crypto.NewMLDSA65()
	reg := crypto.NewRegistry()
	if err := reg.Register(suite); err != nil {
		t.Fatal(err)
	}
	return reg, func() crypto.Signer { return crypto.NewMLDSA65() }
}

func TestHandshakeVerify(t *testing.T) {
	reg, newsuite := testRegistry(t)
	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	addr, err := id.Address()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handshake{Address: addr, Height: 9}
	copy(h.Nonce[:], randomNonce())
	if err := id.signHandshake(newsuite(), h); err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(reg); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Corrupt the signature, must fail.
	h.Signature[0] ^= 0xFF
	if err := h.Verify(reg); err == nil {
		t.Fatal("corrupt signature must not verify")
	}
}

func TestMsgRoundTrip(t *testing.T) {
	msgs := []*Message{
		{Type: MsgHello, Version: ProtocolVersion, Height: 7},
		{Type: MsgGetHeaders, Start: 3, Count: 100},
		{Type: MsgGetBlock, BlockHeight: 5},
	}
	for _, m0 := range msgs {
		var m1 Message
		if err := m1.Unmarshal(m0.Marshal()); err != nil {
			t.Fatalf("roundtrip %d: %v", m0.Type, err)
		}
	}

	// Headers message.
	var hs []protocol.BlockHeader
	for i := uint64(1); i <= 3; i++ {
		h := protocol.BlockHeader{Version: 1, Height: i}
		hs = append(hs, h)
	}
	hm := &Message{Type: MsgHeaders, Headers: hs}
	var hm2 Message
	if err := hm2.Unmarshal(hm.Marshal()); err != nil {
		t.Fatal(err)
	}
	if len(hm2.Headers) != 3 || hm2.Headers[1].Height != 2 {
		t.Fatal("headers roundtrip mismatch")
	}

	// Block message.
	b := &protocol.Block{
		Header:       protocol.BlockHeader{Version: 1, Height: 4},
		Transactions: []*protocol.Transaction{{Nonce: 1, Kind: protocol.TxTransfer, SigScheme: protocol.SchemeMLDSA65}},
	}
	bm := &Message{Type: MsgBlock, Block: *b}
	var bm2 Message
	if err := bm2.Unmarshal(bm.Marshal()); err != nil {
		t.Fatal(err)
	}
	if bm2.Block.Header.Hash() != b.Header.Hash() {
		t.Fatal("block roundtrip mismatch")
	}
}

// TestMessageUnmarshalRejectsMalformed pins the strict-decoding rejections in
// Message.Unmarshal. These are anti-malleability guards on hostile wire input:
// any peer controls these bytes, so each malformed shape must be rejected
// deterministically (not merely caught by fuzzing). A silent accept here would
// let two distinct byte strings decode to the same message and break the
// canonical-encoding assumption the rest of the protocol relies on.
func TestMessageUnmarshalRejectsMalformed(t *testing.T) {
	// Unknown message type.
	if err := (&Message{}).Unmarshal([]byte{0xFF}); err == nil {
		t.Fatal("unknown message type accepted")
	}
	// Trailing bytes after an otherwise valid message.
	valid := (&Message{Type: MsgGetBlock, BlockHeight: 7}).Marshal()
	if err := (&Message{}).Unmarshal(append(append([]byte(nil), valid...), 0x00)); !errors.Is(err, protocol.ErrTrailingBytes) {
		t.Fatalf("trailing bytes: want ErrTrailingBytes, got %v", err)
	}
	// GetHeaders count of 0 and count above MaxHeadersPerResponse: both out of
	// range. Build the raw wire form by hand (the Marshal path won't emit an
	// invalid count).
	mkGetHeaders := func(count uint32) []byte {
		b := []byte{byte(MsgGetHeaders)}
		b = protocol.PutUint64(b, 1)
		b = protocol.PutUint32(b, count)
		return b
	}
	if err := (&Message{}).Unmarshal(mkGetHeaders(0)); err == nil {
		t.Fatal("GetHeaders count 0 accepted")
	}
	if err := (&Message{}).Unmarshal(mkGetHeaders(MaxHeadersPerResponse + 1)); err == nil {
		t.Fatal("GetHeaders count above limit accepted")
	}
	// Headers message announcing more than the per-response limit.
	{
		b := []byte{byte(MsgHeaders)}
		b = protocol.PutUint32(b, MaxHeadersPerResponse+1)
		if err := (&Message{}).Unmarshal(b); err == nil {
			t.Fatal("Headers count above limit accepted")
		}
	}
	// Truncated messages (missing required fields) must error, not panic.
	for _, trunc := range [][]byte{
		{byte(MsgHello)},    // missing Version+Height
		{byte(MsgGetBlock)}, // missing BlockHeight
		{byte(MsgBlock)},    // missing block body
		{byte(MsgKxAuth)},   // missing signature bytes
	} {
		if err := (&Message{}).Unmarshal(trunc); err == nil {
			t.Fatalf("truncated message %x accepted", trunc)
		}
	}
}

// TestHandshakeVerifyRejectsKeySizeMismatch pins the fast key-size guard in
// Handshake.Verify: a handshake whose declared scheme expects a different
// public-key length must be rejected up front, before any signature work, so a
// peer cannot use a short/long key to probe verification behavior.
func TestHandshakeVerifyRejectsKeySizeMismatch(t *testing.T) {
	reg, newsuite := testRegistry(t)
	suite := newsuite()
	pk, _, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := crypto.DeriveAddress(suite.Scheme(), pk)
	if err != nil {
		t.Fatal(err)
	}
	// Correct size+key, but signature absent: rejected at the signature step,
	// not the size step. This is the non-vacuous baseline for the size case.
	h := &Handshake{Address: addr, Scheme: suite.Scheme(), PublicKey: pk}
	if err := h.Verify(reg); err == nil {
		t.Fatal("handshake with no signature accepted")
	}
	// Wrong key length for the declared scheme: rejected before Verify.
	bad := &Handshake{Address: addr, Scheme: suite.Scheme(), PublicKey: pk[:len(pk)-1]}
	err = bad.Verify(reg)
	if err == nil {
		t.Fatal("handshake with wrong-size key accepted")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("key size")) {
		t.Fatalf("wrong-size key rejected for wrong reason: %v", err)
	}
}

func TestSyncOverLoopback(t *testing.T) {
	reg, newsuite := testRegistry(t)

	serverChain := newMemChain(50)
	serverID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: serverChain}
	srv, err := Listen(cfg, serverID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)

	// Second node with an empty chain syncs the whole 50 from the server.
	clientChain := newMemChain(0)
	clientID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	ccfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: clientChain}
	client := NewClient(ccfg, clientID)

	peer, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer peer.Close()

	var got []uint64
	last, err := Sync(peer, 0, 10, func(b *protocol.Block) error {
		got = append(got, b.Header.Height)
		return nil
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if last != 50 {
		t.Fatalf("synced to %d, want 50", last)
	}
	if len(got) != 50 {
		t.Fatalf("got %d blocks, want 50", len(got))
	}
	for i, h := range got {
		if h != uint64(i+1) {
			t.Fatalf("height %d out of order at %d", h, i)
		}
	}

	// Idle sync (local already at head) is a no-op.
	localChain := serverChain
	if err := serverChain.reappend(0); err != nil {
		t.Fatal(err)
	}
	peer2, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer peer2.Close()
	last2, err := Sync(peer2, 50, 10, func(b *protocol.Block) error { return nil })
	if err != nil {
		t.Fatalf("idle sync: %v", err)
	}
	if last2 != 50 {
		t.Fatalf("idle sync last=%d, want 50", last2)
	}
	_ = localChain
}

// reappend is a no-op stub the test uses to keep memChain valid.
func (m *memChain) reappend(n int) error { return nil }

// TestConcurrentClientsFanInSoak is the production fan-in behavior: N
// independent honest peers dial the same seed simultaneously over real TCP,
// complete N separate hybrid-handshake + KX-auth sessions, and sync the full
// chain concurrently. Every peer must converge on the exact same chain, in
// order, exactly once. This exercises the concurrency class the F9
// nonce-reuse fix protects (many writers, each on its own single-writer
// Transport), the server's per-connection handler goroutines, and session
// isolation — with -race it catches any shared-state or nonce-slot defect
// that a single sequential client never touches.
func TestConcurrentClientsFanInSoak(t *testing.T) {
	reg, newsuite := testRegistry(t)
	const chainLen = 40
	const clients = 16

	serverChain := newMemChain(chainLen)
	srv, cancel := setUpServer(t, reg, newsuite, serverChain)
	defer cancel()
	addr := srv.Addr().String()

	var wg sync.WaitGroup
	errs := make(chan error, clients)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := NewIdentity(newsuite())
			if err != nil {
				errs <- err
				return
			}
			client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(0)}, id)
			peer, err := client.Dial(addr)
			if err != nil {
				errs <- fmt.Errorf("dial: %w", err)
				return
			}
			defer peer.Close()
			var got []uint64
			last, err := Sync(peer, 0, 7, func(b *protocol.Block) error {
				got = append(got, b.Header.Height)
				return nil
			})
			if err != nil {
				errs <- fmt.Errorf("sync: %w", err)
				return
			}
			if last != chainLen || len(got) != chainLen {
				errs <- fmt.Errorf("synced to %d with %d blocks, want %d", last, len(got), chainLen)
				return
			}
			for j, h := range got {
				if h != uint64(j+1) {
					errs <- fmt.Errorf("height %d out of order at %d", h, j)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent fan-in: %v", err)
	}
}

// setUpServer starts a headless server with the given chain length and
// returns it plus the cancel function for its Serve context.
func setUpServer(t *testing.T, reg *crypto.Registry, newsuite func() crypto.Signer, chain *memChain) (*Server, context.CancelFunc) {
	t.Helper()
	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Listen(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: chain}, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx)
	return srv, cancel
}

// TestWireCarriesNoPlaintextFrames is the F1 end-to-end confidentiality
// control: a full chain sync runs through a byte-recording proxy, and the
// captured wire bytes must never contain the plaintext encoding of the
// frames the client sends. Under the pre-F1 plaintext p2p this pattern
// appeared verbatim on the wire; with session encryption it cannot.
func TestWireCarriesNoPlaintextFrames(t *testing.T) {
	reg, newsuite := testRegistry(t)
	srv, _ := setUpServer(t, reg, newsuite, newMemChain(50))

	// Byte-recording proxy in front of the server.
	lip, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lip.Close()
	target := srv.Addr().String()
	var mu sync.Mutex
	var seen []byte
	go func() {
		for {
			prox, err := lip.Accept()
			if err != nil {
				return
			}
			up, err := net.DialTimeout("tcp", target, dialTimeout)
			if err != nil {
				prox.Close()
				continue
			}
			relay := func(dst, src net.Conn) {
				buf := make([]byte, 8192)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						mu.Lock()
						seen = append(seen, buf[:n]...)
						mu.Unlock()
						dst.Write(buf[:n])
					}
					if err != nil {
						break
					}
				}
				dst.Close()
			}
			go relay(up, prox)
			go relay(prox, up)
		}
	}()

	clientChain := newMemChain(0)
	clientID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: clientChain}, clientID)
	peer, err := client.Dial(lip.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer peer.Close()
	if _, err := Sync(peer, 0, 10, func(b *protocol.Block) error { return nil }); err != nil {
		t.Fatalf("sync: %v", err)
	}

	// The first request Sync issues is GetHeaders(start=1, count=10); its
	// plaintext Marshal() is type byte 02 followed by the LE fields. The
	// full on-wire plaintext frame (4-byte LE length prefix + body) is
	// exactly those 17 bytes. It must never appear in any captured stream.
	body := (&Message{Type: MsgGetHeaders, Start: 1, Count: 10}).Marshal()
	want := append([]byte{byte(len(body)), 0, 0, 0}, body...) // LE32 body length
	mu.Lock()
	captured := append([]byte(nil), seen...)
	mu.Unlock()
	if len(captured) == 0 {
		t.Fatal("proxy captured no traffic")
	}
	if bytes.Contains(captured, want) {
		t.Fatal("plaintext request frame observed on the wire (F1 regression)")
	}
}

// TestServerSurvivesHostilePeers proves a node's accept loop is resilient to
// misbehaving peers: a peer that sends garbage instead of a handshake, and a
// peer that announces an oversize frame, must each be dropped without
// crashing or wedging the server, and an honest node must still be able to
// dial in and sync afterwards. This is the DoS/fault-tolerance property a
// production node needs against "behaviors from different nodes".
func TestServerSurvivesHostilePeers(t *testing.T) {
	reg, newsuite := testRegistry(t)
	srv, cancel := setUpServer(t, reg, newsuite, newMemChain(20))
	defer cancel()

	// 1. Peer that opens a connection and writes non-handshake garbage.
	nc1, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	// A raw blob whose declared length is small but whose body is junk: the
	// server reads it, fails Handshake.Unmarshal, and drops the conn.
	if err := newConn(nc1).writeRaw([]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	nc1.Close()

	// 2. Peer that announces an oversize frame length (> maxFrame) and then
	// stalls: the server's readRaw must reject the length and drop it.
	nc2, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var huge [4]byte
	binary.LittleEndian.PutUint32(huge[:], maxFrame+1)
	if _, err := nc2.Write(huge[:]); err != nil {
		t.Fatal(err)
	}
	nc2.Close()

	// 2b. Peer that announces a pre-auth handshake larger than maxHandshakeLen
	// but well under the general maxFrame (e.g. 1 MiB): the old readRaw would
	// have accepted the length and allocated 1 MiB before reading, per
	// connection, with no authentication. It must now be shed at the length
	// check without a large allocation.
	nc3, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var mid [4]byte
	binary.LittleEndian.PutUint32(mid[:], maxHandshakeLen+1) // just over the handshake cap
	if _, err := nc3.Write(mid[:]); err != nil {
		t.Fatal(err)
	}
	// Send a few body bytes then stall; the server must reject on the length
	// prefix alone and drop the conn rather than block or allocate the body.
	nc3.Write([]byte{0x00, 0x01, 0x02, 0x03})
	nc3.Close()

	// 3. After the abuse, an honest node must still handshake + sync fully:
	// the server kept serving.
	honestID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(0)}, honestID)
	peer, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatalf("honest dial after hostile peers: %v", err)
	}
	defer peer.Close()
	var got int
	if _, err := Sync(peer, 0, 10, func(b *protocol.Block) error { got++; return nil }); err != nil {
		t.Fatalf("honest sync after hostile peers: %v", err)
	}
	if got != 20 {
		t.Fatalf("honest node synced %d blocks after abuse, want 20", got)
	}
}

// TestServerHostileBurstDoesNotDisturbHonestSync runs honest clients doing
// full chain syncs CONCURRENTLY with a burst of hostile peers injecting
// garbage handshakes, oversize frame lengths and truncated writes on the same
// small-capacity server. Every honest client must still complete its sync
// correctly: each connection is handled independently, so one peer's
// malformed or truncated traffic can never corrupt another peer's session,
// starve the accept loop, or wedge the server. This is the "behaviours from
// different nodes at once" isolation property a production node needs.
func TestServerHostileBurstDoesNotDisturbHonestSync(t *testing.T) {
	reg, newsuite := testRegistry(t)
	const chainLen = 40
	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	// A small MaxConns makes the hostile burst contend with honest clients for
	// handler slots, exercising the isolation harder than the default cap.
	srv, err := Listen(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(chainLen), MaxConns: 8}, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	addr := srv.Addr().String()

	stop := make(chan struct{})
	var hostile sync.WaitGroup
	// Hostile peers: three flavours, looping until the honest clients finish.
	for i := 0; i < 24; i++ {
		hostile.Add(1)
		go func(kind int) {
			defer hostile.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				nc, err := net.DialTimeout("tcp", addr, dialTimeout)
				if err != nil {
					continue
				}
				switch kind % 3 {
				case 0: // garbage handshake body
					var lb [4]byte
					binary.LittleEndian.PutUint32(lb[:], 6)
					nc.Write(lb[:])
					nc.Write([]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01})
				case 1: // oversize announced frame length
					var huge [4]byte
					binary.LittleEndian.PutUint32(huge[:], maxFrame+1)
					nc.Write(huge[:])
				case 2: // truncated: announce length then send nothing
					var lb [4]byte
					binary.LittleEndian.PutUint32(lb[:], 100)
					nc.Write(lb[:])
					time.Sleep(2 * time.Millisecond)
				}
				nc.Close()
			}
		}(i)
	}

	// Honest clients run their full syncs concurrently with the burst.
	const honest = 8
	var wg sync.WaitGroup
	errs := make(chan error, honest)
	for i := 0; i < honest; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := NewIdentity(newsuite())
			if err != nil {
				errs <- err
				return
			}
			client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(0)}, id)
			peer, err := client.Dial(addr)
			if err != nil {
				errs <- fmt.Errorf("dial: %w", err)
				return
			}
			defer peer.Close()
			var got []uint64
			last, err := Sync(peer, 0, 7, func(b *protocol.Block) error {
				got = append(got, b.Header.Height)
				return nil
			})
			if err != nil {
				errs <- fmt.Errorf("sync under hostile burst: %w", err)
				return
			}
			if last != chainLen || len(got) != chainLen {
				errs <- fmt.Errorf("synced to %d with %d blocks under burst, want %d", last, len(got), chainLen)
				return
			}
			for j, h := range got {
				if h != uint64(j+1) {
					errs <- fmt.Errorf("height %d out of order at %d under burst", h, j)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	hostile.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// TestServerConnectionCapBoundsConcurrentHandlers proves the accept loop caps
// concurrently-handled connections: with MaxConns=2, two peers that connect
// and then stall mid-handshake occupy both slots, so a third connection is
// not accepted/handled until a slot frees. Once a stalled peer disconnects
// (freeing its slot), the third connection is promptly handled. This is the
// backpressure property that stops a connection flood from pinning unbounded
// goroutines, sockets and buffers.
func TestServerConnectionCapBoundsConcurrentHandlers(t *testing.T) {
	reg, newsuite := testRegistry(t)
	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Listen(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(1), MaxConns: 2}, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)

	// Two peers connect and stall: they occupy both handler slots because
	// each is blocked reading a handshake (with a 15s handshake timeout).
	nc1, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer nc1.Close()
	nc2, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer nc2.Close()

	// Give the server a moment to accept both into their handlers.
	time.Sleep(50 * time.Millisecond)

	// The third connection lands in the OS backlog; with the cap saturated
	// it must NOT be serviced yet. An honest client's dial would block in
	// the handshake, so a short read deadline on the socket should time out:
	// the server has not written its handshake because it never accepted it.
	nc3, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatalf("dial third: %v", err)
	}
	defer nc3.Close()
	// Queue a fully signed client greeting. An idle connection alone
	// cannot distinguish a queued client from a server waiting for input.
	client, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	addr, err := client.Address()
	if err != nil {
		t.Fatal(err)
	}
	hello := &Handshake{Address: addr}
	copy(hello.Nonce[:], randomNonce())
	if err := client.signHandshake(newsuite(), hello); err != nil {
		t.Fatal(err)
	}
	if err := newConn(nc3).writeRaw(hello.Marshal()); err != nil {
		t.Fatal(err)
	}
	nc3.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var probe [1]byte
	if _, err := nc3.Read(probe[:]); err == nil {
		t.Fatal("third connection was serviced while MaxConns was saturated")
	}

	// Free one slot: the stalled peer disconnects, its handler returns, and
	// the queued third connection should then be accepted and served (the
	// server writes its handshake).
	nc1.Close()
	nc3.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(nc3, probe[:]); err != nil {
		t.Fatalf("third connection not serviced after a slot freed: %v", err)
	}
}

// TestKxAuthRequired is the relay-MITM control: a peer that completes the
// identity handshake and the hybrid KX but then skips the transcript-bound
// authentication and sends an application frame directly must be rejected.
// The server reads the first decrypted frame as the KX-auth proof and
// drops the connection when it is not one.
func TestKxAuthRequired(t *testing.T) {
	reg, newsuite := testRegistry(t)
	srv, cancel := setUpServer(t, reg, newsuite, newMemChain(1))
	defer cancel()

	nc, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	c := newConn(nc)

	// Legitimate identity handshake.
	rogueID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	raddr, err := rogueID.Address()
	if err != nil {
		t.Fatal(err)
	}
	oh := &Handshake{Address: raddr, Height: 0}
	copy(oh.Nonce[:], randomNonce())
	if err := rogueID.signHandshake(newsuite(), oh); err != nil {
		t.Fatal(err)
	}
	if err := c.writeRaw(oh.Marshal()); err != nil {
		t.Fatal(err)
	}
	raw, err := readRaw(c.r, nc, handshakeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var sh Handshake
	if err := sh.Unmarshal(raw); err != nil {
		t.Fatal(err)
	}
	if err := sh.Verify(reg); err != nil {
		t.Fatal(err)
	}

	// Complete the hybrid KX (initiator side): the server sends its own
	// confirmation frame here (its MsgKxAuth, since both sides announce the
	// KX before reading the peer's).
	if err := c.exchangeKx(false); err != nil {
		t.Fatalf("kx: %v", err)
	}

	// Consume the server's KxAuth frame, then skip ours and fire an
	// application frame directly: the server must see a non-MsgKxAuth first
	// frame and drop the session.
	first, err := c.readFrame()
	if err != nil {
		t.Fatalf("read server kx-auth: %v", err)
	}
	if first.Type != MsgKxAuth {
		t.Fatalf("server first frame type %d, want MsgKxAuth", first.Type)
	}
	if err := c.writeFrame(&Message{Type: MsgGetHeaders, Start: 1, Count: 1}); err != nil {
		t.Fatal(err)
	}
	// The server must have rejected the session: the connection is closed
	// and there is no reply to read.
	if _, err := c.readFrame(); err == nil {
		t.Fatal("server accepted a peer that never authenticated the KX")
	}
}

// kxAwareDial completes the identity handshake and the hybrid KX as the
// initiator but returns control before sending the KxAuth proof, so a test
// can craft that proof itself. It consumes the server's KxAuth frame. The
// returned conn has sendSeq==recvSeq==1 (the server's proof read consumed
// one), so the crafted proof must be the next write.
func kxAwareDial(t *testing.T, srv *Server, reg *crypto.Registry, newsuite func() crypto.Signer) (*conn, *Handshake, protocol.Address, *Identity) {
	t.Helper()
	nc, err := net.DialTimeout("tcp", srv.Addr().String(), dialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	c := newConn(nc)

	rogueID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	raddr, err := rogueID.Address()
	if err != nil {
		t.Fatal(err)
	}
	oh := &Handshake{Address: raddr, Height: 0}
	copy(oh.Nonce[:], randomNonce())
	if err := rogueID.signHandshake(newsuite(), oh); err != nil {
		t.Fatal(err)
	}
	if err := c.writeRaw(oh.Marshal()); err != nil {
		t.Fatal(err)
	}
	raw, err := readRaw(c.r, nc, handshakeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var sh Handshake
	if err := sh.Unmarshal(raw); err != nil {
		t.Fatal(err)
	}
	if err := sh.Verify(reg); err != nil {
		t.Fatal(err)
	}
	if err := c.exchangeKx(false); err != nil {
		t.Fatalf("kx: %v", err)
	}
	// Server sends its KxAuth immediately (both sides announce before
	// reading); consume it so the sequence numbers line up.
	if first, err := c.readFrame(); err != nil || first.Type != MsgKxAuth {
		t.Fatalf("server kx-auth: %v (%v)", err, first != nil)
	}
	return c, &sh, raddr, rogueID
}

// kxAuthMessage reconstructs exactly the bytes a peer signs for its KxAuth
// proof, given the KX transcript and the (myAddr, peerAddr) ordering.
func kxAuthMessage(transcript []byte, myAddr, peerAddr protocol.Address) []byte {
	var msg []byte
	msg = append(msg, kxAuthPrefix...)
	msg = append(msg, protocol.ChainID...)
	msg = append(msg, byte(ProtocolVersion))
	msg = append(msg, myAddr[:]...)
	msg = append(msg, peerAddr[:]...)
	msg = append(msg, transcript...)
	return msg
}

// TestKxAuthBindingRejectsSplice is the cryptographic companion to
// TestKxAuthRequired: it proves the KxAuth proof is bound to BOTH the
// verified identity key and the live session transcript, not merely that
// some MsgKxAuth frame arrives. Two attacks a relaying MITM could attempt:
//
//  1. Present a valid identity but sign the proof with a DIFFERENT key
//     (the attacker's own) — must be rejected because the server verifies
//     under the identity key it saw in the handshake.
//  2. Sign with the correct identity key but over a FOREIGN transcript
//     (splicing a different session's keys) — must be rejected because the
//     server reconstructs the proof over ITS live transcript.
//
// Both must drop the connection.
func TestKxAuthBindingRejectsSplice(t *testing.T) {
	t.Run("wrong_signing_key", func(t *testing.T) {
		reg, newsuite := testRegistry(t)
		srv, cancel := setUpServer(t, reg, newsuite, newMemChain(1))
		defer cancel()

		c, sh, raddr, _ := kxAwareDial(t, srv, reg, newsuite)
		msg := kxAuthMessage(c.sx.Transcript(), raddr, sh.Address)

		// Attacker holds a different key; the identity key the server will
		// verify against is raddr's, so this signature must not validate.
		attacker, err := NewIdentity(newsuite())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := newsuite().Sign(attacker.SK, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.writeFrame(&Message{Type: MsgKxAuth, KxSig: sig}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.readFrame(); err == nil {
			t.Fatal("server accepted a KxAuth signed by the wrong key")
		}
	})

	t.Run("foreign_transcript", func(t *testing.T) {
		reg, newsuite := testRegistry(t)
		srv, cancel := setUpServer(t, reg, newsuite, newMemChain(1))
		defer cancel()

		c, sh, raddr, rogueID := kxAwareDial(t, srv, reg, newsuite)

		// Sign with the correct identity key but over a tampered transcript:
		// this models a MITM splicing a different session's KX into the
		// authenticated identity. Flip one transcript byte.
		foreign := append([]byte(nil), c.sx.Transcript()...)
		foreign[len(foreign)-1] ^= 0xff
		msg := kxAuthMessage(foreign, raddr, sh.Address)
		sig, err := newsuite().Sign(rogueID.SK, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.writeFrame(&Message{Type: MsgKxAuth, KxSig: sig}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.readFrame(); err == nil {
			t.Fatal("server accepted a KxAuth over a spliced/foreign transcript")
		}
	})
}

// blockingWriteConn is a net.Conn whose Write simulates a peer that never
// drains its receive window, and records whether a write deadline was set.
type blockingWriteConn struct {
	net.Conn
	deadlineSet bool
}

func (b *blockingWriteConn) SetWriteDeadline(t time.Time) error {
	b.deadlineSet = true
	return b.Conn.SetWriteDeadline(t)
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	// Emulate a full send window: the write would block. A deadline-bounded
	// writeRaw still sets the deadline before writing, so the write returns.
	time.Sleep(50 * time.Millisecond)
	return 0, errors.New("would block: peer not reading")
}

// TestWriteRawSetsHandshakeWriteDeadline is the regression for the slowloris
// gap: the opening plaintext handshake write (writeRaw) must apply a write
// deadline so a peer that never drains its receive window cannot block the
// server handshake forever and hold a MaxConns slot. Before the fix writeRaw
// wrote with no deadline, so enough stalled peers exhausted the accept cap.
func TestWriteRawSetsHandshakeWriteDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	bw := &blockingWriteConn{Conn: client}
	if err := newConn(bw).writeRaw([]byte("handshake")); err == nil {
		t.Fatal("writeRaw returned nil despite a non-reading peer")
	}
	if !bw.deadlineSet {
		t.Fatal("writeRaw did not set a write deadline; a stalled peer could block the handshake indefinitely")
	}
}

func TestConcurrentRequestsSharePeer(t *testing.T) {
	const n = 32
	reg, suite := testRegistry(t)
	srv, cancel := setUpServer(t, reg, suite, newMemChain(n))
	defer cancel()
	id, err := NewIdentity(suite())
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: suite, Chain: newMemChain(0)}, id)
	peer, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			want := uint64(i + 1)
			block, err := GetBlock(peer, want)
			if err != nil {
				t.Errorf("block %d: %v", want, err)
			} else if block.Header.Height != want {
				t.Errorf("requested height %d, received %d", want, block.Header.Height)
			}
		})
	}
	wg.Wait()
}

// A rejected greeting must never invoke the local signer. The authenticated
// path, including the later transcript proof, is exercised by TestKxAuthRequired.
func TestServerChecksGreetingBeforeSigning(t *testing.T) {
	reg, fresh := testRegistry(t)
	id, err := NewIdentity(fresh())
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{cfg: Config{Registry: reg, Chain: newMemChain(1), NewSuite: func() crypto.Signer {
		t.Fatal("selected a signer before checking the peer greeting")
		return nil
	}}, id: id}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 1)
	go func() { done <- newConn(right).writeRaw([]byte("incomplete")) }()
	if _, err := srv.acceptHandshake(left); err == nil {
		t.Fatal("expected rejection")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeReturnsAfterListenerClose(t *testing.T) {
	srv, err := Listen(Config{}, nil, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(ctx) }()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server kept accepting after close")
	}
}

type unavailableSigner struct {
	crypto.Signer
	err error
}

func (s unavailableSigner) Sign(crypto.PrivateKey, []byte) (crypto.Signature, error) {
	return nil, s.err
}

func TestClientSignsBeforeOpeningSocket(t *testing.T) {
	reg, fresh := testRegistry(t)
	id, err := NewIdentity(fresh())
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("signing device unavailable")
	client := NewClient(Config{Registry: reg, Chain: newMemChain(1), NewSuite: func() crypto.Signer {
		return unavailableSigner{fresh(), failure}
	}}, id)
	// A dial-first implementation would return a missing-port error.
	if _, err := client.Dial("invalid-address"); !errors.Is(err, failure) {
		t.Fatalf("expected a local signing error before network I/O, got %v", err)
	}
}
