package p2p

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

// Timeouts and limits keep the network path safe from slow or hostile
// peers: any peer that stalls or writes garbage is dropped.
const (
	// maxFrame bounds a single on-wire frame body.
	maxFrame = MaxMessageLen

	// maxHandshakeLen bounds the *pre-auth* opening handshake blob that
	// readRaw will accept and allocate. A legitimate handshake is well under
	// 20 KB (address + scheme + height + nonce + up to composite pk 2624 +
	// up to MaxSignatureSize 16384); 64 KiB is a generous ceiling. Without
	// this, an unauthenticated peer could announce a 16 MiB handshake and
	// force a 16 MiB allocation per connection before proving anything.
	maxHandshakeLen = 64 << 10

	// handshakeTimeout bounds the exchange of opening handshakes.
	handshakeTimeout = 15 * time.Second

	// writeTimeout bounds the opening plaintext handshake write. Without it a
	// peer that connects and never drains its receive window blocks the
	// server's writeRaw indefinitely while holding a MaxConns slot, so enough
	// such peers exhaust the accept cap (slowloris). The encrypted frame path
	// applies its own per-frame read/write deadlines inside crypto.Transport
	// (frameReadTimeout/frameWriteTimeout).
	writeTimeout = 30 * time.Second

	// dialTimeout bounds an outbound connection.
	dialTimeout = 15 * time.Second

	// defaultMaxConns bounds the number of connections a server handles
	// concurrently. Each inbound connection holds a goroutine, socket and
	// two buffers while it handshakes (up to handshakeTimeout) and serves;
	// without a cap a peer opening sockets faster than they handshake could
	// grow the server's resource use without bound. Requests beyond the cap
	// queue in the OS listen backlog and drain as slots free (backpressure).
	defaultMaxConns = 256
)

// ErrDisconnected is returned when the peer closed the session mid-request.
var ErrDisconnected = errors.New("p2p: peer disconnected")

// Identity is a node's signing identity: an ML-DSA keypair whose derived
// address is the node's on-chain address.
type Identity struct {
	Scheme protocol.SignatureScheme
	PK     crypto.PublicKey
	SK     crypto.PrivateKey
}

// NewIdentity derives a fresh ML-DSA identity using suite.
func NewIdentity(suite crypto.Signer) (*Identity, error) {
	pk, sk, err := suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	return &Identity{Scheme: suite.Scheme(), PK: pk, SK: sk}, nil
}

// Address returns the on-chain address of this identity.
func (id *Identity) Address() (protocol.Address, error) {
	return crypto.DeriveAddress(id.Scheme, id.PK)
}

// signHandshake produces the handshake for the given nonce. Scheme and
// PublicKey are set before signing because BytesToSign covers the scheme
// byte; the address and nonce must already be set by the caller.
func (id *Identity) signHandshake(suite crypto.Signer, h *Handshake) error {
	h.Scheme = id.Scheme
	h.PublicKey = id.PK
	sig, err := suite.Sign(id.SK, h.BytesToSign())
	if err != nil {
		return err
	}
	h.Signature = sig
	return nil
}

// Chain is the minimal backend p2p serves; a node supplies headers and
// blocks through this seam (store/state provide them).
type Chain interface {
	Height() uint64
	Headers(start uint64, count uint32) ([]protocol.BlockHeader, error)
	Block(height uint64) (*protocol.Block, error)
}

// Config holds one side's session parameters.
type Config struct {
	// Version of the protocol this node speaks (must equal ProtocolVersion
	// for now; extended negotiation can be added later).
	Version uint8
	// Registry is used to verify peer handshake signatures. It must
	// contain the suite for the node's own identity scheme as well as any
	// peer scheme the operator whitelists.
	Registry *crypto.Registry
	// NewSuite returns a fresh signer for the node identity's scheme.
	NewSuite func() crypto.Signer
	// Chain answers header/block requests.
	Chain Chain
	// MaxConns bounds the number of inbound connections the server handles
	// concurrently (0 uses defaultMaxConns). Excess connections wait in the
	// OS listen backlog until a slot frees, so a flood cannot pin goroutines,
	// sockets and buffers without bound.
	MaxConns int
}

// conn wraps a socket with buffered framing.
type conn struct {
	nc net.Conn
	r  *bufio.Reader
	w  *bufio.Writer
	mu sync.Mutex
	// sx is the hybrid encrypted session established after the opening
	// identity handshake. Frames go through it once non-nil.
	sx *crypto.Transport
}

func newConn(nc net.Conn) *conn {
	return &conn{nc: nc, r: bufio.NewReader(nc), w: bufio.NewWriter(nc)}
}

func (c *conn) close() {
	if c.sx != nil {
		c.sx.Close()
	}
	c.nc.Close()
}

// connIO adapts a conn to crypto.DeadlineIO so the hybrid handshake and
// frame encryption run over the same buffered socket.
type connIO struct{ c *conn }

func (io *connIO) Read(b []byte) (int, error)         { return io.c.r.Read(b) }
func (io *connIO) Write(b []byte) (int, error)        { return io.c.w.Write(b) }
func (io *connIO) Flush() error                       { return io.c.w.Flush() }
func (io *connIO) SetReadDeadline(t time.Time) error  { return io.c.nc.SetReadDeadline(t) }
func (io *connIO) SetWriteDeadline(t time.Time) error { return io.c.nc.SetWriteDeadline(t) }

// writeRaw sends a length-prefixed blob (handshake stage). It applies a
// write deadline so a peer that never drains its receive window cannot block
// the handshake forever and starve the MaxConns accept cap (slowloris).
func (c *conn) writeRaw(b []byte) error {
	if err := c.nc.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(b)))
	if _, err := c.w.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := c.w.Write(b); err != nil {
		return err
	}
	return c.w.Flush()
}

// writeFrame sends a message frame as an encrypted transport frame.
func (c *conn) writeFrame(m *Message) error {
	body := m.Marshal()
	if len(body) > maxFrame {
		return fmt.Errorf("p2p: frame %d bytes exceeds %d", len(body), maxFrame)
	}
	return c.sx.WriteFrame(body)
}

// readRaw reads one length-prefixed blob. It is used only for the pre-auth
// opening handshake, so it enforces the much smaller maxHandshakeLen rather
// than the general maxFrame: an unauthenticated peer cannot force a large
// allocation before it has proven anything.
func readRaw(r *bufio.Reader, nc net.Conn, timeout time.Duration) ([]byte, error) {
	if err := nc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("p2p: handshake read deadline: %w", err)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("p2p: read length: %w", err)
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n == 0 || n > maxHandshakeLen {
		return nil, fmt.Errorf("p2p: handshake too large: %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("p2p: read body: %w", err)
	}
	return b, nil
}

// readFrame reads one decrypted session message.
func (c *conn) readFrame() (*Message, error) {
	raw, err := c.sx.ReadFrame()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	var m Message
	if err := m.Unmarshal(raw); err != nil {
		return nil, err
	}
	return &m, nil
}

// Peer is an established, verified connection.
type Peer struct {
	id     protocol.Address
	conn   *conn
	height uint64
}

// ID returns the peer's verified on-chain address.
func (p *Peer) ID() protocol.Address { return p.id }

// Height returns the height the peer announced during handshake.
func (p *Peer) Height() uint64 { return p.height }

// Close ends the session.
func (p *Peer) Close() { p.conn.close() }

// Server accepts and serves inbound connections.
type Server struct {
	cfg Config
	id  *Identity
	ln  net.Listener
}

// Listen binds addr (e.g. "127.0.0.1:0").
func Listen(cfg Config, id *Identity, addr string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, id: id, ln: ln}, nil
}

// Addr returns the bound address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Close closes the listener.
func (s *Server) Close() error { return s.ln.Close() }

// Serve accepts peers until ctx is cancelled. Each peer is handled on its
// own goroutine, but the number of concurrently handled connections is
// bounded by MaxConns: when the cap is reached, Serve stops accepting until
// a handler finishes, so the excess waits in the OS listen backlog instead
// of spawning unbounded goroutines/buffers.
func (s *Server) Serve(ctx context.Context) {
	maxConns := s.cfg.MaxConns
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	// sem is a counting semaphore: one token per in-flight handler.
	sem := make(chan struct{}, maxConns)
	for {
		// Acquire before accepting so a flooded backlog does not pile up
		// accepted-but-unhandled sockets beyond the cap. Release on ctx
		// cancellation so a blocked acquire can exit.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		nc, err := s.ln.Accept()
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		go func() {
			defer func() { <-sem }()
			s.handle(ctx, nc)
		}()
	}
}

// handle performs the full server-side session for one inbound conn.
func (s *Server) handle(ctx context.Context, nc net.Conn) {
	peer, err := s.acceptHandshake(nc)
	if err != nil {
		nc.Close()
		return
	}
	defer peer.Close()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		m, err := peer.conn.readFrame()
		if err != nil {
			return
		}
		resp, err := s.serve(m)
		if err != nil {
			return
		}
		if resp != nil {
			if err := peer.conn.writeFrame(resp); err != nil {
				return
			}
		}
	}
}

// serve answers a request from a verified peer.
func (s *Server) serve(m *Message) (*Message, error) {
	switch m.Type {
	case MsgGetHeaders:
		hs, err := s.cfg.Chain.Headers(m.Start, m.Count)
		if err != nil {
			return nil, err
		}
		return &Message{Type: MsgHeaders, Headers: hs}, nil
	case MsgGetBlock:
		b, err := s.cfg.Chain.Block(m.BlockHeight)
		if err != nil {
			return nil, err
		}
		return &Message{Type: MsgBlock, Block: *b}, nil
	default:
		return nil, fmt.Errorf("p2p: unexpected message type %d", m.Type)
	}
}

// acceptHandshake performs the full server-side session setup: the
// plaintext ML-DSA identity handshake, the hybrid X25519+ML-KEM-1024 key
// exchange, and the transcript-bound identity authentication that turns
// the opportunistic KX into an authenticated key exchange. Only then is
// the peer considered established and its frames are encrypted.
func (s *Server) acceptHandshake(nc net.Conn) (*Peer, error) {
	c := newConn(nc)
	// Existing clients send first. Check their bounded opening message
	// before spending a local signature. This is only preliminary admission.
	// The later proof still binds the identity to this specific session.
	raw, err := readRaw(c.r, nc, handshakeTimeout)
	if err != nil {
		return nil, err
	}
	var ph Handshake
	if err := ph.Unmarshal(raw); err != nil {
		return nil, err
	}
	if err := ph.Verify(s.cfg.Registry); err != nil {
		return nil, err
	}
	oh, err := s.ownHandshake()
	if err != nil {
		return nil, err
	}
	if err := c.writeRaw(oh.Marshal()); err != nil {
		return nil, err
	}
	// Hybrid key exchange (responder/encapsulating side).
	if err := c.exchangeKx(true); err != nil {
		return nil, err
	}
	// Bind the ephemeral exchange to both verified identities: we sign the
	// transcript with our own key and require the peer's signature before
	// any application frame is accepted. Both sides send before reading,
	// so order here does not deadlock.
	if err := c.sendKxAuth(s.id, s.cfg.NewSuite, oh.Address, ph.Address); err != nil {
		c.sx.Close()
		return nil, err
	}
	if err := c.verifyKxAuth(s.cfg.Registry, ph.Scheme, ph.PublicKey, ph.Address, oh.Address); err != nil {
		c.sx.Close()
		return nil, err
	}
	return &Peer{id: ph.Address, conn: c, height: ph.Height}, nil
}

// ownHandshake builds and signs this node's handshake with a fresh nonce.
func (s *Server) ownHandshake() (*Handshake, error) {
	addr, err := s.id.Address()
	if err != nil {
		return nil, err
	}
	h := &Handshake{Address: addr, Height: s.cfg.Chain.Height()}
	copy(h.Nonce[:], randomNonce())
	if err := s.id.signHandshake(s.cfg.NewSuite(), h); err != nil {
		return nil, err
	}
	return h, nil
}

// Client dials outbound peers.
type Client struct {
	cfg Config
	id  *Identity
}

// NewClient builds a client with the given identity and config.
func NewClient(cfg Config, id *Identity) *Client {
	return &Client{cfg: cfg, id: id}
}

// Dial connects to addr and performs the client-side handshake, returning
// a verified Peer ready for requests.
func (c *Client) Dial(addr string) (*Peer, error) {
	// Finish the local signature before opening a socket. Under load,
	// SLH-DSA signing can otherwise consume the remote greeting deadline.
	// Each attempt has a fresh nonce, with a separate transcript proof below.
	addr2, err := c.id.Address()
	if err != nil {
		return nil, err
	}
	oh := &Handshake{Address: addr2, Height: c.cfg.Chain.Height()}
	copy(oh.Nonce[:], randomNonce())
	if err := c.id.signHandshake(c.cfg.NewSuite(), oh); err != nil {
		return nil, fmt.Errorf("p2p: sign greeting: %w", err)
	}
	opening := oh.Marshal()
	nc, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, err
	}
	cc := newConn(nc)
	// Send first even when the remote v2 server also sends immediately.
	if err := cc.writeRaw(opening); err != nil {
		nc.Close()
		return nil, fmt.Errorf("p2p: send greeting: %w", err)
	}
	raw, err := readRaw(cc.r, nc, handshakeTimeout)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("p2p: receive greeting: %w", err)
	}
	var sh Handshake
	if err := sh.Unmarshal(raw); err != nil {
		nc.Close()
		return nil, fmt.Errorf("p2p: decode greeting: %w", err)
	}
	if err := sh.Verify(c.cfg.Registry); err != nil {
		nc.Close()
		return nil, fmt.Errorf("p2p: verify greeting: %w", err)
	}
	// Hybrid key exchange (initiator/decapsulating side).
	if err := cc.exchangeKx(false); err != nil {
		nc.Close()
		return nil, fmt.Errorf("p2p: exchange keys: %w", err)
	}
	// Bind the KX to both verified identities; peer's signature is required
	// before any application frame is accepted.
	if err := cc.sendKxAuth(c.id, c.cfg.NewSuite, oh.Address, sh.Address); err != nil {
		cc.close()
		return nil, fmt.Errorf("p2p: send identity proof: %w", err)
	}
	if err := cc.verifyKxAuth(c.cfg.Registry, sh.Scheme, sh.PublicKey, sh.Address, oh.Address); err != nil {
		cc.close()
		return nil, fmt.Errorf("p2p: verify identity proof: %w", err)
	}
	return &Peer{id: sh.Address, conn: cc, height: sh.Height}, nil
}

// exchangeKx runs the hybrid X25519+ML-KEM-1024 session key exchange over
// the connection, encrypting all subsequent frames. The client sends
// first. isServer selects the server/encapsulating side of the exchange.
func (c *conn) exchangeKx(isServer bool) error {
	dio := &connIO{c: c}
	var sx *crypto.Transport
	var err error
	if isServer {
		sx, err = crypto.ServerHandshake(dio)
	} else {
		sx, err = crypto.ClientHandshake(dio)
	}
	if err != nil {
		return err
	}
	c.sx = sx
	return nil
}

// sendKxAuth signs this side's handshake transcript with the node identity
// and sends it as the first encrypted frame. The signature covers the
// chain, protocol version, both addresses and the hybrid KX transcript.
func (c *conn) sendKxAuth(id *Identity, newsuite func() crypto.Signer, myAddr, peerAddr protocol.Address) error {
	var msg []byte
	msg = append(msg, kxAuthPrefix...)
	msg = append(msg, protocol.ChainID...)
	msg = append(msg, byte(ProtocolVersion))
	msg = append(msg, myAddr[:]...)
	msg = append(msg, peerAddr[:]...)
	msg = append(msg, c.sx.Transcript()...)
	sig, err := newsuite().Sign(id.SK, msg)
	if err != nil {
		return err
	}
	return c.writeFrame(&Message{Type: MsgKxAuth, KxSig: sig})
}

// verifyKxAuth expects the peer's MsgKxAuth as the first decrypted frame
// and verifies the transcript signature under the peer's identity key.
//
//	myAddr is the local address, peerAddr the verified handshake address.
func (c *conn) verifyKxAuth(reg *crypto.Registry, scheme protocol.SignatureScheme, pk crypto.PublicKey, peerAddr, myAddr protocol.Address) error {
	m, err := c.readFrame()
	if err != nil {
		return err
	}
	if m.Type != MsgKxAuth {
		return fmt.Errorf("p2p: frame %d, want kx-auth", m.Type)
	}
	var msg []byte
	msg = append(msg, kxAuthPrefix...)
	msg = append(msg, protocol.ChainID...)
	msg = append(msg, byte(ProtocolVersion))
	msg = append(msg, peerAddr[:]...)
	msg = append(msg, myAddr[:]...)
	msg = append(msg, c.sx.Transcript()...)
	v, err := reg.Verifier(scheme)
	if err != nil {
		return err
	}
	return v.Verify(pk, msg, m.KxSig)
}

// request sends a request frame and reads the single expected response.
func clientRequest(p *Peer, req *Message, want MessageType) (*Message, error) {
	// v2 has no request IDs. Keep each request paired with its reply,
	// even if several callers share this authenticated connection.
	p.conn.mu.Lock()
	defer p.conn.mu.Unlock()
	if err := p.conn.writeFrame(req); err != nil {
		return nil, err
	}
	resp, err := p.conn.readFrame()
	if err != nil {
		return nil, err
	}
	if resp.Type != want {
		return nil, fmt.Errorf("p2p: expected %d, got %d", want, resp.Type)
	}
	return resp, nil
}

// GetHeaders asks peer for headers starting at start, up to count.
func GetHeaders(p *Peer, start uint64, count uint32) ([]protocol.BlockHeader, error) {
	if count == 0 || count > MaxHeadersPerResponse {
		return nil, fmt.Errorf("p2p: bad get-headers count %d", count)
	}
	resp, err := clientRequest(p, &Message{Type: MsgGetHeaders, Start: start, Count: count}, MsgHeaders)
	if err != nil {
		return nil, err
	}
	return resp.Headers, nil
}

// GetBlock asks peer for the block at height.
func GetBlock(p *Peer, height uint64) (*protocol.Block, error) {
	if height < 1 {
		return nil, fmt.Errorf("p2p: bad block height %d", height)
	}
	resp, err := clientRequest(p, &Message{Type: MsgGetBlock, BlockHeight: height}, MsgBlock)
	if err != nil {
		return nil, err
	}
	return &resp.Block, nil
}

func randomNonce() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("p2p: entropy: " + err.Error())
	}
	return b
}
