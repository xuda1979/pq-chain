// Package crypto provides a hybrid session transport.
//
// F1 in docs/QUANTUM-SECURITY.md: the p2p layer (and the enterprise
// remote-signing channel) must not move bytes in plaintext. This file
// provides a hybrid key exchange — X25519 (RFC 7748, classic, fast)
// combined with ML-KEM-1024 (FIPS 203, post-quantum, NIST category 5) —
// whose derived session keys are used with an AEAD for per-frame
// encryption.
//
// The exchange uses an application-specific wire protocol.
// Authenticate the resulting transcript against the expected identity
// before sending application data. A successful key exchange alone says
// nothing about who is at the other end.
//
// Handshake (client sends first):
//
//	initiator (client)                 responder (server)
//	------------------                 -----------------
//	dk <- GenerateKey1024()            eph_r <- X25519(rand)
//	eph_i <- X25519(rand)
//	m1 = X25519Pub_i || KEMEncap_i
//	------------------------------>
//	                                   cm_ss, kct <- ek_i.Encapsulate()
//	                                   xss = ECDH(eph_r, X25519Pub_i)
//	                                   m2 = X25519Pub_r || KEMCt
//	<------------------------------
//	xss = ECDH(eph_i, X25519Pub_r)
//	ss  <- dk.Decapsulate(kct)
//
// Both sides then compute K = HKDF-SHA256(ikm = kemSS || xss, salt =
// transcript) where transcript = "pq-kx-v2" || scheme || X25519Pub_i ||
// KEMEncap_i || X25519Pub_r || KEMCt, expand to 64 bytes and split into
// per-direction AES-256-GCM keys:
//
//	initiator: send = okm[0:32], recv = okm[32:64]
//	responder: send = okm[32:64], recv = okm[0:32]  (mirrored)
//
// P2P verifies each node's signature over the transcript and identities
// after this exchange. For each direction the nonce encodes a 64-bit
// frame counter. Each frame must authenticate at the expected position.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// TransportScheme identifies the hybrid exchange in use on the wire.
type TransportScheme uint8

const (
	// TransportX25519MLKEM1024 is the hybrid classic+PQ exchange. It is
	// the only scheme for now; the enum exists so negotiation is forward
	// compatible without a protocol break.
	TransportX25519MLKEM1024 TransportScheme = 1
)

// transportVersion separates the handshake transcript from any other use,
// and any future frame-encryption change from this one. Bumped to v2 when
// the PQ leg moved from ML-KEM-768 to ML-KEM-1024 so old and new peers
// can never derive the same key under different parameters.
const transportVersion = "pq-kx-v2"

// kxInfo is the HKDF expand context string for the AEAD session keys.
const kxInfo = "pq-kx-v2:aead-keys"

const (
	// kemKeyLen is the ML-KEM-1024 encapsulation key size (1568 bytes,
	// NIST category 5).
	kemKeyLen = mlkem.EncapsulationKeySize1024
	// kemCtLen is the ML-KEM-1024 ciphertext (encapsulation) size
	// (1568 bytes).
	kemCtLen = mlkem.CiphertextSize1024
	// x25519PubLen is the X25519 public key size (32 bytes, RFC 7748);
	// crypto/ecdh exposes no size constant for it.
	x25519PubLen = 32
	// aeadNonceLen is the AES-GCM nonce size.
	aeadNonceLen = 12
	// sessionKeyLen is the AEAD key size (AES-256).
	sessionKeyLen = 32
	// aeadTagLen is the AES-GCM authentication tag size.
	aeadTagLen = 16
	// Local per-key usage policy. Bound both tiny and large records.
	// The v2 wire format has no rekey message. Reconnect and authenticate
	// a fresh session when either direction reaches a limit.
	seqLimit  = 1 << 24
	byteLimit = 64 << 30 // plaintext bytes per direction
)

// MaxFrameLen bounds a single protected frame body (the application
// payload limit; p2p uses MaxMessageLen).
const MaxFrameLen = 1 << 24

// defaultMaxRecv is the largest received frame payload a Transport accepts
// when the caller has not lowered it with SetMaxRecv.
const defaultMaxRecv = MaxFrameLen

// maxWireFrame bounds an on-wire blob: the 8-byte length header plus the
// encrypted payload at MaxFrameLen plus the AEAD tag.
const maxWireFrame = MaxFrameLen + 8 + aeadTagLen

// Deadlines keep the transport safe from slow or hostile peers.
const (
	kxWriteTimeout    = 15 * time.Second
	kxReadTimeout     = 15 * time.Second
	frameWriteTimeout = 30 * time.Second
	frameReadTimeout  = 60 * time.Second
)

var (
	// ErrBadHandshake is returned when the transport handshake is
	// structurally invalid (wrong lengths, unknown scheme, trailing bytes).
	ErrBadHandshake = errors.New("crypto: transport handshake invalid")
	// ErrFraming is returned when a frame fails AEAD authentication
	// (tampering, wrong key, replay, desync). Deliberately generic:
	// callers must not learn why authentication failed.
	ErrFraming = errors.New("crypto: transport frame rejected")
	// ErrTransportClosed means this session cannot be used again.
	ErrTransportClosed = errors.New("crypto: transport closed")
)

// DeadlineIO is the socket surface the transport reads and writes
// through. p2p's conn satisfies it with its buffered reader/writer and
// the underlying net.Conn deadlines.
type DeadlineIO interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Flush() error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// Handshake message kinds. With ML-KEM-1024 the encapsulation key and the
// ciphertext are the same length (1568 bytes), so a positional decode can
// no longer tell kx1 from kx2 by size alone. Each message therefore
// carries an explicit kind byte immediately after the scheme, making the
// wire form self-describing and impossible to confuse across types.
const (
	kxKind1 byte = 1 // initiator -> responder
	kxKind2 byte = 2 // responder -> initiator
)

// kxWireLen1/kxWireLen2 are the exact on-wire body lengths of the two KX
// messages (scheme || kind || X25519Pub || KEM material). The handshake is
// entirely pre-authentication, so readBlob is bounded to these exact sizes:
// a peer that announces anything larger is rejected before any allocation.
const (
	kxWireLen1 = 2 + x25519PubLen + kemKeyLen // initiator -> responder
	kxWireLen2 = 2 + x25519PubLen + kemCtLen  // responder -> initiator
)

// kxMessage1 is the initiator's contribution: an ephemeral X25519 public
// key plus an ML-KEM-1024 encapsulation key (the responder encapsulates
// into it).
type kxMessage1 struct {
	Scheme    TransportScheme
	X25519Pub [x25519PubLen]byte
	KEMEncap  [kemKeyLen]byte
}

// Marshal is the canonical, fixed-size wire encoding (scheme || kind ||
// X25519Pub || KEMEncap).
func (m *kxMessage1) Marshal() []byte {
	b := make([]byte, 2+x25519PubLen+kemKeyLen)
	b[0] = byte(m.Scheme)
	b[1] = kxKind1
	copy(b[2:], m.X25519Pub[:])
	copy(b[2+x25519PubLen:], m.KEMEncap[:])
	return b
}

// Unmarshal strictly decodes a kxMessage1.
func (m *kxMessage1) Unmarshal(data []byte) error {
	if len(data) != 2+x25519PubLen+kemKeyLen {
		return fmt.Errorf("%w: kx1 size %d", ErrBadHandshake, len(data))
	}
	if data[0] != byte(TransportX25519MLKEM1024) {
		return fmt.Errorf("%w: scheme %d", ErrBadHandshake, data[0])
	}
	if data[1] != kxKind1 {
		return fmt.Errorf("%w: kx1 kind %d", ErrBadHandshake, data[1])
	}
	m.Scheme = TransportScheme(data[0])
	copy(m.X25519Pub[:], data[2:])
	copy(m.KEMEncap[:], data[2+x25519PubLen:])
	return nil
}

// kxMessage2 is the responder's reply: its ephemeral X25519 public key
// and the ML-KEM-1024 ciphertext (the encapsulation of its shared secret).
type kxMessage2 struct {
	Scheme    TransportScheme
	X25519Pub [x25519PubLen]byte
	KEMCt     [kemCtLen]byte
}

// Marshal encodes the responder contribution (scheme || kind ||
// X25519Pub || KEMCt).
func (m *kxMessage2) Marshal() []byte {
	b := make([]byte, 2+x25519PubLen+kemCtLen)
	b[0] = byte(m.Scheme)
	b[1] = kxKind2
	copy(b[2:], m.X25519Pub[:])
	copy(b[2+x25519PubLen:], m.KEMCt[:])
	return b
}

// Unmarshal strictly decodes a kxMessage2.
func (m *kxMessage2) Unmarshal(data []byte) error {
	if len(data) != 2+x25519PubLen+kemCtLen {
		return fmt.Errorf("%w: kx2 size %d", ErrBadHandshake, len(data))
	}
	if data[0] != byte(TransportX25519MLKEM1024) {
		return fmt.Errorf("%w: scheme %d", ErrBadHandshake, data[0])
	}
	if data[1] != kxKind2 {
		return fmt.Errorf("%w: kx2 kind %d", ErrBadHandshake, data[1])
	}
	m.Scheme = TransportScheme(data[0])
	copy(m.X25519Pub[:], data[2:])
	copy(m.KEMCt[:], data[2+x25519PubLen:])
	return nil
}

// writeBlob sends one 8-byte-length-prefixed blob on the wire.
func writeBlob(dio DeadlineIO, b []byte, timeout time.Duration) error {
	if err := dio.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(len(b)))
	if n, err := dio.Write(hdr[:]); err != nil {
		return err
	} else if n != len(hdr) {
		return io.ErrShortWrite
	}
	if n, err := dio.Write(b); err != nil {
		return err
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	return dio.Flush()
}

// errBlobTooLarge is returned by readBlob when a peer announces a body
// length above the caller-supplied ceiling. It is mapped to ErrBadHandshake
// (handshake) or ErrFraming (frames) by the callers so external error
// surfaces are unchanged.
var errBlobTooLarge = errors.New("crypto: announced blob length exceeds limit")

// readBlob reads one 8-byte-length-prefixed blob whose body must be at most
// max bytes. The length is checked against max BEFORE any allocation, so a
// peer cannot force a large make([]byte, n) by announcing an oversized body
// (pre-auth allocation DoS). max must be the exact ceiling the caller will
// accept for this read; passing the package-wide wire cap here would let a
// caller-lowered session limit (SetMaxRecv) be bypassed at allocation time.
func readBlob(dio DeadlineIO, timeout time.Duration, max uint64) ([]byte, error) {
	if err := dio.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	var hdr [8]byte
	if _, err := io.ReadFull(dio, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint64(hdr[:])
	if n == 0 || n > max {
		return nil, errBlobTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(dio, b); err != nil {
		return nil, err
	}
	return b, nil
}

// deriveSessionKeys computes the two per-direction AEAD keys from the
// combined ML-KEM and X25519 shared secrets plus the full public
// transcript. Both parties reach the same k0, k1 by construction.
func deriveSessionKeys(kemSS, xss, transcript []byte) (k0, k1 [sessionKeyLen]byte, err error) {
	ikm := make([]byte, 0, len(kemSS)+len(xss))
	ikm = append(ikm, kemSS...)
	ikm = append(ikm, xss...)
	prk, err := hkdf.Extract(sha256.New, ikm, transcript)
	if err != nil {
		clear(ikm)
		return k0, k1, fmt.Errorf("crypto: hkdf extract: %w", err)
	}
	okm, err := hkdf.Expand(sha256.New, prk, kxInfo, 2*sessionKeyLen)
	clear(ikm)
	clear(prk)
	if err != nil {
		return k0, k1, fmt.Errorf("crypto: hkdf expand: %w", err)
	}
	copy(k0[:], okm[:sessionKeyLen])
	copy(k1[:], okm[sessionKeyLen:])
	clear(okm)
	return k0, k1, nil
}

// buildTranscript assembles the public transcript both parties key on.
func buildTranscript(m1 *kxMessage1, m2 *kxMessage2) []byte {
	b := make([]byte, 0, len(transportVersion)+1+2*x25519PubLen+kemKeyLen+kemCtLen)
	b = append(b, transportVersion...)
	b = append(b, byte(TransportX25519MLKEM1024))
	b = append(b, m1.X25519Pub[:]...)
	b = append(b, m1.KEMEncap[:]...)
	b = append(b, m2.X25519Pub[:]...)
	b = append(b, m2.KEMCt[:]...)
	return b
}

// ClientHandshake runs the initiator side of the hybrid exchange and
// returns a Transport ready for encrypted frames. It writes m1 first,
// then reads m2; the initiator holds the ML-KEM decapsulation key and
// the responder encapsulates into the public part.
func ClientHandshake(dio DeadlineIO) (*Transport, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("crypto: ml-kem keygen: %w", err)
	}
	ek := dk.EncapsulationKey()
	ekBytes := ek.Bytes()

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		clear(ekBytes)
		return nil, fmt.Errorf("crypto: x25519 keygen: %w", err)
	}

	m1 := &kxMessage1{Scheme: TransportX25519MLKEM1024}
	copy(m1.X25519Pub[:], eph.PublicKey().Bytes())
	copy(m1.KEMEncap[:], ekBytes)
	clear(ekBytes)

	if err := writeBlob(dio, m1.Marshal(), kxWriteTimeout); err != nil {
		return nil, err
	}

	raw, err := readBlob(dio, kxReadTimeout, kxWireLen2)
	if err != nil {
		if errors.Is(err, errBlobTooLarge) {
			return nil, ErrBadHandshake
		}
		return nil, err
	}
	var m2 kxMessage2
	if err := m2.Unmarshal(raw); err != nil {
		return nil, err
	}
	peerPub, err := ecdh.X25519().NewPublicKey(m2.X25519Pub[:])
	if err != nil {
		return nil, fmt.Errorf("%w: bad responder x25519", ErrBadHandshake)
	}
	xss, err := eph.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519 ecdh", ErrBadHandshake)
	}
	kemSS, err := dk.Decapsulate(m2.KEMCt[:])
	if err != nil {
		clear(xss)
		return nil, fmt.Errorf("crypto: ml-kem decapsulate: %w", err)
	}

	tx := buildTranscript(m1, &m2)
	k0, k1, err := deriveSessionKeys(kemSS, xss, tx)
	defer clear(k0[:])
	defer clear(k1[:])
	clear(kemSS)
	clear(xss)
	if err != nil {
		return nil, err
	}
	// Initiator: send = k0, recv = k1. Responder mirrors the assignment.
	return &Transport{
		dio: dio, sendKey: k0, recvKey: k1, tx: tx, maxRecv: defaultMaxRecv,
		writeTimeout: frameWriteTimeout, readTimeout: frameReadTimeout,
	}, nil
}

// ServerHandshake runs the responder side of the hybrid exchange: read
// m1, encapsulate into the initiator's ML-KEM key, derive the session
// keys and reply with m2.
func ServerHandshake(dio DeadlineIO) (*Transport, error) {
	raw, err := readBlob(dio, kxReadTimeout, kxWireLen1)
	if err != nil {
		if errors.Is(err, errBlobTooLarge) {
			return nil, ErrBadHandshake
		}
		return nil, err
	}
	var m1 kxMessage1
	if err := m1.Unmarshal(raw); err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(m1.KEMEncap[:])
	if err != nil {
		return nil, fmt.Errorf("%w: bad initiator ml-kem key", ErrBadHandshake)
	}
	kemSS, kct := ek.Encapsulate()

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		clear(kemSS)
		return nil, fmt.Errorf("crypto: x25519 keygen: %w", err)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(m1.X25519Pub[:])
	if err != nil {
		clear(kemSS)
		return nil, fmt.Errorf("%w: bad initiator x25519", ErrBadHandshake)
	}
	xss, err := eph.ECDH(peerPub)
	if err != nil {
		clear(kemSS)
		return nil, fmt.Errorf("%w: x25519 ecdh", ErrBadHandshake)
	}

	m2 := &kxMessage2{Scheme: TransportX25519MLKEM1024}
	copy(m2.X25519Pub[:], eph.PublicKey().Bytes())
	copy(m2.KEMCt[:], kct)

	tx := buildTranscript(&m1, m2)
	k0, k1, err := deriveSessionKeys(kemSS, xss, tx)
	defer clear(k0[:])
	defer clear(k1[:])
	clear(kemSS)
	clear(xss)
	if err != nil {
		return nil, err
	}
	if err := writeBlob(dio, m2.Marshal(), kxWriteTimeout); err != nil {
		return nil, err
	}
	// Responder mirrors: its send key is the initiator's recv key (k1).
	return &Transport{
		dio: dio, sendKey: k1, recvKey: k0, tx: tx, maxRecv: defaultMaxRecv,
		writeTimeout: frameWriteTimeout, readTimeout: frameReadTimeout,
	}, nil
}

// Transport is one half of an established encrypted session. Frames are
// AEAD-protected with a per-direction sequence counter mixed into the
// nonce. Do not copy a Transport. Concurrent reads and writes are safe
// when the underlying DeadlineIO supports full duplex. After an I/O,
// framing, authentication or usage-limit error, close the connection and
// perform a fresh authenticated handshake before further application I/O.
type Transport struct {
	dio DeadlineIO
	// Serialize frames within each direction, including network I/O.
	// mu protects keys and lifecycle, and is never held over network I/O.
	writeMu, readMu      sync.Mutex
	mu                   sync.Mutex
	started, closed      bool
	sendKey              [sessionKeyLen]byte
	recvKey              [sessionKeyLen]byte
	sendSeq              uint64
	recvSeq              uint64
	sendBytes, recvBytes uint64
	// writeTimeout and readTimeout bound one protected frame on the wire.
	// They default to the package constants; SetFrameTimeout overrides
	// them so services with smaller latency budgets (e.g. the remote
	// signer's per-request caps) keep them after the KX.
	writeTimeout time.Duration
	readTimeout  time.Duration
	// maxRecv bounds the largest received frame payload. Defaults to
	// MaxFrameLen; callers serving many peers (e.g. the remote signer)
	// lower it to a per-request ceiling so a hostile peer cannot force
	// large allocations.
	maxRecv uint64
	// tx is the canonical public handshake transcript. Retained so the
	// caller can authenticate it to the peer's long-term identity key
	// (binding the KX to the ML-DSA identity handshake). All components
	// are public.
	tx []byte
}

// SetMaxRecv lowers the largest received frame payload to n (0 < n <=
// MaxFrameLen). It cannot be raised or changed after frame I/O starts.
func (t *Transport) SetMaxRecv(n int) error {
	if n <= 0 || uint64(n) > MaxFrameLen {
		return fmt.Errorf("crypto: max recv %d out of range (1..%d)", n, MaxFrameLen)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrTransportClosed
	}
	if t.started || uint64(n) > t.maxRecv {
		return errors.New("crypto: receive limit can only be lowered before frame I/O")
	}
	t.maxRecv = uint64(n)
	return nil
}

// SetFrameTimeout bounds one protected frame write and read. It must be
// called after the handshake completes, before any frame I/O (the KX blob
// timeouts are fixed by the package). Callers serving many peers with
// their own per-request latency caps can keep them here.
func (t *Transport) SetFrameTimeout(write, read time.Duration) error {
	if write <= 0 || read <= 0 {
		return fmt.Errorf("crypto: frame timeouts must be positive (write %s, read %s)", write, read)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrTransportClosed
	}
	if t.started {
		return errors.New("crypto: timeouts must be set before frame I/O")
	}
	t.writeTimeout = write
	t.readTimeout = read
	return nil
}

// Transcript returns a copy of the session's canonical handshake
// transcript. Callers use it to bind the KX to an authenticated identity
// (e.g. by having each peer sign it). Copying keeps the retained
// transcript immutable to callers.
func (t *Transport) Transcript() []byte {
	out := make([]byte, len(t.tx))
	copy(out, t.tx)
	return out
}

// WriteFrame encrypts payload and sends it as one frame. A local size
// check can fail before sealing. Once sealed, even a deadline, partial
// write or flush error is terminal because delivery is uncertain.
func (t *Transport) WriteFrame(payload []byte) error {
	if len(payload) > MaxFrameLen {
		return fmt.Errorf("crypto: frame %d exceeds %d", len(payload), MaxFrameLen)
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	frame, err := t.sealFrame(payload)
	if err != nil {
		return err
	}
	// sealFrame froze configuration before releasing mu.
	if err := writeBlob(t.dio, frame, t.writeTimeout); err != nil {
		t.Close()
		return err
	}
	return nil
}

func (t *Transport) sealFrame(payload []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.dio == nil {
		return nil, ErrTransportClosed
	}
	t.started = true
	if t.sendSeq >= seqLimit || t.sendBytes >= byteLimit || uint64(len(payload)) > byteLimit-t.sendBytes {
		t.closeLocked()
		return nil, ErrFraming
	}
	aead, err := t.aead(t.sendKey[:])
	if err != nil {
		t.closeLocked()
		return nil, err
	}
	// Spend the nonce irrevocably before handing any bytes to the writer.
	var nonce [aeadNonceLen]byte
	binary.BigEndian.PutUint64(nonce[4:], t.sendSeq)
	t.sendSeq++
	t.sendBytes += uint64(len(payload))

	// Authenticate the inner ciphertext length as additional data.
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(len(payload)+aead.Overhead()))
	frame := make([]byte, len(hdr), len(hdr)+len(payload)+aead.Overhead())
	copy(frame, hdr[:])
	return aead.Seal(frame, nonce[:], payload, hdr[:]), nil
}

// ReadFrame returns only authenticated, in-order plaintext. A failed
// read is terminal, even if only part of the length prefix was received.
func (t *Transport) ReadFrame() ([]byte, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()

	t.mu.Lock()
	if t.closed || t.dio == nil {
		t.mu.Unlock()
		return nil, ErrTransportClosed
	}
	t.started = true
	if t.recvSeq >= seqLimit || t.recvBytes >= byteLimit {
		t.closeLocked()
		t.mu.Unlock()
		return nil, ErrFraming
	}
	// Check the announced size against both budgets before allocation.
	limit := min(t.maxRecv, byteLimit-t.recvBytes)
	t.mu.Unlock()

	raw, err := readBlob(t.dio, t.readTimeout, 8+limit+aeadTagLen)
	if err != nil {
		t.Close()
		if errors.Is(err, errBlobTooLarge) {
			return nil, ErrFraming
		}
		return nil, err
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	// Close may have wiped both keys while the read was blocked.
	if t.closed {
		return nil, ErrTransportClosed
	}
	if len(raw) < 8+aeadTagLen || binary.BigEndian.Uint64(raw[:8]) != uint64(len(raw)-8) {
		t.closeLocked()
		return nil, ErrFraming
	}
	aead, err := t.aead(t.recvKey[:])
	if err != nil {
		t.closeLocked()
		return nil, err
	}
	var nonce [aeadNonceLen]byte
	binary.BigEndian.PutUint64(nonce[4:], t.recvSeq)
	pt, err := aead.Open(nil, nonce[:], raw[8:], raw[:8])
	if err != nil {
		t.closeLocked()
		return nil, ErrFraming
	}
	t.recvSeq++
	t.recvBytes += uint64(len(pt))
	return pt, nil
}

// Close permanently retires both session keys and clears their arrays.
// It does not wait for the network. An already sealed write may complete.
// The caller must close the underlying connection to unblock pending I/O.
func (t *Transport) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked()
}

func (t *Transport) closeLocked() {
	t.closed = true
	clear(t.sendKey[:])
	clear(t.recvKey[:])
}

// aead returns the AES-256-GCM AEAD for the given key.
func (t *Transport) aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aead: %w", err)
	}
	return cipher.NewGCM(block)
}
