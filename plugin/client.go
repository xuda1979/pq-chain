// Package plugin implements the node-to-plugin wire protocol for optional
// accelerated crypto plugins. The protocol is open: any vendor can
// implement a compatible plugin in any language. The node is always the
// client; the plugin is the server.
//
// Dial gives every plugin a private PLUGIN_UNIX_SOCKET_DIR and offers
// PQPLUGIN_RPC=stdio. A supporting plugin replies "PQPLUGIN1|stdio|1"
// on stdout, then reserves stdin/stdout for JSON-RPC and logs to stderr.
// A legacy plugin replies "PQPLUGIN1|<socket-path>|1" and receives
// JSON-RPC over its private Unix socket. The response selects exactly
// one channel. A failed negotiation or call is never retried.
package plugin

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PluginABIVersion is the wire protocol version. Bump on breaking changes;
// nodes refuse plugins with a mismatched version.
const PluginABIVersion = 1

// HandshakePrefix is the first token of the plugin's stdout handshake.
const HandshakePrefix = "PQPLUGIN1"

const (
	transportEnv     = "PQPLUGIN_RPC"
	stdioMarker      = "stdio"
	maxHandshakeLine = 4096
)

// Timeouts. Production nodes must not depend on third-party plugin
// liveness: every plugin interaction is bounded.
const (
	// HandshakeTimeout bounds reading the startup handshake line.
	HandshakeTimeout = 10 * time.Second

	// CallTimeout bounds one JSON-RPC round trip.
	CallTimeout = 30 * time.Second
)

// Request is a single call from node to plugin.
type Request struct {
	// ID is a caller-chosen correlation number echoed in responses.
	ID uint64 `json:"id"`
	// Method selects the RPC: "scheme", "generate_key_pair", or "sign".
	Method string `json:"method"`
	// Params carries method-specific arguments.
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is the plugin's reply.
type Response struct {
	// ID echoes the request ID.
	ID uint64 `json:"id"`
	// Error is empty on success; otherwise a human-readable message.
	Error string `json:"error,omitempty"`
	// Result carries method-specific return values.
	Result json.RawMessage `json:"result,omitempty"`
}

// RPC method names.
const (
	MethodScheme = "scheme"
	MethodKeygen = "generate_key_pair"
	MethodSign   = "sign"
)

// ErrHandshake is returned when the plugin fails the startup handshake.
var ErrHandshake = errors.New("plugin: handshake failed")

type rpcStream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// stdioRPC owns the parent ends of anonymous pipes. Keep the handshake
// reader so that any buffered protocol bytes are preserved.
type stdioRPC struct {
	*bufio.Reader
	stdout, stdin *os.File
}

func (p *stdioRPC) Write(b []byte) (int, error) { return p.stdin.Write(b) }

func (p *stdioRPC) SetDeadline(deadline time.Time) error {
	if err := p.stdout.SetReadDeadline(deadline); err != nil {
		return err
	}
	return p.stdin.SetWriteDeadline(deadline)
}

func (p *stdioRPC) Close() error {
	return errors.Join(p.stdin.Close(), p.stdout.Close())
}

// Client is a connected plugin instance. RPCs are serialized on one
// channel, each with its own deadline.
type Client struct {
	cmd             *exec.Cmd
	conn            rpcStream
	pipes           *stdioRPC
	sockDir         string
	mu              sync.Mutex
	enc             *json.Encoder
	dec             *json.Decoder
	nextID          uint64
	closeOnce       sync.Once
	waitCh, drainCh chan struct{}
}

// Dial starts a single plugin and requires an ABI 1 handshake. Keep
// ownership of the parent pipe ends separate from cmd.Wait so that a
// child exiting after its final write cannot truncate buffered data.
func Dial(binPath string) (*Client, error) {
	sockDir, err := os.MkdirTemp("", "pqplugin-")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(binPath)
	cmd.Env = append(os.Environ(), "PLUGIN_UNIX_SOCKET_DIR="+sockDir, transportEnv+"="+stdioMarker)
	cmd.Stderr = os.Stderr
	c := &Client{cmd: cmd, sockDir: sockDir}
	ready := false
	defer func() {
		if !ready {
			c.Close()
		}
	}()

	childIn, stdin, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdout, childOut, err := os.Pipe()
	if err != nil {
		childIn.Close()
		stdin.Close()
		return nil, err
	}
	c.pipes = &stdioRPC{Reader: bufio.NewReaderSize(stdout, maxHandshakeLine), stdout: stdout, stdin: stdin}
	cmd.Stdin, cmd.Stdout = childIn, childOut
	err = cmd.Start()
	// The node must not retain copies of the child's ends. EOF is the
	// shutdown signal when either process exits.
	childIn.Close()
	childOut.Close()
	if err != nil {
		return nil, fmt.Errorf("plugin: start %s: %w", filepath.Base(binPath), err)
	}
	c.waitCh = make(chan struct{})
	go func() {
		cmd.Wait()
		close(c.waitCh)
	}()

	deadline := time.Now().Add(HandshakeTimeout)
	if err := c.pipes.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("%w: set deadline: %v", ErrHandshake, err)
	}
	endpoint, err := readHandshake(c.pipes.Reader, sockDir)
	if err != nil {
		return nil, err
	}
	if endpoint == stdioMarker {
		c.conn = c.pipes
	} else {
		info, err := os.Lstat(endpoint)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: expected a Unix socket", ErrHandshake)
		}
		// Old plugins can log to stdout after the handshake. Drain it
		// separately only for that transport.
		if err := stdout.SetReadDeadline(time.Time{}); err != nil {
			return nil, err
		}
		c.drainCh = make(chan struct{})
		go func() {
			io.Copy(io.Discard, c.pipes.Reader)
			close(c.drainCh)
		}()
		dialer := net.Dialer{Deadline: deadline}
		c.conn, err = dialer.Dial("unix", endpoint)
		if err != nil {
			return nil, fmt.Errorf("plugin: dial socket: %w", err)
		}
	}
	c.enc = json.NewEncoder(c.conn)
	c.dec = json.NewDecoder(c.conn)
	ready = true
	return c, nil
}

// readHandshake accepts one bounded line, including its terminator. The
// ABI is an exact decimal token. A partial number or suffix is invalid.
func readHandshake(reader *bufio.Reader, sockDir string) (string, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > maxHandshakeLine {
		return "", fmt.Errorf("%w: incomplete or oversized handshake", ErrHandshake)
	}
	parts := strings.Split(strings.TrimSuffix(string(line[:len(line)-1]), "\r"), "|")
	if len(parts) != 3 || parts[0] != HandshakePrefix || parts[2] != strconv.Itoa(PluginABIVersion) {
		return "", fmt.Errorf("%w: invalid greeting or ABI", ErrHandshake)
	}
	endpoint := parts[1]
	if endpoint == stdioMarker {
		return endpoint, nil
	}
	if filepath.Clean(endpoint) != endpoint || filepath.Dir(endpoint) != sockDir {
		return "", fmt.Errorf("%w: invalid socket path", ErrHandshake)
	}
	return endpoint, nil
}

// Close ends both pipes, terminates and reaps the plugin, and removes
// its private directory. It is safe to call concurrently with an RPC.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		if c.conn != nil && c.conn != c.pipes {
			c.conn.Close()
		}
		if c.pipes != nil {
			c.pipes.Close()
		}
		if c.waitCh != nil {
			c.cmd.Process.Kill()
			<-c.waitCh
		}
		if c.drainCh != nil {
			<-c.drainCh
		}
		if c.sockDir != "" {
			os.RemoveAll(c.sockDir)
		}
	})
	return nil
}

// call performs one JSON-RPC round trip, serialized with a per-call
// deadline. I/O or correlation errors retire the channel because a
// late reply cannot safely be assigned to a subsequent request.
func (c *Client) call(method string, params any, result any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.nextID == ^uint64(0) {
		return errors.New("plugin: request id space exhausted")
	}
	c.nextID++
	id := c.nextID
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
		// F4 hygiene (see crypto.Wipe): the marshaled params may image key
		// material (SignParams carries the private key as base64 JSON).
		// The frame is encoded below; zeroize this transient image on exit.
		defer clear(b)
	}
	if err := c.conn.SetDeadline(time.Now().Add(CallTimeout)); err != nil {
		c.Close()
		return fmt.Errorf("plugin: %s: %w", method, err)
	}
	if err := c.enc.Encode(Request{ID: id, Method: method, Params: rawParams}); err != nil {
		c.Close()
		return fmt.Errorf("plugin: write %s: %w", method, err)
	}
	var resp Response
	if err := c.dec.Decode(&resp); err != nil {
		c.Close()
		return fmt.Errorf("plugin: read %s: %w", method, err)
	}
	// F4 hygiene: on a successful decode the raw result may image key
	// material (KeyPairResult carries the private key as base64 JSON).
	// Registered before the id/error checks so every late exit wipes it.
	defer clear(resp.Result)
	if resp.ID != id {
		c.Close()
		return fmt.Errorf("plugin: %s response id mismatch", method)
	}
	if resp.Error != "" {
		return fmt.Errorf("plugin: %s: %s", method, resp.Error)
	}
	if result != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, result); err != nil {
			return fmt.Errorf("plugin: %s result: %w", method, err)
		}
	}
	return nil
}

// SchemeResult is the reply to the "scheme" RPC.
type SchemeResult struct {
	Scheme uint8 `json:"scheme"`
}

// Scheme asks the plugin which on-chain signature scheme it accelerates.
func (c *Client) Scheme() (uint8, error) {
	var res SchemeResult
	if err := c.call(MethodScheme, nil, &res); err != nil {
		return 0, err
	}
	return res.Scheme, nil
}

// KeyPairResult is the reply to "generate_key_pair".
type KeyPairResult struct {
	PublicKey  []byte `json:"public_key"`
	PrivateKey []byte `json:"private_key"`
}

// GenerateKeyPair asks the plugin to create a key pair for its scheme.
func (c *Client) GenerateKeyPair() ([]byte, []byte, error) {
	var res KeyPairResult
	if err := c.call(MethodKeygen, nil, &res); err != nil {
		return nil, nil, err
	}
	return res.PublicKey, res.PrivateKey, nil
}

// SignParams is the argument to "sign".
type SignParams struct {
	PrivateKey []byte `json:"private_key"`
	Message    []byte `json:"message"`
}

// SignResult is the reply to "sign".
type SignResult struct {
	Signature []byte `json:"signature"`
}

// Sign asks the plugin to sign msg with sk.
func (c *Client) Sign(sk, msg []byte) ([]byte, error) {
	var res SignResult
	if err := c.call(MethodSign, SignParams{PrivateKey: sk, Message: msg}, &res); err != nil {
		return nil, err
	}
	return res.Signature, nil
}
