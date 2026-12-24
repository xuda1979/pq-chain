package plugin

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
)

// Serve selects the offered stdio protocol or, for older nodes that
// make no offer, the original private Unix socket protocol. Both use
// the same ABI. The node owns stdin, and EOF signals shutdown.
func Serve(handler Handler) error {
	sockDir := os.Getenv("PLUGIN_UNIX_SOCKET_DIR")
	if sockDir == "" {
		return fmt.Errorf("plugin: PLUGIN_UNIX_SOCKET_DIR not set; must be launched by a node")
	}
	switch os.Getenv(transportEnv) {
	case stdioMarker:
		for _, f := range []*os.File{os.Stdin, os.Stdout} {
			info, err := f.Stat()
			if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
				return fmt.Errorf("plugin: stdio RPC requires inherited pipes")
			}
		}
		if _, err := fmt.Fprintf(os.Stdout, "%s|%s|%d\n", HandshakePrefix, stdioMarker, PluginABIVersion); err != nil {
			return fmt.Errorf("plugin: handshake: %w", err)
		}
		return serveRPC(handler, os.Stdin, os.Stdout)
	case "":
		// Older node. No stdio RPC capability advertised.
	default:
		return fmt.Errorf("plugin: unsupported RPC transport")
	}
	sockPath := filepath.Join(sockDir, "plugin.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("plugin: listen: %w", err)
	}
	defer os.Remove(sockPath)
	defer ln.Close()

	// Node-death watch: exit when stdin closes. This goroutine is the
	// only way out when the node never dials (crash between spawn and
	// dial) or dies mid-session. Closing the listener unblocks Accept;
	// an established session is ended separately by the socket EOF that
	// follows the node's death.
	stdinClosed := make(chan struct{})
	go func() {
		io.Copy(io.Discard, os.Stdin)
		close(stdinClosed)
		ln.Close()
	}()

	// Handshake: node reads this line from our stdout.
	fmt.Printf("%s|%s|%d\n", HandshakePrefix, sockPath, PluginABIVersion)
	os.Stdout.Sync()

	conn, err := ln.Accept()
	if err != nil {
		// stdin EOF means the node died before dialing: that is a clean
		// shutdown, not a plugin failure.
		select {
		case <-stdinClosed:
			return nil
		default:
		}
		return fmt.Errorf("plugin: accept: %w", err)
	}
	defer conn.Close()

	return serveRPC(handler, conn, conn)
}

func serveRPC(handler Handler, reader io.Reader, writer io.Writer) error {
	dec := json.NewDecoder(bufio.NewReader(reader))
	enc := json.NewEncoder(writer)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("plugin: read: %w", err)
		}
		resp := Response{ID: req.ID}
		result, err := serveOne(handler, req)
		clear(req.Params)
		if err != nil {
			resp.Error = err.Error()
		} else {
			raw, err := json.Marshal(result)
			if err != nil {
				resp.Error = err.Error()
			} else {
				resp.Result = raw
			}
		}
		writeErr := enc.Encode(resp)
		// F4 hygiene (see crypto.Wipe): resp.Result may image key material
		// (a keygen response carries the new private key as base64 JSON).
		// The frame has been encoded; zeroize the image before the loop
		// iteration drops it. nil resp.Result is a no-op.
		clear(resp.Result)
		// The fresh key generated for a keygen request is likewise a
		// transport-owned working copy: zeroize it now that its response
		// frame is on the wire (json.Marshal copied the bytes, so the
		// client's decoded copy is unaffected).
		if kpr, ok := result.(KeyPairResult); ok {
			clear(kpr.PrivateKey)
		}
		if writeErr != nil {
			return fmt.Errorf("plugin: write: %w", writeErr)
		}
	}
}

// serveOne dispatches one request with panic isolation: a vendor handler
// that panics returns an RPC error instead of killing the plugin process
// (which would take the node's accelerated-signing capability down).
func serveOne(h Handler, req Request) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, fmt.Errorf("plugin: handler panicked: %v", r)
		}
	}()
	return dispatch(h, req)
}

// dispatch routes one request to the handler.
func dispatch(h Handler, req Request) (any, error) {
	switch req.Method {
	case MethodScheme:
		return SchemeResult{Scheme: uint8(h.Scheme())}, nil
	case MethodKeygen:
		pk, sk, err := h.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		return KeyPairResult{PublicKey: pk, PrivateKey: sk}, nil
	case MethodSign:
		var p SignParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return nil, fmt.Errorf("bad sign params: %w", err)
			}
		}
		// F4 hygiene (see crypto.Wipe): p.PrivateKey is dispatch's own
		// decoded working copy; zeroize it once the signature is made.
		t := p.PrivateKey
		defer func() { clear(t) }()
		sig, err := h.Sign(p.PrivateKey, p.Message)
		if err != nil {
			return nil, err
		}
		return SignResult{Signature: sig}, nil
	default:
		return nil, fmt.Errorf("unknown method %q", req.Method)
	}
}

// Handler is what a plugin binary must implement. This is the seam between
// the open transport and proprietary crypto implementations.
type Handler interface {
	Scheme() uint8
	GenerateKeyPair() (publicKey, privateKey []byte, err error)
	Sign(privateKey, message []byte) (signature []byte, err error)
}
