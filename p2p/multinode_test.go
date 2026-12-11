package p2p

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestMultiNodeSyncMesh simulates a small network of nodes on one
// machine: one authoritative seed node holds the full chain, several
// peers sync from it concurrently (as fresh nodes do on join), and one
// late joiner syncs from a peer that has already synced — covering both
// the seed path and the cascading-sync path a real network takes.
func TestMultiNodeSyncMesh(t *testing.T) {
	reg, newsuite := testRegistry(t)

	// Seed node with a 120-block chain.
	seedChain := newMemChain(120)
	seedID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	seedCfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: seedChain}
	seed, err := Listen(seedCfg, seedID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go seed.Serve(ctx)

	// runNode boots a fresh node (empty chain), syncs from addr, and
	// returns the heights it received.
	runNode := func(name, addr string) ([]uint64, error) {
		chain := newMemChain(0)
		id, err := NewIdentity(newsuite())
		if err != nil {
			return nil, err
		}
		cfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: chain}
		client := NewClient(cfg, id)
		peer, err := client.Dial(addr)
		if err != nil {
			return nil, fmt.Errorf("%s dial: %w", name, err)
		}
		defer peer.Close()
		var heights []uint64
		if _, err := Sync(peer, 0, 25, func(b *protocol.Block) error {
			heights = append(heights, b.Header.Height)
			chain.blocks = append(chain.blocks, b)
			chain.headers = append(chain.headers, b.Header)
			return nil
		}); err != nil {
			return nil, fmt.Errorf("%s sync: %w", name, err)
		}
		return heights, nil
	}

	// Three nodes join concurrently straight from the seed.
	const direct = 3
	results := make([][]uint64, direct)
	errs := make([]error, direct)
	var wg sync.WaitGroup
	for i := 0; i < direct; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = runNode(fmt.Sprintf("node-%d", i), seed.Addr().String())
		}(i)
	}
	wg.Wait()
	for i := 0; i < direct; i++ {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if len(results[i]) != 120 {
			t.Fatalf("node-%d got %d blocks, want 120", i, len(results[i]))
		}
		for j, h := range results[i] {
			if h != uint64(j+1) {
				t.Fatalf("node-%d height %d out of order at %d", i, h, j)
			}
		}
	}

	// A node that synced from the seed now serves a late joiner itself:
	// cascading sync, the topology a growing network actually forms.
	relayChain := newMemChain(120)
	relayChain.blocks = nil
	relayChain.headers = nil
	for _, h := range results[0] {
		b, err := seedChain.Block(h)
		if err != nil {
			t.Fatal(err)
		}
		relayChain.blocks = append(relayChain.blocks, b)
		relayChain.headers = append(relayChain.headers, b.Header)
	}
	relayID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	relayCfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: relayChain}
	relay, err := Listen(relayCfg, relayID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go relay.Serve(ctx)

	lateHeights, err := runNode("late-joiner", relay.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if len(lateHeights) != 120 {
		t.Fatalf("late joiner got %d blocks, want 120", len(lateHeights))
	}
}

// TestIncrementalCatchUpSync covers the steady-state behavior every running
// node exercises: a node that is already at height N>0 catches up to a peer
// at height M>N by syncing only heights N+1..M — not the whole chain. The
// existing path tests all start from height 0 (fresh join); this drives the
// Sync(localHeight>0) branch, including a small step so the delta spans
// several header batches, and the already-current case where nothing is due.
func TestIncrementalCatchUpSync(t *testing.T) {
	reg, newsuite := testRegistry(t)

	const total = 120
	seedChain := newMemChain(total)
	seedID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	seedCfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: seedChain}
	seed, err := Listen(seedCfg, seedID, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go seed.Serve(ctx)

	// catchUp dials the seed as a node that already holds blocks 1..have,
	// runs Sync from that height with the given step, and returns the
	// heights it fetched (which must be exactly have+1..seedHeight).
	catchUp := func(have uint64, step uint32) ([]uint64, error) {
		id, err := NewIdentity(newsuite())
		if err != nil {
			return nil, err
		}
		client := NewClient(Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: newMemChain(0)}, id)
		peer, err := client.Dial(seed.Addr().String())
		if err != nil {
			return nil, fmt.Errorf("dial: %w", err)
		}
		defer peer.Close()
		var got []uint64
		_, err = Sync(peer, have, step, func(b *protocol.Block) error {
			got = append(got, b.Header.Height)
			return nil
		})
		if err != nil {
			return nil, err
		}
		return got, nil
	}

	// A node stuck at height 50 with a tiny step must receive exactly
	// 51..120 in order, spanning multiple header batches (step=7).
	got, err := catchUp(50, 7)
	if err != nil {
		t.Fatalf("catch-up from 50: %v", err)
	}
	wantLen := total - 50
	if len(got) != wantLen {
		t.Fatalf("catch-up from 50 fetched %d blocks, want %d", len(got), wantLen)
	}
	for i, h := range got {
		if h != uint64(51+i) {
			t.Fatalf("catch-up height[%d] = %d, want %d", i, h, 51+i)
		}
	}

	// A node one block behind fetches exactly the single missing block.
	if got, err := catchUp(total-1, MaxHeadersPerResponse); err != nil {
		t.Fatalf("catch-up from %d: %v", total-1, err)
	} else if len(got) != 1 || got[0] != total {
		t.Fatalf("one-behind catch-up fetched %v, want [%d]", got, total)
	}

	// A node already current fetches nothing and returns its own height.
	if got, err := catchUp(total, MaxHeadersPerResponse); err != nil {
		t.Fatalf("already-current sync: %v", err)
	} else if len(got) != 0 {
		t.Fatalf("already-current node fetched %v, want none", got)
	}
}

// TestSyncRejectsBrokenLinkage proves the sync path refuses a header
// chain that does not link: a malicious peer serving fabricated headers
// cannot push blocks through Sync.
func TestSyncRejectsBrokenLinkage(t *testing.T) {
	reg, newsuite := testRegistry(t)

	// 10 honest blocks + a fabricated header 11 that links to nothing.
	honest := newMemChain(10)
	fake := protocol.BlockHeader{Version: 1, Height: 11, PrevHash: protocol.ZeroHash}
	honest.headers = append(honest.headers, fake)

	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: honest}
	srv, err := Listen(cfg, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)

	clientID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(cfg, clientID)
	peer, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	var accepted int
	_, err = Sync(peer, 0, 20, func(b *protocol.Block) error {
		accepted++
		return nil
	})
	if err == nil {
		t.Fatal("sync accepted a broken-linkage header chain")
	}
	if accepted > 10 {
		t.Fatalf("sync applied %d blocks despite linkage break", accepted)
	}
}

// headerBodyMismatchChain is a p2p.Chain that announces one set of headers
// but returns a block whose HEADER differs from the announced header at a
// chosen height — the header/body substitution a malicious peer attempts to
// slip a different block past a header-first sync. Every other height is
// served honestly.
type headerBodyMismatchChain struct {
	*memChain
	mismatchAt uint64
}

func (c *headerBodyMismatchChain) Block(height uint64) (*protocol.Block, error) {
	b, err := c.memChain.Block(height)
	if err != nil {
		return nil, err
	}
	if height == c.mismatchAt {
		// Same body shape, but tamper the header so its hash no longer
		// equals the header the peer announced via Headers().
		alt := &protocol.Block{Header: b.Header, Transactions: b.Transactions}
		alt.Header.Timestamp = b.Header.Timestamp + 1
		return alt, nil
	}
	return b, nil
}

// TestSyncRejectsHeaderBodyMismatch proves header-first sync refuses a peer
// that serves a valid header chain, then hands back a DIFFERENT block body at
// a height (block.Header.Hash() != announced header hash). The substitution
// is caught before any block past the lie is delivered, so a malicious peer
// cannot smuggle an alternate block under a chain the follower already
// validated header-by-header.
func TestSyncRejectsHeaderBodyMismatch(t *testing.T) {
	reg, newsuite := testRegistry(t)

	const honest = 10
	const lieAt = 5
	chain := &headerBodyMismatchChain{memChain: newMemChain(honest), mismatchAt: lieAt}

	id, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Version: ProtocolVersion, Registry: reg, NewSuite: newsuite, Chain: chain}
	srv, err := Listen(cfg, id, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)

	clientID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(cfg, clientID)
	peer, err := client.Dial(srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	var delivered []uint64
	_, err = Sync(peer, 0, 20, func(b *protocol.Block) error {
		delivered = append(delivered, b.Header.Height)
		return nil
	})
	if err == nil {
		t.Fatal("sync accepted a block whose header did not match the announced header")
	}
	// Blocks strictly before the lie are fine; the mismatched block and
	// everything after it must never be delivered.
	for _, h := range delivered {
		if h >= lieAt {
			t.Fatalf("sync delivered block %d at/after the header-body mismatch (height %d)", h, lieAt)
		}
	}
	if len(delivered) != lieAt-1 {
		t.Fatalf("sync delivered %d blocks, want exactly %d (heights 1..%d)",
			len(delivered), lieAt-1, lieAt-1)
	}
}

// TestHandshakeRejectsWrongChainID pins identity binding on the wire: a
// handshake signed for a DIFFERENT node address (impersonation attempt)
// must fail verification because BytesToSign covers the address.
func TestHandshakeRejectsImpersonation(t *testing.T) {
	reg, newsuite := testRegistry(t)
	honestID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}
	attackerID, err := NewIdentity(newsuite())
	if err != nil {
		t.Fatal(err)
	}

	// Attacker signs a handshake claiming the honest node's address.
	addr, err := honestID.Address()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handshake{Address: addr, Height: 1}
	copy(h.Nonce[:], randomNonce())
	// Sign with the ATTACKER's key: signHandshake stamps the attacker's
	// scheme and public key, so the derived-address check in Verify must
	// fail (attacker key does not derive to the claimed address).
	if err := attackerID.signHandshake(newsuite(), h); err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(reg); err == nil {
		t.Fatal("impersonated handshake verified")
	}
}
