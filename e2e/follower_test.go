package e2e

import (
	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/p2p"
	"github.com/xuda1979/pq-chain/protocol"
	"github.com/xuda1979/pq-chain/state"
)

// Ordinary runs launch all followers with unrestricted parallelism.
// The race build shares CPU slots across the simulated hosts. Slots
// never span an entire sync or a remote request for the next block.
var dialSlots, applySlots chan struct{}

func dialFollower(reg *crypto.Registry, ns func() crypto.Signer, addr string, chain *memChain) (*p2p.Peer, error) {
	if dialSlots != nil {
		dialSlots <- struct{}{}
		defer func() { <-dialSlots }()
	}
	id, err := p2p.NewIdentity(ns())
	if err != nil {
		return nil, err
	}
	cfg := p2p.Config{Version: p2p.ProtocolVersion, Registry: reg, NewSuite: ns, Chain: chain}
	return p2p.NewClient(cfg, id).Dial(addr)
}

func applyFollowerBlock(st *state.State, reg *crypto.Registry, b *protocol.Block) (*state.State, error) {
	if applySlots != nil {
		applySlots <- struct{}{}
		defer func() { <-applySlots }()
	}
	return state.ApplyBlock(st, reg, b)
}
