package state

import (
	"errors"
	"fmt"

	"github.com/xuda1979/pq-chain/crypto"
	"github.com/xuda1979/pq-chain/protocol"
)

// CompositeAllocation funds a composite key at genesis. Stake is reserved
// from Amount, so activating a validator never increases total supply.
type CompositeAllocation struct {
	PublicKey crypto.PublicKey
	Amount    uint64
	Stake     uint64
}

// NewCompositeGenesis creates a funded network with at least one validator.
// Use the returned registry for every VerifyTransaction, ApplyBlock and replay.
// Validate ownership of genesis keys out of band before committing the list.
// Only use fresh, network-specific keys. This does not change the wire chain ID.
func NewCompositeGenesis(alloc []CompositeAllocation) (*State, *crypto.Registry, error) {
	const scheme = protocol.SchemeCompositeMLDSA87SLHDSA128s
	funds := make([]Allocation, len(alloc))
	seen := make(map[protocol.Address]bool, len(alloc))
	hasValidator := false
	for i, a := range alloc {
		if err := crypto.ValidatePublicKey(scheme, a.PublicKey); err != nil {
			return nil, nil, fmt.Errorf("state: genesis key %d: %w", i, err)
		}
		addr, err := crypto.DeriveAddress(scheme, a.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		if seen[addr] {
			return nil, nil, fmt.Errorf("state: duplicate genesis key %d", i)
		}
		seen[addr] = true
		if a.Stake > a.Amount {
			return nil, nil, ErrInsufficientBalance
		}
		if a.Stake != 0 {
			if a.Stake < MinStake {
				return nil, nil, ErrStakeTooLow
			}
			hasValidator = true
		}
		funds[i] = Allocation{Address: addr, Amount: a.Amount}
	}
	if !hasValidator {
		return nil, nil, errors.New("state: composite genesis requires a validator")
	}
	s, err := NewGenesis(funds)
	if err != nil {
		return nil, nil, err
	}
	for i, a := range alloc {
		acc := s.Accounts[funds[i].Address]
		acc.SigScheme = scheme
		acc.PubKey = append([]byte(nil), a.PublicKey...)
		acc.Balance -= a.Stake
		acc.Staked = a.Stake
	}
	return s, crypto.NewCompositeRegistry(), nil
}
