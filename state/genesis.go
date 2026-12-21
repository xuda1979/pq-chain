package state

import (
	"fmt"

	"github.com/xuda1979/pq-chain/protocol"
)

// TreasuryShareBps is the fraction of genesis supply reserved for the
// founding team, development, compute/labour, and investors, expressed in
// basis points: 1000 bp = 10%. The treasury tokens are held at a single
// on-chain address whose private key the treasury controls; how they are
// later spent is an off-chain governance decision, not a consensus rule.
const TreasuryShareBps uint64 = 1000

// bpsDenom is 100% in basis points.
const bpsDenom uint64 = 10_000

// GenesisDistribution splits a fixed total genesis supply into a treasury
// allocation (TreasuryShareBps of the total) and a set of holder allocations,
// returning a single []Allocation ready for NewGenesis. It is a pure,
// deterministic helper: it changes NO consensus rule (genesis allocations are
// already supplied by the caller) and is used only to construct the initial
// distribution consistently.
//
// Properties guaranteed and tested:
//   - the treasury share is floor(total * TreasuryShareBps / bpsDenom);
//   - the holder total is exactly total - treasury, so the sum of all
//     returned allocations equals total with no rounding leak (the floor
//     remainder stays with holders, never minted or lost);
//   - the function refuses holder allocations that overflow the holder total,
//     so a caller cannot silently over-allocate and inflate supply.
//
// Holders' assets are untouched by this: their allocations are passed through
// verbatim, and the account state machine never debits an existing holder to
// fund the treasury. A treasury share is therefore not a tax on holders — it
// is part of the initial, one-time supply split.
func GenesisDistribution(total uint64, treasury protocol.Address, holders []Allocation) ([]Allocation, error) {
	// total * TreasuryShareBps could overflow for absurd totals; compute with
	// the division first. Since bpsDenom is a power-of-ten factor, do the
	// multiply in two steps to stay within uint64 for any realistic supply.
	treasuryAmt := total/bpsDenom*TreasuryShareBps +
		(total%bpsDenom)*TreasuryShareBps/bpsDenom
	// treasuryAmt <= total by construction (share fraction < 1).
	holderTotal := total - treasuryAmt

	var sum uint64
	for _, h := range holders {
		if h.Amount > ^uint64(0)-sum {
			return nil, fmt.Errorf("state: holder allocation sum overflows uint64")
		}
		sum += h.Amount
	}
	if sum != holderTotal {
		return nil, fmt.Errorf("state: holder allocations sum to %d, want %d (total %d - treasury %d)",
			sum, holderTotal, total, treasuryAmt)
	}

	out := make([]Allocation, 0, len(holders)+1)
	out = append(out, Allocation{Address: treasury, Amount: treasuryAmt})
	out = append(out, holders...)
	return out, nil
}
