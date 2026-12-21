package state

import (
	"testing"

	"github.com/xuda1979/pq-chain/protocol"
)

// TestGenesisDistributionTenPercent verifies the treasury split is exactly 10%
// and that the combined allocation reconstructs the total supply with no leak.
func TestGenesisDistributionTenPercent(t *testing.T) {
	treasury := protocol.Address{0x99}
	const total uint64 = 21_000_000_000_000_000 // a large fixed supply
	holders := []Allocation{
		{Address: protocol.Address{0x01}, Amount: 7_000_000_000_000_000},
		{Address: protocol.Address{0x02}, Amount: 9_000_000_000_000_000},
		{Address: protocol.Address{0x03}, Amount: total*9/10 - 7_000_000_000_000_000 - 9_000_000_000_000_000},
	}
	alloc, err := GenesisDistribution(total, treasury, holders)
	if err != nil {
		t.Fatal(err)
	}

	var sum uint64
	var treasuryAmt uint64
	for _, a := range alloc {
		sum += a.Amount
		if a.Address == treasury {
			treasuryAmt = a.Amount
		}
	}
	if sum != total {
		t.Fatalf("allocations sum to %d, want total %d", sum, total)
	}
	wantTreasury := total / 10
	if treasuryAmt != wantTreasury {
		t.Fatalf("treasury = %d, want 10%% = %d", treasuryAmt, wantTreasury)
	}

	// The generated allocation must produce a valid genesis whose supply equals
	// total, and the treasury account holds exactly its share.
	st, err := NewGenesis(alloc)
	if err != nil {
		t.Fatal(err)
	}
	if st.TotalSupply() != total {
		t.Fatalf("genesis supply %d, want %d", st.TotalSupply(), total)
	}
	if st.Accounts[treasury].Balance != wantTreasury {
		t.Fatalf("treasury on-chain balance %d, want %d", st.Accounts[treasury].Balance, wantTreasury)
	}
}

// TestGenesisDistributionRejectsOverAllocation proves the helper refuses a
// holder set that does not exactly consume the non-treasury supply, so a
// caller cannot silently inflate or deflate the initial supply.
func TestGenesisDistributionRejectsOverAllocation(t *testing.T) {
	treasury := protocol.Address{0x99}
	const total = 1000
	// Holder intends to take all 1000, leaving nothing for the 10% treasury.
	holders := []Allocation{{Address: protocol.Address{0x01}, Amount: 1000}}
	if _, err := GenesisDistribution(total, treasury, holders); err == nil {
		t.Fatal("expected over-allocation error, got nil")
	}
}

// TestGenesisDistributionSmallSupplyRounding pins the floor behaviour and that
// the remainder is retained by holders (never lost or minted).
func TestGenesisDistributionSmallSupplyRounding(t *testing.T) {
	treasury := protocol.Address{0x99}
	const total = 1003 // 10% floors to 100; 3 remainder stays with holders
	holders := []Allocation{{Address: protocol.Address{0x01}, Amount: 903}}
	alloc, err := GenesisDistribution(total, treasury, holders)
	if err != nil {
		t.Fatal(err)
	}
	var sum, tr uint64
	for _, a := range alloc {
		sum += a.Amount
		if a.Address == treasury {
			tr = a.Amount
		}
	}
	if tr != 100 {
		t.Fatalf("treasury = %d, want floor(100.3) = 100", tr)
	}
	if sum != total {
		t.Fatalf("sum = %d, want %d (remainder must stay with holders)", sum, total)
	}
}
