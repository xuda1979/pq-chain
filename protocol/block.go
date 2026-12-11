package protocol

import "fmt"

// BlockHeader carries the consensus-critical fields of a block.
type BlockHeader struct {
	// Version is the block format version (currently 1).
	Version uint32
	// Height is the 1-based block number (genesis is height 1).
	Height uint64
	// Timestamp is the proposer's unix time in milliseconds.
	Timestamp uint64
	// PrevHash is the hash of the parent block header.
	PrevHash Hash
	// TxRoot is the Merkle root of the block's transaction hashes.
	TxRoot Hash
	// Proposer is the address of the proposing validator.
	Proposer Address
	// ProposerSig is the proposer's PQ signature over the header.
	ProposerSig []byte
}

// Block is a full block: header plus its transactions.
type Block struct {
	Header        BlockHeader
	Transactions  []*Transaction
}

// Marshal encodes the header in canonical form (signature included).
func (h *BlockHeader) Marshal() []byte {
	var b []byte
	b = PutUint32(b, h.Version)
	b = PutUint64(b, h.Height)
	b = PutUint64(b, h.Timestamp)
	b = append(b, h.PrevHash[:]...)
	b = append(b, h.TxRoot[:]...)
	b = append(b, h.Proposer[:]...)
	b = PutBytes(b, h.ProposerSig)
	return b
}

// Unmarshal decodes a header and rejects ambiguous encodings.
func (h *BlockHeader) Unmarshal(data []byte) error {
	r := NewReader(data)
	var err error
	if h.Version, err = r.Uint32(); err != nil {
		return err
	}
	if h.Height, err = r.Uint64(); err != nil {
		return err
	}
	if h.Timestamp, err = r.Uint64(); err != nil {
		return err
	}
	var prev, root, prop []byte
	if prev, err = r.Fixed(HashSize); err != nil {
		return err
	}
	copy(h.PrevHash[:], prev)
	if root, err = r.Fixed(HashSize); err != nil {
		return err
	}
	copy(h.TxRoot[:], root)
	if prop, err = r.Fixed(AddressSize); err != nil {
		return err
	}
	copy(h.Proposer[:], prop)
	if h.ProposerSig, err = r.Bytes(); err != nil {
		return err
	}
	if len(h.ProposerSig) > MaxSignatureSize {
		return fmt.Errorf("%w: header signature %d bytes exceeds %d", ErrInvalidField, len(h.ProposerSig), MaxSignatureSize)
	}
	if r.Remaining() != 0 {
		return ErrTrailingBytes
	}
	return nil
}

// Hash returns the canonical hash of the full header.
func (h *BlockHeader) Hash() Hash {
	return HashBytes(h.Marshal())
}

// SignBytes returns the byte string the proposer signs. Like transactions,
// headers sign every field except the signature itself.
func (h *BlockHeader) SignBytes() []byte {
	var b []byte
	b = append(b, "pq-hdr-v1:"...)
	b = append(b, ChainID...)
	b = append(b, 0)
	b = PutUint32(b, h.Version)
	b = PutUint64(b, h.Height)
	b = PutUint64(b, h.Timestamp)
	b = append(b, h.PrevHash[:]...)
	b = append(b, h.TxRoot[:]...)
	b = append(b, h.Proposer[:]...)
	return b
}

// Len returns the number of transactions in the block.
func (b *Block) Len() int { return len(b.Transactions) }

// Marshal encodes the full block (header, then transactions) canonically.
// The encoding is self-delimiting: Block.Unmarshal rejects trailing bytes,
// so a concatenation of block encodings is provably unambiguous.
func (b *Block) Marshal() []byte {
	out := PutBytes(nil, b.Header.Marshal())
	out = PutUint32(out, uint32(len(b.Transactions)))
	for _, tx := range b.Transactions {
		out = PutBytes(out, tx.Marshal())
	}
	return out
}

// Unmarshal decodes a full block and rejects ambiguous encodings. It
// enforces the consensus size limits before allocating. The header is
// length-prefixed in the block wire form (unlike standalone header
// encodings), which keeps the whole encoding unambiguous.
func (b *Block) Unmarshal(data []byte) error {
	r := NewReader(data)
	hdr, err := r.Bytes()
	if err != nil {
		return err
	}
	if err := b.Header.Unmarshal(hdr); err != nil {
		return err
	}

	txCount, err := r.Uint32()
	if err != nil {
		return err
	}
	if txCount > MaxBlockTransactions {
		return fmt.Errorf("%w: block has %d transactions, limit %d",
			ErrInvalidField, txCount, MaxBlockTransactions)
	}
	txs := make([]*Transaction, 0, txCount)
	for i := uint32(0); i < txCount; i++ {
		raw, err := r.Bytes()
		if err != nil {
			return fmt.Errorf("block tx %d: %w", i, err)
		}
		tx := new(Transaction)
		if err := tx.Unmarshal(raw); err != nil {
			return fmt.Errorf("block tx %d: %w", i, err)
		}
		txs = append(txs, tx)
	}
	if r.Remaining() != 0 {
		return ErrTrailingBytes
	}
	b.Transactions = txs
	return nil
}

// MarshaledSize returns the exact byte length Marshal would produce, without
// allocating the transaction encodings. It is kept byte-for-byte in lockstep
// with Marshal (4-byte header length + header, 4-byte tx count, then a
// 4-byte length prefix plus the encoding of each transaction). Consensus uses
// it to enforce MaxBlockSize before O(n) per-transaction work, so a block that
// is too big for the wire to carry can never be applied locally.
func (b *Block) MarshaledSize() int {
	size := 4 + len(b.Header.Marshal()) + 4
	for _, tx := range b.Transactions {
		size += 4 + tx.encodedSize()
	}
	return size
}

// Merkle domain-separation prefixes (RFC 6962, Certificate Transparency). A
// leaf is H(0x00 || data) and an internal node is H(0x01 || left || right).
// The distinct prefixes make a leaf hash and an internal-node hash live in
// disjoint domains, and the split-at-largest-power-of-two-below-n recursion
// gives every transaction-list LENGTH a distinct tree shape. Together these
// make the transaction→root map injective: no two different transaction
// lists can produce the same TxRoot.
//
// This deliberately departs from the Bitcoin odd-node-duplication scheme,
// under which [A,B,C] and [A,B,C,C] hash to the SAME root (CVE-2012-2459
// class). Because the header commits to TxRoot but not to the transaction
// count, that ambiguity would let two distinct serialized blocks share one
// header hash — breaking the block-hash==header-hash==contents invariant the
// sync and durability layers rely on.
const (
	merkleLeafPrefix = 0x00
	merkleNodePrefix = 0x01
)

// merkleLeaf hashes one transaction hash as an RFC 6962 leaf.
func merkleLeaf(h Hash) Hash {
	var b [1 + HashSize]byte
	b[0] = merkleLeafPrefix
	copy(b[1:], h[:])
	return HashBytes(b[:])
}

// merkleCombine hashes two child roots as an RFC 6962 internal node.
func merkleCombine(l, r Hash) Hash {
	var b [1 + 2*HashSize]byte
	b[0] = merkleNodePrefix
	copy(b[1:1+HashSize], l[:])
	copy(b[1+HashSize:], r[:])
	return HashBytes(b[:])
}

// merkleRoot computes the RFC 6962 Merkle Tree Hash over non-empty leaves.
// k = the largest power of two strictly less than n, so the tree shape is a
// pure function of the leaf count.
func merkleRoot(leaves []Hash) Hash {
	if len(leaves) == 1 {
		return merkleLeaf(leaves[0])
	}
	k := 1
	for k<<1 < len(leaves) {
		k <<= 1
	}
	return merkleCombine(merkleRoot(leaves[:k]), merkleRoot(leaves[k:]))
}

// ComputeTxRoot computes the RFC 6962 Merkle root over the transaction
// hashes. Blocks with zero transactions use the zero hash as their TxRoot.
// The construction is collision-free across different transaction lists: a
// header's TxRoot uniquely commits to the exact sequence of transaction
// hashes (and hence to the block's contents).
func (b *Block) ComputeTxRoot() Hash {
	if len(b.Transactions) == 0 {
		return ZeroHash
	}
	leaves := make([]Hash, len(b.Transactions))
	for i, tx := range b.Transactions {
		leaves[i] = tx.Hash()
	}
	return merkleRoot(leaves)
}
