package types

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// DigestBytes is the wire size of a digest: 8 BabyBear elements, u32 little-endian.
const DigestBytes = zk.DigestElems * 4

// DigestToBytes encodes a digest.
func DigestToBytes(d zk.Digest) []byte {
	b := make([]byte, DigestBytes)
	for i, x := range d {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b
}

// DigestFromBytes decodes a digest. It rejects any length but 32 and any non-canonical element,
// so each digest has exactly one encoding.
func DigestFromBytes(b []byte) (zk.Digest, error) {
	var d zk.Digest
	if len(b) != DigestBytes {
		return d, fmt.Errorf("digest must be %d bytes, got %d", DigestBytes, len(b))
	}
	for i := range d {
		d[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	if !zk.IsCanonical(d[:]) {
		return d, errors.New("digest has a non-canonical field element")
	}
	return d, nil
}

// TreeStateFromFrontier packs the frontier and root for storage.
func TreeStateFromFrontier(f zk.Frontier, root zk.Digest) TreeState {
	filled := make([][]byte, zk.TreeDepth)
	for h := range filled {
		filled[h] = DigestToBytes(f.Filled[h])
	}
	return TreeState{Next: f.Next, Filled: filled, Root: DigestToBytes(root)}
}

// EmptyTreeState is the tree with no leaves.
func EmptyTreeState() TreeState { return TreeStateFromFrontier(zk.Frontier{}, zk.EmptyRoot()) }

// FrontierFromTreeState unpacks and validates a stored tree state.
func FrontierFromTreeState(ts TreeState) (f zk.Frontier, root zk.Digest, err error) {
	if ts.Next > uint64(1)<<zk.TreeDepth {
		return f, root, fmt.Errorf("tree has %d leaves, capacity is 2^%d", ts.Next, zk.TreeDepth)
	}
	if len(ts.Filled) != zk.TreeDepth {
		return f, root, fmt.Errorf("frontier has %d levels, want %d", len(ts.Filled), zk.TreeDepth)
	}
	for h, b := range ts.Filled {
		if f.Filled[h], err = DigestFromBytes(b); err != nil {
			return f, root, fmt.Errorf("frontier level %d: %w", h, err)
		}
	}
	if root, err = DigestFromBytes(ts.Root); err != nil {
		return f, root, fmt.Errorf("root: %w", err)
	}
	f.Next = ts.Next
	return f, root, nil
}
