package zk

import "sync"

// TreeDepth is the fixed depth of the note-commitment tree (2^32 leaves). It is part of the
// Rust vk_id descriptor; changing it changes the verifier.
const TreeDepth = 32

var (
	zerosOnce sync.Once
	zeros     [TreeDepth + 1]Digest
)

// ZeroHashes returns z[0..=TreeDepth]: z[0] is an empty leaf (all zero), z[h+1] = Compress(z[h], z[h]).
func ZeroHashes() [TreeDepth + 1]Digest {
	zerosOnce.Do(func() {
		for h := 0; h < TreeDepth; h++ {
			zeros[h+1] = Compress(&zeros[h], &zeros[h])
		}
	})
	return zeros
}

// EmptyRoot is the root of the tree with no leaves.
func EmptyRoot() Digest { z := ZeroHashes(); return z[TreeDepth] }

// RootFromPath is the root implied by a leaf, its position and its sibling path (level 0 first).
func RootFromPath(leaf Digest, index uint64, path []Digest) Digest {
	cur := leaf
	for h := range path {
		sib := path[h]
		if (index>>h)&1 == 0 {
			cur = Compress(&cur, &sib)
		} else {
			cur = Compress(&sib, &cur)
		}
	}
	return cur
}

// Frontier is the append-only tree's whole consensus state: the number of leaves and, per level,
// the last left sibling still waiting for its right neighbour. O(depth) storage, whatever the size.
type Frontier struct {
	Next   uint64
	Filled [TreeDepth]Digest
}

// Append adds a leaf and returns its index and the new root. It performs exactly TreeDepth
// permutations. It returns ok=false if the tree is full.
func (f *Frontier) Append(leaf Digest) (index uint64, root Digest, ok bool) {
	if f.Next >= 1<<TreeDepth {
		return 0, Digest{}, false
	}
	z := ZeroHashes()
	index = f.Next
	idx, cur := index, leaf
	for h := 0; h < TreeDepth; h++ {
		if idx&1 == 0 {
			f.Filled[h] = cur
			cur = Compress(&cur, &z[h])
		} else {
			cur = Compress(&f.Filled[h], &cur)
		}
		idx >>= 1
	}
	f.Next++
	return index, cur, true
}
