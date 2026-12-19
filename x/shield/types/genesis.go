package types

import (
	"bytes"
	"fmt"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// DefaultGenesis returns the default genesis state: an empty tree whose empty root is the first
// anchor, so a first shield (dummy inputs) can use it.
func DefaultGenesis() *GenesisState {
	return &GenesisState{
		Params:  DefaultParams(),
		Tree:    EmptyTreeState(),
		Anchors: []Anchor{{Seq: 0, Root: DigestToBytes(zk.EmptyRoot())}},
	}
}

// Validate performs basic genesis state validation returning an error upon any failure. It cannot
// recompute the tree from the frontier; InitGenesis additionally checks escrow against the pool.
func (gs GenesisState) Validate() error {
	if err := gs.Params.Validate(); err != nil {
		return fmt.Errorf("params: %w", err)
	}
	if _, _, err := FrontierFromTreeState(gs.Tree); err != nil {
		return fmt.Errorf("tree: %w", err)
	}
	if len(gs.Anchors) == 0 {
		return fmt.Errorf("at least one anchor is required")
	}
	seen := map[string]struct{}{}
	for i, a := range gs.Anchors {
		if i > 0 && a.Seq <= gs.Anchors[i-1].Seq {
			return fmt.Errorf("anchor seq must be strictly increasing (index %d)", i)
		}
		if _, err := DigestFromBytes(a.Root); err != nil {
			return fmt.Errorf("anchor %d: %w", i, err)
		}
		if _, dup := seen[string(a.Root)]; dup {
			return fmt.Errorf("duplicate anchor root at index %d", i)
		}
		seen[string(a.Root)] = struct{}{}
	}
	if gs.Tree.Next == 0 && !bytes.Equal(gs.Tree.Root, DigestToBytes(zk.EmptyRoot())) {
		return fmt.Errorf("a tree with no leaves must have the empty root")
	}
	nfs := map[string]struct{}{}
	for i, nf := range gs.Nullifiers {
		if _, err := DigestFromBytes(nf); err != nil {
			return fmt.Errorf("nullifier %d: %w", i, err)
		}
		if _, dup := nfs[string(nf)]; dup {
			return fmt.Errorf("duplicate nullifier at index %d", i)
		}
		nfs[string(nf)] = struct{}{}
	}
	pooled := map[string]struct{}{}
	for _, p := range gs.Pool {
		if _, ok := gs.Params.AssetID(p.Denom); !ok {
			return fmt.Errorf("pool denom %q is not a registered asset", p.Denom)
		}
		if _, dup := pooled[p.Denom]; dup {
			return fmt.Errorf("duplicate pool entry for %q", p.Denom)
		}
		pooled[p.Denom] = struct{}{}
		if p.Amount.IsNil() || p.Amount.IsNegative() {
			return fmt.Errorf("pool amount for %q must be non-negative", p.Denom)
		}
	}
	return nil
}
