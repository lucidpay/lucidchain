package keeper

import (
	"context"

	"cosmossdk.io/collections"
)

// EndBlocker records the tree root as an anchor if it is new, then prunes to the window.
//
// Anchors are block-end roots, not per-transaction roots: the window then counts blocks, so how
// long a proof stays usable does not depend on traffic, and a wallet only has to track roots that
// exist at block boundaries. The price is that a note created in a block can be spent from the
// next block on.
func (k Keeper) EndBlocker(ctx context.Context) error {
	params, err := k.Params.Get(ctx)
	if err != nil {
		return err
	}
	ts, err := k.Tree.Get(ctx)
	if err != nil {
		return err
	}
	if err := k.recordAnchor(ctx, ts.Root); err != nil {
		return err
	}
	next, err := k.AnchorSeq.Peek(ctx)
	if err != nil {
		return err
	}
	return k.pruneAnchors(ctx, next, params.AnchorWindow)
}

func (k Keeper) recordAnchor(ctx context.Context, root []byte) error {
	has, err := k.AnchorIndex.Has(ctx, root)
	if err != nil || has {
		return err
	}
	seq, err := k.AnchorSeq.Next(ctx)
	if err != nil {
		return err
	}
	if err := k.AnchorRoots.Set(ctx, seq, root); err != nil {
		return err
	}
	return k.AnchorIndex.Set(ctx, root, seq)
}

// pruneAnchors deletes every anchor older than the last `window` sequence numbers.
func (k Keeper) pruneAnchors(ctx context.Context, next uint64, window uint32) error {
	if next <= uint64(window) {
		return nil
	}
	cutoff := next - uint64(window)
	iter, err := k.AnchorRoots.Iterate(ctx, new(collections.Range[uint64]).EndExclusive(cutoff))
	if err != nil {
		return err
	}
	var seqs []uint64
	var roots [][]byte
	for ; iter.Valid(); iter.Next() {
		kv, err := iter.KeyValue()
		if err != nil {
			_ = iter.Close()
			return err
		}
		seqs = append(seqs, kv.Key)
		roots = append(roots, kv.Value)
	}
	if err := iter.Close(); err != nil {
		return err
	}
	for i := range seqs {
		if err := k.AnchorRoots.Remove(ctx, seqs[i]); err != nil {
			return err
		}
		if err := k.AnchorIndex.Remove(ctx, roots[i]); err != nil {
			return err
		}
	}
	return nil
}
