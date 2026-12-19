package keeper

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/lucidpay/lucidchain/x/shield/types"
)

var _ types.QueryServer = queryServer{}

// NewQueryServerImpl returns an implementation of the QueryServer interface for the provided Keeper.
// It replaces the scaffold's query.go and query_params.go.
func NewQueryServerImpl(k Keeper) types.QueryServer {
	return queryServer{k}
}

type queryServer struct {
	k Keeper
}

func (q queryServer) Params(ctx context.Context, req *types.QueryParamsRequest) (*types.QueryParamsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}
	p, err := q.k.Params.Get(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &types.QueryParamsResponse{Params: p}, nil
}

func (q queryServer) TreeState(ctx context.Context, req *types.QueryTreeStateRequest) (*types.QueryTreeStateResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}
	ts, err := q.k.Tree.Get(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &types.QueryTreeStateResponse{Tree: ts}, nil
}

func (q queryServer) Nullifier(ctx context.Context, req *types.QueryNullifierRequest) (*types.QueryNullifierResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}
	if _, err := types.DigestFromBytes(req.Nullifier); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	spent, err := q.k.Nullifiers.Has(ctx, req.Nullifier)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &types.QueryNullifierResponse{Spent: spent}, nil
}

func (q queryServer) Anchor(ctx context.Context, req *types.QueryAnchorRequest) (*types.QueryAnchorResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}
	if _, err := types.DigestFromBytes(req.Root); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	valid, err := q.k.AnchorIndex.Has(ctx, req.Root)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &types.QueryAnchorResponse{Valid: valid}, nil
}

func (q queryServer) Pool(ctx context.Context, req *types.QueryPoolRequest) (*types.QueryPoolResponse, error) {
	if req == nil || req.Denom == "" {
		return nil, status.Error(codes.InvalidArgument, "denom is required")
	}
	pool, err := q.k.poolOf(ctx, req.Denom)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	escrow := q.k.bankKeeper.GetBalance(ctx, types.ModuleAddress(), req.Denom).Amount
	return &types.QueryPoolResponse{Pool: pool, Escrow: escrow}, nil
}
