package types_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lucidpay/lucidchain/x/proofs/types"
)

// Must equal MAX_PROOF_BYTES in rust_reference/av-zone/src/config.rs.
const rustMaxProofBytes = 524288

func TestDefaultMaxProofBytesMatchesVerifier(t *testing.T) {
	require.EqualValues(t, rustMaxProofBytes, types.DefaultMaxProofBytes)
	require.EqualValues(t, rustMaxProofBytes, types.MaxProofBytesCeiling)
	require.EqualValues(t, types.DefaultMaxProofBytes, types.DefaultParams().MaxProofBytes)
}

func TestParamsMaxProofBytesBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		set     func(p *types.Params)
		wantErr bool
	}{
		{"zero", func(p *types.Params) { p.MaxProofBytes = 0 }, true},
		{"one below max", func(p *types.Params) { p.MaxProofBytes = types.DefaultMaxProofBytes - 1 }, false},
		{"exactly max", func(p *types.Params) { p.MaxProofBytes = types.DefaultMaxProofBytes }, false},
		{"one above max", func(p *types.Params) { p.MaxProofBytes = types.MaxProofBytesCeiling + 1 }, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := types.DefaultParams()
			tc.set(&p)
			if tc.wantErr {
				require.Error(t, p.Validate())
			} else {
				require.NoError(t, p.Validate())
			}
		})
	}
}

// Checks a real proof.bin against the limit:
//
//	PQ_PROOF_FILE=/tmp/pq-out/proof.bin go test ./x/proofs/types/ -run RealProof -v -count=1
func TestRealProofFitsDefaultMaxProofBytes(t *testing.T) {
	path := os.Getenv("PQ_PROOF_FILE")
	if path == "" {
		t.Skip("set PQ_PROOF_FILE to a proof.bin produced by av-zone-prove")
	}

	proof, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, proof)

	t.Logf("proof is %d bytes, headroom %d", len(proof), types.DefaultMaxProofBytes-len(proof))
	require.LessOrEqual(t, len(proof), types.DefaultMaxProofBytes)
}
