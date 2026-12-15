package verifiers

// Regression test for untrusted length fields in gnark keys and proofs.
// Each case overwrites one count in a valid encoding and requires the verifier
// to reject it without allocating for the declared size.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test/unsafekzg"
	"github.com/stretchr/testify/require"
)

const (
	// Large enough to exceed maxRejectAlloc if gnark ever sees it. Without the
	// frame check some cases fail an assertion and others exhaust memory, because
	// a changed count can make gnark read later bytes as further lengths.
	hugeCount      = 1 << 22
	maxRejectAlloc = 8 << 20
)

type regressionCircuit struct {
	Hi, Lo frontend.Variable `gnark:",public"`
	X      frontend.Variable
	commit bool
}

func (c *regressionCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), api.Add(c.Hi, c.Lo))
	if c.commit {
		cm, err := api.(frontend.Committer).Commit(c.X)
		if err != nil {
			return err
		}
		api.AssertIsDifferent(cm, 0)
	}
	return nil
}

type encodable interface {
	io.WriterTo
	WriteRawTo(io.Writer) (int64, error)
}

func encode(t *testing.T, write func(io.Writer) (int64, error)) []byte {
	t.Helper()
	var b bytes.Buffer
	_, err := write(&b)
	require.NoError(t, err)
	return b.Bytes()
}

func regressionSetup(t *testing.T, curve ecc.ID, s scheme, commit bool) (vk, proof encodable, pub []byte) {
	t.Helper()
	field := curve.ScalarField()
	w, err := frontend.NewWitness(&regressionCircuit{Hi: 3, Lo: 6, X: 3}, field)
	require.NoError(t, err)
	pw, err := w.Public()
	require.NoError(t, err)
	pub, err = pw.MarshalBinary()
	require.NoError(t, err)

	circuit := &regressionCircuit{commit: commit}
	if s == schemeGroth16 {
		cs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		require.NoError(t, err)
		pk, k, err := groth16.Setup(cs)
		require.NoError(t, err)
		p, err := groth16.Prove(cs, pk, w)
		require.NoError(t, err)
		return k.(encodable), p.(encodable), pub
	}
	cs, err := frontend.Compile(field, scs.NewBuilder, circuit)
	require.NoError(t, err)
	srs, lagrange, err := unsafekzg.NewSRS(cs)
	require.NoError(t, err)
	pk, k, err := plonk.Setup(cs, srs, lagrange)
	require.NoError(t, err)
	p, err := plonk.Prove(cs, pk, w)
	require.NoError(t, err)
	// PLONK proofs have no WriteRawTo; only the key is used for that check.
	return k.(encodable), rawless{p}, pub
}

type rawless struct{ io.WriterTo }

func (rawless) WriteRawTo(io.Writer) (int64, error) { return 0, nil }

type countField struct {
	name string
	off  int
	want int // value in the valid encoding, so a wrong offset fails loudly
}

// countFields lists the offset of every length field. nc is 1 if the circuit
// uses a commitment, otherwise 0.
func countFields(curve ecc.ID, s scheme, vk, proof []byte, nc int) (key, prf []countField) {
	g1, g2 := 32, 64
	if curve == ecc.BLS12_381 {
		g1, g2 = 48, 96
	}
	if s == schemeGroth16 {
		k := 3*g1 + 3*g2
		nK := int(binary.BigEndian.Uint32(vk[k:]))
		lists := k + 4 + nK*g1
		key = []countField{
			{"K", k, 3 + nc},
			{"committed lists", lists, nc},
			{"commitment keys", len(vk) - 4 - nc*2*g2, nc},
		}
		if nc == 1 {
			key = append(key, countField{"committed wires", lists + 4, 0})
		}
		prf = []countField{{"commitments", 2*g1 + g2, nc}}
		return key, prf
	}
	key = []countField{
		{"Qcp", 8 + 8 + 8 + 32 + 32 + 8 + 32 + 8*g1, nc},
		{"constraint indexes", len(vk) - 4 - nc*8, nc},
	}
	prf = []countField{
		{"claimed values", 8 * g1, 6 + nc},
		{"BSB22 commitments", len(proof) - 4 - nc*g1, nc},
	}
	return key, prf
}

func tamper(t *testing.T, src []byte, f countField) []byte {
	t.Helper()
	require.Equal(t, uint32(f.want), binary.BigEndian.Uint32(src[f.off:]), "%s: offset is wrong", f.name)
	out := bytes.Clone(src)
	binary.BigEndian.PutUint32(out[f.off:], hugeCount)
	return out
}

func requireCheapRejection(t *testing.T, call func() error) {
	t.Helper()
	var err error
	alloc := allocDelta(func() { err = call() })
	require.Error(t, err)
	require.Less(t, alloc, uint64(maxRejectAlloc), "allocated %d bytes before rejecting", alloc)
}

func TestOversizedCountsAreRejected(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		for _, s := range []scheme{schemeGroth16, schemePlonk} {
			for _, commit := range []bool{false, true} {
				name := fmt.Sprintf("%s/%s/commit=%v", curve, map[scheme]string{schemeGroth16: "groth16", schemePlonk: "plonk"}[s], commit)
				t.Run(name, func(t *testing.T) {
					vkObj, proofObj, pub := regressionSetup(t, curve, s, commit)
					vk := encode(t, vkObj.WriteTo)
					proof := encode(t, proofObj.WriteTo)
					v := newGnark(curve, s)

					// Controls: the untampered encodings are accepted.
					require.NoError(t, v.ValidateKey(vk))
					require.NoError(t, v.Verify(vk, pub, proof))

					nc := 0
					if commit {
						nc = 1
					}
					keyFields, proofFields := countFields(curve, s, vk, proof, nc)
					for _, f := range keyFields {
						t.Run("key/"+f.name, func(t *testing.T) {
							bad := tamper(t, vk, f)
							requireCheapRejection(t, func() error { return v.ValidateKey(bad) })
							requireCheapRejection(t, func() error { _, err := v.PublicInputCount(bad); return err })
							requireCheapRejection(t, func() error { return v.Verify(bad, pub, proof) })
						})
					}
					for _, f := range proofFields {
						t.Run("proof/"+f.name, func(t *testing.T) {
							bad := tamper(t, proof, f)
							requireCheapRejection(t, func() error { return v.Verify(vk, pub, bad) })
						})
					}
					t.Run("key/uncompressed", func(t *testing.T) {
						require.Error(t, v.ValidateKey(encode(t, vkObj.WriteRawTo)))
					})
				})
			}
		}
	}
}
