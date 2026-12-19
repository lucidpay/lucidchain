package types

// Verifier checks a shielded-transaction proof. It is implemented by verifiers.ShieldPQ (the
// wasm-backed guest) and provided by the app through depinject, so x/shield never imports the
// verifiers package.
//
// Consensus rules: Verify is a pure, deterministic function of its arguments. An error that wraps
// x/proofs' ErrVerifierFault is an infrastructure failure (the keeper halts the node); every other
// error is a deterministic rejection.
type Verifier interface {
	// VKID is the verifier identity the proof is for. It is part of the proof binding, so the
	// binding and the verifier can never disagree about it.
	VKID() [32]byte
	// Verify takes the full 69 public values, exactly as derived by the chain.
	Verify(values []uint32, proof []byte) error
}
