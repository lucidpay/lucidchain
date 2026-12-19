package zk

// Poseidon2 over BabyBear, width 16, S-box x^7, 8 full rounds (4+4) and 13 partial rounds,
// Plonky3's default constants. Transcribed from p3-poseidon2 / p3-monty-31 / p3-baby-bear 0.8.0.

// State is the width-16 permutation state; every element canonical.
type State = [16]uint32

func mat4(x *[4]uint32) {
	t01 := add(x[0], x[1])
	t23 := add(x[2], x[3])
	t0123 := add(t01, t23)
	t01123 := add(t0123, x[1])
	t01233 := add(t0123, x[3])
	// The order matters: x[0] and x[2] are overwritten last.
	x3 := add(t01233, add(x[0], x[0]))
	x1 := add(t01123, add(x[2], x[2]))
	x0 := add(t01123, t01)
	x2 := add(t01233, t23)
	x[0], x[1], x[2], x[3] = x0, x1, x2, x3
}

// mdsLight is Plonky3's width-16 external linear layer: M4 on each chunk of four, then the
// column sums added back.
func mdsLight(s *State) {
	for c := 0; c < 16; c += 4 {
		ch := [4]uint32{s[c], s[c+1], s[c+2], s[c+3]}
		mat4(&ch)
		s[c], s[c+1], s[c+2], s[c+3] = ch[0], ch[1], ch[2], ch[3]
	}
	var sums [4]uint32
	for k := 0; k < 4; k++ {
		for j := 0; j < 16; j += 4 {
			sums[k] = add(sums[k], s[j+k])
		}
	}
	for i := range s {
		s[i] = add(s[i], sums[i%4])
	}
}

func fullRound(s *State, rc *[16]uint32) {
	for i := range s {
		s[i] = sbox(add(s[i], rc[i]))
	}
	mdsLight(s)
}

// internalMul applies (1 + Diag(V)) to state[1..], V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4,
// 1/2^8, 1/4, 1/8, 1/2^27, -1/2^8, -1/16, -1/2^27]. state[0] is handled by the caller.
func internalMul(s *State, sum uint32) {
	s[1] = add(s[1], sum)
	s[2] = add(add(s[2], s[2]), sum)
	s[3] = add(halve(s[3]), sum)
	s[4] = add(sum, add(add(s[4], s[4]), s[4]))
	s[5] = add(sum, add(add(s[5], s[5]), add(s[5], s[5])))
	s[6] = sub(sum, halve(s[6]))
	s[7] = sub(sum, add(add(s[7], s[7]), s[7]))
	s[8] = sub(sum, add(add(s[8], s[8]), add(s[8], s[8])))
	s[9] = add(mul(s[9], invPow2[8]), sum)
	s[10] = add(mul(s[10], invPow2[2]), sum)
	s[11] = add(mul(s[11], invPow2[3]), sum)
	s[12] = add(mul(s[12], invPow2[27]), sum)
	s[13] = sub(sum, mul(s[13], invPow2[8]))
	s[14] = sub(sum, mul(s[14], invPow2[4]))
	s[15] = sub(sum, mul(s[15], invPow2[27]))
}

// Permute applies the Poseidon2 permutation in place. All elements must be canonical.
func Permute(s *State) {
	mdsLight(s)
	for r := range rcExternalInitial {
		fullRound(s, &rcExternalInitial[r])
	}
	for _, rc := range rcInternal {
		s[0] = sbox(add(s[0], rc))
		var part uint32
		for i := 1; i < 16; i++ {
			part = add(part, s[i])
		}
		full := add(part, s[0])
		s[0] = sub(part, s[0])
		internalMul(s, full)
	}
	for r := range rcExternalFinal {
		fullRound(s, &rcExternalFinal[r])
	}
}
