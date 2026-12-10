// Command qr-signrotation produces the current-signer-set approvals that
// MsgUpdateSidechainSigners and MsgUpdateAttestorSigners require, using
// ML-DSA-65 (FIPS 204) keys only. Classical keys are refused, both as current
// signers and as members of the new set.
//
// Pass -sidechain-id for a sidechain rotation or -attestor-id for an attestor
// rotation. The two sign documents use different domain prefixes, so an
// approval for one can never be used for the other.
//
// DEV/TESTNET ONLY: private keys are passed on the command line as the hex
// produced by `lucidchaind keys export <name> --unarmored-hex --unsafe`
// (the 4032-byte packed private key, 8064 hex characters).
//
// Usage:
//
//	qr-signrotation -chain-id my-testnet-1 -sidechain-id sc-1 -current-version 1 \
//	  -not-after-height <current height + a few hundred> \
//	  -new-threshold 2 \
//	  -new-key "$(lucidchaind keys show newkey1 --pubkey)" \
//	  -new-key "$(lucidchaind keys show newkey2 --pubkey)" \
//	  -new-key "$(lucidchaind keys show newkey3 --pubkey)" \
//	  -key 0=<hex priv of CURRENT signer 0> -key 2=<hex priv of CURRENT signer 2>
//
// Pass the new keys in the exact order used for --signer-keys on the CLI: the
// order is part of the signed document.
//
// It prints the sign bytes and signer public keys to stderr, and the
// --not-after-height and --current-set-signatures CLI snippets to stdout.
// Nothing is printed to stdout unless every signature succeeds.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"

	attestortypes "github.com/lucidpay/lucidchain/x/attestor/types"
	"github.com/lucidpay/lucidchain/x/sidechain/types"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

const (
	pubKeyTypeURL = "/cosmos.crypto.mldsa65.PubKey"
	pubKeySize    = 1952
)

// parseNewKey accepts only the ML-DSA-65 `keys show --pubkey` JSON object.
func parseNewKey(v string) ([]byte, error) {
	var pk struct {
		Type string `json:"@type"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(v)), &pk); err != nil {
		return nil, fmt.Errorf("-new-key must be the `keys show --pubkey` JSON object: %w", err)
	}
	if pk.Type != pubKeyTypeURL {
		return nil, fmt.Errorf("-new-key type %q is not quantum resistant; want %s", pk.Type, pubKeyTypeURL)
	}
	raw, err := base64.StdEncoding.DecodeString(pk.Key)
	if err != nil {
		return nil, fmt.Errorf("bad -new-key base64: %w", err)
	}
	if len(raw) != pubKeySize {
		return nil, fmt.Errorf("-new-key is %d bytes, want %d", len(raw), pubKeySize)
	}
	return raw, nil
}

func main() {
	chainID := flag.String("chain-id", "my-testnet-1", "chain id")
	sidechain := flag.String("sidechain-id", "", "sidechain id (sidechain rotation)")
	attestor := flag.String("attestor-id", "", "attestor id (attestor rotation)")
	version := flag.Uint64("current-version", 1, "CURRENT signer_set_version of the sidechain or attestor")
	threshold := flag.Uint("new-threshold", 0, "signature threshold of the NEW set (required)")
	notAfter := flag.Uint64("not-after-height", 0, "last block height at which the rotation may execute (required)")
	var newKeys, keys list
	flag.Var(&newKeys, "new-key", "NEW ML-DSA-65 public key (`keys show --pubkey` JSON); repeat in --signer-keys order")
	flag.Var(&keys, "key", "CURRENT signer as <index>=<ML-DSA-65 private key hex>; repeat per approving signer")
	flag.Parse()

	// A stray argument would make the flag package silently ignore the rest.
	if flag.NArg() != 0 {
		must(fmt.Errorf("unexpected argument %d onwards; check quoting", len(os.Args)-flag.NArg()))
	}
	if (*sidechain == "") == (*attestor == "") {
		must(fmt.Errorf("pass exactly one of -sidechain-id or -attestor-id"))
	}
	if len(newKeys) == 0 || len(keys) == 0 || *notAfter == 0 {
		must(fmt.Errorf("-not-after-height, at least one -new-key and at least one -key are required"))
	}
	if *threshold == 0 || *threshold > uint(len(newKeys)) {
		must(fmt.Errorf("-new-threshold must be between 1 and %d", len(newKeys)))
	}

	anys := make([]*codectypes.Any, 0, len(newKeys))
	seenKey := map[string]bool{}
	for _, k := range newKeys {
		raw, err := parseNewKey(k)
		must(err)
		if seenKey[string(raw)] {
			must(fmt.Errorf("the same -new-key was passed twice"))
		}
		seenKey[string(raw)] = true
		a, err := codectypes.NewAnyWithValue(&mldsa65.PubKey{Key: raw})
		must(err)
		anys = append(anys, a)
	}

	var (
		signBytes []byte
		err       error
		target    string
	)
	if *attestor != "" {
		a := attestortypes.Attestor{Id: *attestor, SignerSetVersion: *version}
		signBytes, err = attestortypes.AttestorRotationSignBytes(
			attestortypes.AttestorRotationSignDocFor(*chainID, a, anys, uint32(*threshold), *notAfter))
		target = "attestor=" + *attestor
	} else {
		sc := types.Sidechain{Id: *sidechain, SignerSetVersion: *version}
		signBytes, err = types.SignerRotationSignBytes(types.RotationSignDocFor(*chainID, sc, anys, uint32(*threshold), *notAfter))
		target = "sc=" + *sidechain
	}
	must(err)
	fmt.Fprintf(os.Stderr, "chain=%s %s current_version=%d new_keys=%d new_threshold=%d not_after_height=%d\nsignbytes=%x\n",
		*chainID, target, *version, len(anys), *threshold, *notAfter, signBytes)

	out := []string{fmt.Sprintf("--not-after-height %d", *notAfter)}
	seenIdx := map[uint64]bool{}
	for _, k := range keys {
		idxStr, privHex, ok := strings.Cut(k, "=")
		if !ok {
			// Do not echo k: it may be a private key passed without an index.
			must(fmt.Errorf("bad -key, want <index>=<hex>"))
		}
		idx, err := strconv.ParseUint(idxStr, 10, 32)
		must(err)
		if seenIdx[idx] {
			must(fmt.Errorf("signer index %d was passed twice", idx))
		}
		seenIdx[idx] = true

		raw, err := hex.DecodeString(privHex)
		must(err)
		// Validates the length (4032 bytes) and the FIPS 204 packed encoding.
		priv, err := mldsa65.NewPrivateKeyFromBytes(raw)
		must(err)
		// ML-DSA signs the raw message (no pre-hash).
		sig, err := priv.Sign(signBytes)
		must(err)
		// Fail early, off-chain: the signature must verify under its own public key.
		pub := priv.PubKey()
		if pub == nil || !pub.VerifySignature(signBytes, sig) {
			must(fmt.Errorf("signer %d: signature does not verify against its own public key", idx))
		}
		// Compare with the registered signer set to confirm the index.
		fmt.Fprintf(os.Stderr, "signer %d pubkey: %s\n", idx, base64.StdEncoding.EncodeToString(pub.Bytes()))

		js, err := json.Marshal(map[string]any{
			"signer_index": idx,
			"signature":    base64.StdEncoding.EncodeToString(sig),
		})
		must(err)
		out = append(out, fmt.Sprintf("--current-set-signatures '%s'", js))
	}
	for _, line := range out {
		fmt.Printf("%s \\\n", line)
	}
}
