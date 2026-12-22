// shieldwallet: keygen, address, deposit (builds an UNSIGNED tx file around a real proof) and scan.
// Signing and broadcasting stay with the chain binary (`tx sign`, `tx broadcast`).
package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/wallet"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

var txFeeRE = regexp.MustCompile(`^(\d+)([a-zA-Z][a-zA-Z0-9/:._-]{2,127})$`)

func die(err error) {
	fmt.Fprintln(os.Stderr, "shieldwallet:", err)
	os.Exit(1)
}

func loadKeys(path string) *note.Keys {
	raw, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	seed, err := hex.DecodeString(string(trim(raw)))
	if err != nil {
		die(errors.New("seed file must hold 64 hex characters"))
	}
	k, err := note.DeriveKeys(seed)
	if err != nil {
		die(err)
	}
	return k
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

func main() {
	if len(os.Args) < 2 {
		die(errors.New("usage: shieldwallet keygen|address|deposit|unshield|transfer|consolidate|balance|scan [flags]"))
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	seedFile := fs.String("seed-file", "", "file holding the 32-byte seed as hex")
	switch cmd {
	case "keygen":
		fs.Parse(args)
		seed, err := note.NewSeed()
		if err != nil {
			die(err)
		}
		f, err := os.OpenFile(*seedFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrite a seed
		if err != nil {
			die(err)
		}
		fmt.Fprintln(f, hex.EncodeToString(seed))
		f.Close()
		fmt.Println("seed written to", *seedFile, "(mode 0600). BACK IT UP: losing it loses every shielded note.")
		fmt.Println(loadKeys(*seedFile).Address().String())
	case "address":
		fs.Parse(args)
		fmt.Println(loadKeys(*seedFile).Address().String())
	case "deposit":
		chain := fs.String("chain-id", "", "chain id")
		prefix := fs.String("address-prefix", "cosmos", "bech32 prefix")
		denom := fs.String("denom", "", "bank denom")
		asset := fs.Uint("asset-id", 0, "asset id registered for the denom")
		sub := fs.String("submitter", "", "submitter address (signs and pays)")
		amount := fs.Uint64("amount", 0, "amount to shield")
		fee := fs.Uint64("shield-fee", 0, "shield fee paid back to the submitter from the pool")
		anchor := fs.String("anchor", "empty", `"empty", or the tree root as base64 (q shield tree-state -o json)`)
		memo := fs.String("memo", "", "private memo inside the note (max 200 bytes)")
		prover := fs.String("prover", "av-shield-prover", "path to the prover binary")
		out := fs.String("out", "tx.json", "unsigned tx file to write")
		noteOut := fs.String("note-out", "note.json", "pending-note record to write")
		gas := fs.Uint64("gas", 8_000_000, "tx gas limit (proof bytes alone cost ~3.6M at 10 gas/byte)")
		txFee := fs.String("tx-fee", "", `tx fee, e.g. "20000uxlcd"`)
		fs.Parse(args)
		keys := loadKeys(*seedFile)
		var a zk.Digest
		if *anchor == "empty" {
			a = zk.EmptyRoot()
		} else {
			b, err := base64.StdEncoding.DecodeString(*anchor)
			if err != nil || len(b) != 32 {
				die(errors.New("anchor must be 32 bytes in base64"))
			}
			for i := range a {
				a[i] = uint32(b[4*i]) | uint32(b[4*i+1])<<8 | uint32(b[4*i+2])<<16 | uint32(b[4*i+3])<<24
			}
		}
		m := txFeeRE.FindStringSubmatch(*txFee)
		if m == nil {
			die(errors.New(`--tx-fee must look like 20000uxlcd`))
		}
		res, err := wallet.BuildDeposit(wallet.DepositParams{
			ChainID: *chain, AddressPrefix: *prefix, Denom: *denom, AssetID: uint32(*asset), Submitter: *sub,
			Amount: *amount, Fee: *fee, Anchor: a, Keys: keys, Memo: []byte(*memo), ProverPath: *prover,
		})
		if err != nil {
			die(err)
		}
		tx := map[string]any{
			"body": map[string]any{"messages": []json.RawMessage{res.Message}, "memo": "", "timeout_height": "0",
				"extension_options": []any{}, "non_critical_extension_options": []any{}},
			"auth_info": map[string]any{"signer_infos": []any{},
				"fee": map[string]any{"amount": []map[string]string{{"denom": m[2], "amount": m[1]}}, "gas_limit": strconv.FormatUint(*gas, 10), "payer": "", "granter": ""}},
			"signatures": []string{},
		}
		writeJSON(*out, tx, 0o644)
		writeJSON(*noteOut, map[string]any{"value": res.Note.Value, "asset": res.Note.Asset, "denom": *denom,
			"note": "pending: index is learned from the chain; run `scan` on the tx result"}, 0o600)
		fmt.Printf("wrote %s (unsigned). Next: sign it with your account key, then broadcast.\n", *out)
	case "transfer", "consolidate", "balance":
		runSpend(cmd, fs, seedFile, args)
	case "unshield":
		chain := fs.String("chain-id", "", "chain id")
		prefix := fs.String("address-prefix", "cosmos", "bech32 prefix")
		denom := fs.String("denom", "", "bank denom")
		asset := fs.Uint("asset-id", 0, "asset id registered for the denom")
		sub := fs.String("submitter", "", "submitter address (signs, receives the shield fee)")
		to := fs.String("recipient", "", "address to pay")
		amount := fs.Uint64("amount", 0, "amount to pay")
		fee := fs.Uint64("shield-fee", 0, "fee paid to the submitter from the pool")
		anchor := fs.String("anchor", "", "current tree root as base64 (q shield tree-state -o json)")
		prover := fs.String("prover", "av-shield-prover", "path to the prover binary")
		out := fs.String("out", "tx.json", "unsigned tx file to write")
		gas := fs.Uint64("gas", 10_000_000, "tx gas limit")
		txFee := fs.String("tx-fee", "", `tx fee, e.g. "250000uxlcd"`)
		pid := fs.String("payment-id", "", "x402 paymentId: makes an unordered tx with memo x402:<id>")
		ttl := fs.Duration("timeout", 50*time.Second, "x402 payment window, counted from after proving")
		fs.Parse(args)
		keys := loadKeys(*seedFile)
		b, err := base64.StdEncoding.DecodeString(*anchor)
		if err != nil || len(b) != 32 {
			die(errors.New("anchor must be 32 bytes in base64"))
		}
		var root zk.Digest
		for i := range root {
			root[i] = binary.LittleEndian.Uint32(b[4*i:])
		}
		m := txFeeRE.FindStringSubmatch(*txFee)
		if m == nil {
			die(errors.New(`--tx-fee must look like 250000uxlcd`))
		}
		if fs.NArg() == 0 {
			die(errors.New("pass the shield tx history files after the flags"))
		}
		hist := wallet.NewHistory()
		for _, path := range fs.Args() {
			raw, err := os.ReadFile(path)
			if err != nil {
				die(err)
			}
			if err := hist.Add(raw, keys, *chain, map[string]uint32{*denom: uint32(*asset)}); err != nil {
				die(fmt.Errorf("%s: %w", path, err))
			}
		}
		res, err := wallet.BuildUnshield(wallet.UnshieldParams{
			ChainID: *chain, AddressPrefix: *prefix, Denom: *denom, AssetID: uint32(*asset),
			Submitter: *sub, Recipient: *to, Amount: *amount, Fee: *fee, Anchor: root,
			Keys: keys, History: hist, ProverPath: *prover,
		})
		if err != nil {
			die(err)
		}
		body := map[string]any{"messages": []json.RawMessage{res.Message}, "memo": "", "timeout_height": "0",
			"extension_options": []any{}, "non_critical_extension_options": []any{}}
		if *pid != "" {
			body["memo"] = "x402:" + *pid
			body["unordered"] = true
			body["timeout_timestamp"] = time.Now().Add(*ttl).UTC().Format(time.RFC3339Nano)
		}
		writeJSON(*out, map[string]any{"body": body,
			"auth_info": map[string]any{"signer_infos": []any{},
				"fee": map[string]any{"amount": []map[string]string{{"denom": m[2], "amount": m[1]}}, "gas_limit": strconv.FormatUint(*gas, 10), "payer": "", "granter": ""}},
			"signatures": []string{}}, 0o644)
		fmt.Printf("wrote %s (unsigned), change %d. Sign it now.\n", *out, res.Change)
	case "scan":
		chain := fs.String("chain-id", "", "chain id")
		denom := fs.String("denom", "", "denom")
		asset := fs.Uint("asset-id", 0, "asset id")
		txFile := fs.String("tx-json", "", "output of `q tx <hash> -o json`")
		fs.Parse(args)
		keys := loadKeys(*seedFile)
		raw, err := os.ReadFile(*txFile)
		if err != nil {
			die(err)
		}
		evs, err := wallet.ParseTxEvents(raw)
		if err != nil {
			die(err)
		}
		found, err := wallet.Scan(keys, *chain, map[string]uint32{*denom: uint32(*asset)}, evs)
		if err != nil {
			die(err)
		}
		for _, f := range found {
			fmt.Printf("note: index=%d value=%d denom=%s memo=%q\n", f.Index, f.Note.Value, f.Denom, f.Note.Memo)
		}
		fmt.Printf("%d note(s) for this wallet\n", len(found))
	default:
		die(fmt.Errorf("unknown command %q", cmd))
	}
}

func writeJSON(path string, v any, mode os.FileMode) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		die(err)
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		die(err)
	}
}
