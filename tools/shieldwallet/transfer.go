package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/lucidpay/lucidchain/x/shield/note"
	"github.com/lucidpay/lucidchain/x/shield/wallet"
	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// runSpend handles "transfer" (pay a shielded address) and "consolidate".
func runSpend(cmd string, fs *flag.FlagSet, seedFile *string, args []string) {
	chain := fs.String("chain-id", "", "chain id")
	prefix := fs.String("address-prefix", "cosmos", "bech32 prefix")
	denom := fs.String("denom", "", "bank denom")
	asset := fs.Uint("asset-id", 0, "asset id registered for the denom")
	sub := fs.String("submitter", "", "submitter address (signs, receives the shield fee)")
	anchor := fs.String("anchor", "", "current tree root as base64")
	fee := fs.Uint64("shield-fee", 0, "fee paid to the submitter from the pool")
	prover := fs.String("prover", "av-shield-prover", "path to the prover binary")
	out := fs.String("out", "tx.json", "unsigned tx file to write")
	gas := fs.Uint64("gas", 10_000_000, "tx gas limit")
	txFee := fs.String("tx-fee", "", `tx fee, e.g. "250000uxlcd"`)
	to := fs.String("to", "", "transfer: the payee's lcshield1... address")
	amount := fs.Uint64("amount", 0, "transfer: amount to pay")
	discOut := fs.String("disclosure-out", "disclosure.json", "transfer: note opening for the merchant")
	pid := fs.String("payment-id", "", "x402 paymentId: makes an unordered tx with memo x402:<id>")
	ttl := fs.Duration("timeout", 50*time.Second, "x402 payment window, counted from after proving")
	importDir := fs.String("import-dir", "", "directory of saved x402 payment records to import")
	fs.Parse(args)

	keys := loadKeys(*seedFile)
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
	if *importDir != "" {
		paths, err := filepath.Glob(filepath.Join(*importDir, "*.json"))
		if err != nil {
			die(err)
		}
		for _, path := range paths {
			var rec struct {
				Disclosure *wallet.Disclosure `json:"disclosure"`
			}
			raw, err := os.ReadFile(path)
			if err == nil {
				err = json.Unmarshal(raw, &rec)
			}
			if err != nil {
				die(fmt.Errorf("%s: %w", path, err))
			}
			if rec.Disclosure == nil {
				continue // not a shielded payment
			}
			// A record whose tx never landed is not an error.
			if err := hist.Import(*rec.Disclosure, keys, *denom, uint32(*asset)); err != nil {
				fmt.Fprintf(os.Stderr, "skipped %s: %v\n", filepath.Base(path), err)
			}
		}
	}
	if cmd == "balance" {
		var total uint64
		for _, n := range hist.Unspent(keys, *denom) {
			fmt.Printf("note: index=%d value=%d\n", n.Index, n.Note.Value)
			total += n.Note.Value
		}
		fmt.Printf("balance: %d%s\n", total, *denom)
		return
	}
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
	p := wallet.SpendParams{ChainID: *chain, AddressPrefix: *prefix, Denom: *denom, AssetID: uint32(*asset),
		Submitter: *sub, Fee: *fee, Anchor: root, Keys: keys, History: hist, ProverPath: *prover}

	var msg json.RawMessage
	var summary string
	if cmd == "consolidate" {
		var value uint64
		if msg, value, err = wallet.BuildConsolidate(p); err != nil {
			die(err)
		}
		summary = fmt.Sprintf("merged two notes into %d", value)
	} else {
		addr, err := note.ParseAddress(*to)
		if err != nil {
			die(err)
		}
		memo := ""
		if *pid != "" {
			memo = "x402:" + *pid
		}
		res, err := wallet.BuildTransfer(p, addr, *amount, []byte(memo))
		if err != nil {
			die(err)
		}
		msg, summary = res.Message, fmt.Sprintf("paying %d, change %d", *amount, res.Change)
		writeJSON(*discOut, res.Disclosure, 0o600)
	}

	body := map[string]any{"messages": []json.RawMessage{msg}, "memo": "", "timeout_height": "0",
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
	fmt.Printf("wrote %s (unsigned): %s. Sign it now.\n", *out, summary)
}
