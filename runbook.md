# Post-quantum-only runbook (ML-DSA-65)

**There is one mode: post-quantum only. Classical algorithms (secp256k1, ed25519) are not supported anywhere in this runbook.** 

If you have already run the node in mixed mode, you will need to reset all including the keys


## What "post-quantum only" covers

- **Account keys:** every payer, proposer, payee and attestor signer is `ML_DSA_65` (`/cosmos.crypto.mldsa65.PubKey`).
- **Consensus keys:** validators use ML-DSA-65 too (`init --consensus-key-algo ml_dsa_65`, genesis `pub_key_types = ["ml_dsa_65"]`).
- **Proofs:** plonky3-babybear-v1 added to genesis befor init.
- **Policy:** no classical key may exist in any keyring, genesis account or on-chain account. If the audit finds one, stop and treat it as a defect.
- **Not covered:** node-to-node transport and anything outside signatures and keys.

## 0. Node home and variables

The node home is the default, `~/.lucidchain`. There is no separate QR home and no `--home` flag, so plain `lucidchaind` targets the chain. The only file to source is `~/tmp_workarea/env.sh` (see "Set up the work area").

**The home must start clean.** An existing `~/.lucidchain` from classical dev holds classical keys, a classical genesis and consensus key, which this policy forbids. Move it aside before `init` (do not just `unsafe-reset-all`, which keeps the keyring and validator key):

```bash
mv ~/.lucidchain ~/.lucidchain.classical-old   # then delete it when you no longer need it
```

Only one chain can run at a time, because they share ports and now share the home path.

The shared variables (`CHAIN`, `DENOM`, gas and fees) are set in `env.sh`, created in the next section. Check the binary is on your path:

```bash
type lucidchaind          # must print a path; plain lucidchaind uses ~/.lucidchain
```

**(check) Denom.** The guide this runbook builds on funds genesis with `uxlcd` and sets `minimum-gas-prices = "0uxlcd"`, but many of its commands use `stake` for bonds, deposits and `--gas-prices`. Run `lucidchaind query bank total` and use a denom that really exists. If `stake` is not listed, those commands will fail.

## Set up the work area

Start by building your work area in your home directory after getting the source code. **Every temporary file in this runbook goes under `~/tmp_workarea`**, so deleting that folder removes them all.

| Folder | Contents |
|---|---|
| `json/` | proposal, claim and transaction JSON |
| `out/` | captured command results, signing flags, shield notes |
| `runs/` | checkpoint trips and proofs (holds private salts) |
| `bin/` | locally built binaries |
| `db/` | x402 facilitator database and resource server records |
| `x402/` | x402 end-to-end request and transaction files |
| `secrets/` | x402 upload secret |
| `tmp/` | scratch files (also used as `TMPDIR`) |

Run this once. **In every new terminal, run `source ~/tmp_workarea/env.sh` first.**

```bash
mkdir -p ~/tmp_workarea
cat << 'EOF' > ~/tmp_workarea/env.sh
export WORK=$HOME/tmp_workarea
export REPO=$HOME/go/src/github.com/lucidpay/lucidchain
export HOME_DIR=$HOME/.lucidchain
export TMPDIR=$WORK/tmp
mkdir -p "$WORK"/{json,out,runs,bin,db,x402,secrets,tmp}
chmod 700 "$WORK/runs" "$WORK/secrets"

# Values already set in the shell are kept.
export CHAIN=${CHAIN:-my-testnet-1}
export FAC=${FAC:-http://localhost:8402}
export X402_FACILITATOR_TOKEN=${X402_FACILITATOR_TOKEN:-devtoken}
export DENOM=${DENOM:-uxlcd}   # (check) see the denom note in section 0

# ML-DSA verification uses about 1,000,000 gas, so use these for fixed-gas txs.
export GAS_PQ=${GAS_PQ:-1500000}
export FEES_PQ=${FEES_PQ:-15000${DENOM}}   # must be >= gas x min-gas-price; the guide's node uses min 0
EOF
source ~/tmp_workarea/env.sh
```

## Initialize the blockchain

```bash
lucidchaind init dev-test-node --chain-id my-testnet-1 --consensus-key-algo ml_dsa_65 # turns on quantum resistance

nano ~/.lucidchain/config/app.toml
```

### Modify app.toml with nano

```toml
minimum-gas-prices = "0uxlcd"
```

Press Ctrl+X, then Y, then Enter to save.


## 0. Delete existing keys

```bash
for key in $(lucidchaind keys list --output json | jq -r '.[].name'); do   lucidchaind keys delete "$key" --yes; done
```

## 1. Keys

Create validator key. Fund the validator

```bash
lucidchaind keys add validator --key-type ml_dsa_65
lucidchaind genesis add-genesis-account validator 1000000001000uxlcd
lucidchaind genesis gentx validator 1000000uxlcd --chain-id my-testnet-1
lucidchaind genesis collect-gentxs
```

### Auto activate a sidechain

```bash
G=~/.lucidchain/config/genesis.json
jq '.app_state.sidechain.params.auto_activate = true' "$G" > "$WORK/tmp/genesis.json" && mv "$WORK/tmp/genesis.json" "$G"
```

### Add shield asset
```bash
G=~/.lucidchain/config/genesis.json
jq '.app_state.shield.params.assets = [{"denom": "uxlcd", "asset_id": 1}]' "$G" > "$WORK/tmp/genesis.json" && mv "$WORK/tmp/genesis.json" "$G"

# can be done via governance 

#GOV_ADDRESS=$(lucidchaind q auth module-account gov -o json | jq -r '.account.value.address')
#cat << EOF > ~/tmp_workarea/json/shield-add-asset.json
#{
#  "messages": [{
#    "@type": "/lucidchain.shield.v1.MsgUpdateParams",
#    "authority": "$GOV_ADDRESS",
#    "params": {
#      "assets": [{"denom": "uxlcd", "asset_id": 1}],
#      "anchor_window": 1000, "verify_gas": "3000000", "append_gas": "200000"
#    }
#  }],
#  "metadata": "", "deposit": "10000000uxlcd",
#  "title": "Register uxlcd for shielding",
#  "summary": "Add uxlcd (asset id 1) to the shield module."
#}
#EOF
```

### Set missed checkpoints policy
```bash

G=~/.lucidchain/config/genesis.json
jq '.app_state.sidechain.params.missed_checkpoint_policy_by_tier = []
  | .app_state.sidechain.params.missed_checkpoint_grace_seconds = "30"
  | .app_state.sidechain.params.max_block_gap_seconds = "600"' "$G" > "$WORK/tmp/genesis.json" && mv "$WORK/tmp/genesis.json" "$G"
unset G

```

### Add the verifier

Add plonky3-babybear-v1

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
chmod +x ./tools/gen-vk/add-verifier.sh
./tools/gen-vk/add-verifier.sh ~/.lucidchain/config/genesis.json x/proofs/verifiers/testdata/vkid.bin plonky3-babybear-v1 1000000 av-zone
cd
```

### Bind the av-zone trip digest to the checkpoint anchor

This pins the proof's trip digest (public inputs 35 to 42) to the checkpoint's `zk_anchor.records_root`, so a PQ proof is only accepted for the trip the sidechain signed. Run it after the verifiers are added and before the first start:

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
chmod +x ./tools/gen-vk/bind-av-zone-root.sh
./tools/gen-vk/bind-av-zone-root.sh genesis ~/.lucidchain/config/genesis.json
cd
```


### Shorten the governance voting period

With the default genesis the governance voting period is 48 hours, so each proposal below takes two days to pass. For a dev chain, shorten it before the first start:

```bash
# go back to home directory

G=~/.lucidchain/config/genesis.json
jq '.app_state.gov.params.voting_period = "60s" | .app_state.gov.params.expedited_voting_period = "30s"' "$G" > "$WORK/tmp/genesis.json" && mv "$WORK/tmp/genesis.json" "$G"
```

### Add the attestor schema

```bash
G=~/.lucidchain/config/genesis.json

jq '.app_state.attestor.schemas = [
  {
    "id": "kyc-v1",
    "title": "KYC check",
    "domain": "identity",
    "claim_description": "Subject passed KYC",
    "exclusions": "Does not cover sanctions screening",
    "required_data_sources": [],
    "validity_period_seconds": "31536000",
    "dispute_window_seconds": "86400",
    "active": true
  }
]' "$G" > "$WORK/tmp/genesis.json" && mv "$WORK/tmp/genesis.json" "$G"

unset G
# validate the genesis file
lucidchaind genesis validate
```

### Reset and start the node

Do this only if validation passed.

```bash
lucidchaind comet unsafe-reset-all
lucidchaind start
```

### use a governance proposal for registering the verifier :

**Open a new terminal and setup the env**


```bash
source ~/tmp_workarea/env.sh

# Verifier registration through governance. Currently we intentionaly register the verifier through genesis
# Tier 3 to be activated at a later stage to reduce minimum hardware requirements / running costs at the early stages
# since ZKP is hardware compute intensive and runs inside WASM VM.

#cd ~/go/src/github.com/lucidpay/lucidchain
#export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
#./tools/gen-vk/bind-av-zone-root.sh proposal $WORK/json/bind-av-zone.json
#lucidchaind tx gov submit-proposal $WORK/json/bind-av-zone.json --from validator \
#  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
#sleep 7
#PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
#lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
#  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
#cd
```


## How to register a sidechain

### Create signer keys

```bash
lucidchaind keys add sidechainkey1 --key-type ml_dsa_65
lucidchaind keys add sidechainkey2 --key-type ml_dsa_65
lucidchaind keys add sidechainkey3 --key-type ml_dsa_65
```

### Register the sidechain

Register and deposit 1000000uxlcd (bond value)

```bash
lucidchaind tx sidechain register-sidechain \
  hospitality-platform-01 "Hospitality Platform" notarized 1000000uxlcd \
  --signer-keys "$(lucidchaind keys show sidechainkey1 --pubkey)" \
  --signer-keys "$(lucidchaind keys show sidechainkey2 --pubkey)" \
  --signer-keys "$(lucidchaind keys show sidechainkey3 --pubkey)" \
  --signature-threshold 2 \
  --checkpoint-interval-seconds 300 \
  --metadata-uri https://example.org/meta.json \
  --from validator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5
```


### Governance proposals (exempt sidechain, apply a custom policy, clear it):

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')

# exempt: strikes are recorded, nothing is burned and it is never suspended
cat << EOF > $WORK/json/sidechain-policy-exempt.json
{
  "messages": [{
    "@type": "/lucidchain.sidechain.v1.MsgSetSidechainMissedPolicy",
    "authority": "$GOV_ADDRESS",
    "id": "hospitality-platform-01",
    "policy": {
      "action": "MISSED_CHECKPOINT_ACTION_NONE",
      "grace_seconds": "3600",
      "penalty_fraction": "0.000000000000000000",
      "suspend_after_strikes": 0,
      "strike_decay_checkpoints": 0
    }
  }],
  "metadata": "", "deposit": "10000000uxlcd",
  "title": "Exempt hospitality-platform-01",
  "summary": "Record missed checkpoints but do not penalize this sidechain."
}
EOF

# custom: 1% per miss, suspend after 2 strikes, 2 hour grace
#   "action": "MISSED_CHECKPOINT_ACTION_PENALIZE", "grace_seconds": "7200",
#   "penalty_fraction": "0.010000000000000000", "suspend_after_strikes": 2,
#   "strike_decay_checkpoints": 10

# clear the override (back to the tier policy): omit the "policy" field


lucidchaind tx gov submit-proposal $WORK/json/sidechain-policy-exempt.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

```

### Governance proposals (penalize sidechain)

```bash

export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/sidechain-policy-penalize.json
{
  "messages": [{
    "@type": "/lucidchain.sidechain.v1.MsgSetSidechainMissedPolicy",
    "authority": "$GOV_ADDRESS",
    "id": "hospitality-platform-01",
    "policy": {
      "action": "MISSED_CHECKPOINT_ACTION_PENALIZE",
      "grace_seconds": "30",
      "penalty_fraction": "0.010000000000000000",
      "suspend_after_strikes": 2,
      "strike_decay_checkpoints": 10
    }
  }],
  "metadata": "", "deposit": "10000000uxlcd",
  "title": "Penalize hospitality-platform-01",
  "summary": "Opt in to automatic missed-checkpoint penalties."
}
EOF
lucidchaind tx gov submit-proposal $WORK/json/sidechain-policy-penalize.json --from validator --chain-id my-testnet-1 --yes
sleep 7
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --yes


```



## How to upgrade a sidechain

Upgrade to attested and deposit 4000000uxlcd on top of existing 1000000uxlcd  = 5000000uxlcd (required bond value)

```bash

lucidchaind tx sidechain upgrade-tier hospitality-platform-01 attested 4000000uxlcd \
  --from validator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes -o json | tee "$WORK/out/upgrade.json"
sleep 6
lucidchaind query tx $(jq -r .txhash "$WORK/out/upgrade.json") | grep -E "^code|raw_log|sidechain_tier_upgraded|previous_tier|new_tier"
lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "tier|status|amount"

```

Upgrade to proven  and deposit 5000000uxlcd on top of exisitng 4000000uxlcd on top of existing 1000000uxlcd  = 10000000uxlcd (required bond value)

```bash
lucidchaind tx sidechain upgrade-tier hospitality-platform-01 proven 5000000uxlcd \
  --from validator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes -o json | tee "$WORK/out/upgrade.json"
sleep 6
lucidchaind query tx $(jq -r .txhash "$WORK/out/upgrade.json") | grep -E "^code|raw_log|sidechain_tier_upgraded|previous_tier|new_tier"
lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "tier|status|amount"
```


### How to work with checkpoints

# Anchored checkpoint: build, sign, submit, verify

DEV/TESTNET ONLY. Signer keys are passed on the command line.

Run all steps **in order, in the same bash shell**. If a step prints `STOP`, fix the problem before going on. The sidechain must already be registered with `sidechainkey1` at signer index 0 and `sidechainkey2` at index 1.

## 1. Build the checkpoint

```bash
cd ~/go/src/github.com/lucidpay/lucidchain

export SC=hospitality-platform-01
export CHAIN_ID=my-testnet-1
FROM=validator
PROVER=./rust_reference/target/release/av-zone-prove

# Next sequence and previous hash
unset SEQ PREV_B64 PREV_HEX
if OUT=$(lucidchaind query checkpoint latest-checkpoint "$SC" -o json 2>&1); then
  SEQ=$(( $(jq -r .checkpoint.lc_sequence <<<"$OUT") + 1 ))
  PREV_B64=$(jq -r .checkpoint.checkpoint_hash <<<"$OUT")
  PREV_HEX=$(base64 -d <<<"$PREV_B64" | xxd -p -c 256)
elif grep -q "has no checkpoints" <<<"$OUT"; then
  SEQ=1 PREV_B64="" PREV_HEX=""
else
  echo "STOP: $OUT"
fi

RUN=$WORK/runs/$SC/seq-$SEQ
SPEC=$RUN/trip.txt
POINTER="local://trip-$SEQ"
mkdir -p "$RUN" && chmod 700 "$RUN"
echo "sequence=$SEQ previous=${PREV_HEX:-<none>}"
```

Create the trip. The points are **synthetic**. An existing file is kept, because its salt cannot be recreated.

```bash
[[ -e $SPEC ]] || (umask 077; python3 - > "$SPEC" <<'EOF'
import secrets, struct
P, t0 = 0x78000001, 1791817725
salt = []
while len(salt) < 7:           # rejection sampling, never reduce mod P
    w = secrets.randbits(31)
    if w < P:
        salt.append(w)
print("salt_hex", struct.pack("<7I", *salt).hex())
print("zone_id 42")
print("t_start", t0)
print("t_end", t0 + 255)
for x, y in ((1000, 1000), (3000, 1000), (3000, 3000), (1000, 3000)):
    print("polygon", x, y)
for i in range(256):
    print("sample", 1000 + i, 2000, t0 + i)
EOF
)
```

Compute the records root and the state root.

```bash
RECORDS_ROOT=$($PROVER "$SPEC" --digest-only)
ZK=(-zk-scheme poseidon2-babybear -zk-records-root "$RECORDS_ROOT"
    -zk-tree-depth 0 -record-count 1 -derive-state-root)
STATE_HEX=$(go run ./tools/qr-signcheckpoint "${ZK[@]}" -print-state-root)
STATE_B64=$(xxd -r -p <<<"$STATE_HEX" | base64)

[[ ${#RECORDS_ROOT} -eq 64 && ${#STATE_HEX} -eq 64 ]] \
  && echo "records_root=$RECORDS_ROOT state_root=$STATE_HEX" \
  || echo "STOP: could not compute the roots"
```

## 2. Sign the checkpoint

```bash
K1=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe -y)
K2=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe -y)

go run ./tools/qr-signcheckpoint "${ZK[@]}" \
  -chain-id "$CHAIN_ID" -sidechain-id "$SC" \
  -lc-sequence "$SEQ" -previous-hash "$PREV_HEX" \
  -signer-set-version 1 -data-pointer "$POINTER" \
  -key 0="$K1" -key 1="$K2" \
  > "$RUN/sign-flags.txt" || echo "STOP: signing failed"
unset K1 K2

SIGS=()
while IFS= read -r line; do
  [[ $line == --signatures* ]] && SIGS+=(--signatures "$(grep -o '{.*}' <<<"$line")")
done < "$RUN/sign-flags.txt"
ANCHOR=$(grep '^--zk-anchor' "$RUN/sign-flags.txt" | grep -o '{.*}')

[[ ${#SIGS[@]} -eq 4 && -n $ANCHOR ]] && echo "2 signatures and anchor ready" \
  || echo "STOP: sign-flags.txt is incomplete"
```

## 3. Submit the checkpoint

Run this block **once**.

```bash
RESP=$(lucidchaind tx checkpoint submit-checkpoint \
  "$SC" "$SEQ" "$STATE_B64" "$PREV_B64" 1 "$POINTER" 1 \
  "${SIGS[@]}" --zk-anchor "$ANCHOR" \
  --from "$FROM" --chain-id "$CHAIN_ID" \
  --gas auto --gas-adjustment 1.5 --gas-prices 0.025uxlcd -y -o json)

jq '{code, raw_log, txhash}' <<<"$RESP"
TX=$(jq -r .txhash <<<"$RESP")
```

A `code` of 0 here only means the node accepted the transaction. Step 4 confirms the result.

## 4. Verify the checkpoint

Check that the transaction succeeded in a block. If it is not found yet, wait a few seconds and run this again.

```bash
sleep 6
lucidchaind query tx "$TX" -o json | jq '{height, code, raw_log, gas_used}'
```

Expected: `code` is 0. Then compare the stored checkpoint with what you signed.

```bash
ROOT_B64=$(xxd -r -p <<<"$RECORDS_ROOT" | base64)

lucidchaind query checkpoint latest-checkpoint "$SC" -o json | jq -e \
  --arg seq "$SEQ" --arg state "$STATE_B64" --arg root "$ROOT_B64" --arg ptr "$POINTER" '
  .checkpoint
  | (.lc_sequence == $seq)
    and (.state_root == $state)
    and (.zk_anchor.records_root == $root)
    and (.zk_anchor.scheme == "ZK_HASH_SCHEME_POSEIDON2_BABYBEAR")
    and (.record_count == "1")
    and (.data_pointer == $ptr)
    and (.signer_bitmap == "Aw==")' \
  && echo "VERIFIED: checkpoint $SEQ matches" \
  || echo "STOP: stored checkpoint differs or was not found"
```

`Aw==` means signer indexes 0 and 1 signed.

 
## 5. Fetch the binding
 
Continue in the same shell. The `av-zone` verifier must be active on chain. The binding ties the proof to this checkpoint. It is added to a copy of the trip file, so the original stays unchanged.
 
```bash
CLAIM=av-zone
PROOF_SYSTEM=plonky3-babybear-v1
OUT_DIR=$RUN/proof
 
BINDING=$(lucidchaind query proofs binding --sidechain-id "$SC" \
  --checkpoint-sequence "$SEQ" --claim-id "$CLAIM" -o json \
  | jq -r .binding | base64 -d | xxd -p -c 256)
 
if [[ ${#BINDING} -eq 64 ]]; then
  mkdir -p "$OUT_DIR"
  (umask 077; { grep -v '^binding_hex' "$SPEC"; echo; echo "binding_hex $BINDING"; } > "$OUT_DIR/spec.txt")
  echo "binding=$BINDING"
else
  echo "STOP: unexpected binding"
fi
```
 
## 6. Generate the proof
 
Never add `--insecure-test-entropy-hex`.
 
```bash
rm -f "$OUT_DIR/proof.bin" "$OUT_DIR/pub.bin"
$PROVER "$OUT_DIR/spec.txt" "$OUT_DIR" && ls -l "$OUT_DIR" || echo "STOP: proving failed"
```
 
## 7. Submit the proof
 
Run this block **once**.
 
```bash
RESP=$(lucidchaind tx proofs submit-proof \
  --sidechain-id "$SC" --checkpoint-sequence "$SEQ" \
  --claim-id "$CLAIM" --proof-system-id "$PROOF_SYSTEM" \
  --proof "$OUT_DIR/proof.bin" --public-inputs "$OUT_DIR/pub.bin" \
  --from "$FROM" --chain-id "$CHAIN_ID" \
  --gas auto --gas-adjustment 1.5 --gas-prices 0.025uxlcd -y -o json)
 
jq '{code, raw_log, txhash}' <<<"$RESP"
PROOF_TX=$(jq -r .txhash <<<"$RESP")
```
 
## 8. Verify the proof
 
If the transaction is not found yet, wait a few seconds and run this again.
 
```bash
sleep 6
lucidchaind query tx "$PROOF_TX" -o json | jq '{height, code, raw_log, gas_used}'
 
lucidchaind query proofs proofs-for-checkpoint \
  --sidechain-id "$SC" --checkpoint-sequence "$SEQ" -o json | jq
```
 
Expected: `code` is 0, and the list shows an `av-zone` proof for this checkpoint.
 


## 3. Governance: register and activate an attestor

Gov messages are **ordered** txs, so normal online signing works. The sequence issue in section 4 applies only to unordered txs.

```bash
lucidchaind keys add attestor-operator --key-type ml_dsa_65
lucidchaind keys add attestorkey1 --key-type ml_dsa_65
lucidchaind keys add attestorkey2 --key-type ml_dsa_65
# fund the wallet
lucidchaind tx bank send validator "$(lucidchaind keys show attestor-operator -a)" 5000000${DENOM} \
  --chain-id $CHAIN --gas auto --gas-adjustment 1.5 --yes
sleep 7
# the kyc-v1 schema must exist (guide: "Add attestors schema" in genesis)
lucidchaind tx attestor register-attestor \
  --id kyc-attestor-01 --name "KYC Attestor 01" --authorized-schema-ids kyc-v1 \
  --signer-keys "$(lucidchaind keys show attestorkey1 --pubkey)" \
  --signature-threshold 1 --bond-amount 1000000 \
  --credential-uri https://example.org/attestor.json \
  --from attestor-operator --chain-id $CHAIN --gas auto --gas-adjustment 1.5 --yes
sleep 7
lucidchaind q attestor attestor kyc-attestor-01     # expect ATTESTOR_STATUS_PENDING, signer key type mldsa65
```

Activation is governance-only:

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/activate-attestor.json
{
  "messages": [{"@type": "/lucidchain.attestor.v1.MsgActivateAttestor",
    "authority": "$GOV_ADDRESS", "id": "kyc-attestor-01"}],
  "metadata": "ipfs://test",
  "deposit": "10000000${DENOM}",
  "title": "Activate kyc-attestor-01",
  "summary": "Activate kyc-attestor-01"
}
EOF

lucidchaind tx gov submit-proposal $WORK/json/activate-attestor.json --from validator \
  --chain-id $CHAIN --gas auto --gas-adjustment 1.5 --yes -o json | tee "$WORK/out/submit.json"
```

`code: 0` only means the tx passed the mempool check. After it is included, read the proposal ID from the events rather than taking the last list entry:

```bash
sleep 7
PID=$(lucidchaind q tx "$(jq -r .txhash "$WORK/out/submit.json")" -o json \
  | jq -r '.events[] | select(.type=="submit_proposal") | .attributes[] | select(.key=="proposal_id") | .value')
echo "proposal id: $PID"
# fallback: highest ID, not last position
# lucidchaind q gov proposals -o json | jq '.proposals | max_by(.id|tonumber) | {id, status}'

lucidchaind tx gov vote "$PID" yes --from validator --chain-id $CHAIN --gas auto --gas-adjustment 1.5 --yes
echo Waiting for voting period to end
sleep 65    # needs the 60s dev voting period from the guide; the default is 48 hours
lucidchaind q gov proposal "$PID" -o json | jq '.proposal | {id, status, failed_reason}'
lucidchaind q attestor attestor kyc-attestor-01 | grep status      # expect ATTESTOR_STATUS_ACTIVE
```

A proposal can pass the vote and still fail on execution (for example `"kyc-v1": attestation schema already exists`). Always read `status` and `failed_reason`.


## How to submit an attestation

### 1. Register the attestor, with the validator key as its signer

```bash
lucidchaind tx attestor register-attestor \
  --id acme --name Acme --authorized-schema-ids kyc-v1 \
  --signer-keys "$(lucidchaind keys show attestorkey2 --pubkey)" \
  --signature-threshold 1 --bond-amount 1000000 \
  --credential-uri https://example.org/acme.json \
  --from attestor-operator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 6 #wait for block creation

lucidchaind query attestor attestor acme   # status should be ATTESTOR_STATUS_PENDING
```


### 2. Activate the attestor (governance)

Same proposal format as step 1, with this message:

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/approve-attestor.json
{
  "messages": [{"@type": "/lucidchain.attestor.v1.MsgActivateAttestor",
    "authority": "$GOV_ADDRESS", "id": "acme"}
    ],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Approve Attestor",
  "summary": "Proposal to approve attestor"
}
EOF
lucidchaind tx gov submit-proposal $WORK/json/approve-attestor.json --from validator \
    --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 7
lucidchaind query gov proposals -o json | jq '.proposals[-1] | {id, status}'
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --gas-prices 0uxlcd --yes  # proposal ID should be 2 if this is your first proposal
# give it a couple minutes then check
echo Waiting for voting period to end
sleep 65
lucidchaind query attestor attestor acme   # status should be ATTESTOR_STATUS_ACTIVE
```

if it doesn't activate make sure your proposal-id is correct. You can list the proposals using

```bash
lucidchaind query gov proposals
```

### 3. Submit the attestation

The script is `tools/signbytes/submit-attestation-pq.sh`. It reads `claim.json` and writes `sigs.json` in `~/tmp_workarea/json`.

First, create a claim:

```bash
printf '%s' '{"revenue":"1250000","period":"2026-09"}' > $WORK/json/claim.json

# run the shell script. shell script can be found under tools/signbytes
chmod +x tools/signbytes/submit-attestation-pq.sh
# dry run
NO_SUBMIT=1 tools/signbytes/submit-attestation-pq.sh

# actual run
tools/signbytes/submit-attestation-pq.sh
```


# Key rotation for Attestor

How to rotate an attestor’s signers?

Rotate acme from attestorkey2 to a new 2-of-2 set (attestorkey3, attestorkey4)

## Build the rotation signing tool

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
mkdir -p tools/qr-signrotation
go build -o /dev/null ./tools/qr-signrotation
```

## Create the new signer keys and sign

```bash
lucidchaind keys add attestorkey3 --key-type ml_dsa_65
lucidchaind keys add attestorkey4 --key-type ml_dsa_65

lucidchaind query attestor attestor acme -o json | jq   # key order, signer_set_version, threshold
HEIGHT=$(lucidchaind status | jq -r .sync_info.latest_block_height)
K=$(lucidchaind keys export attestorkey2 --unarmored-hex --unsafe -y)

go run ./tools/qr-signrotation \
  -chain-id my-testnet-1 \
  -attestor-id acme \
  -current-version 1 \
  -not-after-height $((HEIGHT + 500)) \
  -new-threshold 1 \
  -new-key "$(lucidchaind keys show attestorkey3 --pubkey)" \
  -new-key "$(lucidchaind keys show attestorkey4 --pubkey)" \
  -key 0="$K" \
  > $WORK/out/attestor-rotation-flags.txt

echo "exit=$?"
unset K
cat $WORK/out/attestor-rotation-flags.txt
```

Do the run

```bash
F=$WORK/out/attestor-rotation-flags.txt

ROT_ARGS=(--id acme
  --signer-keys "$(lucidchaind keys show attestorkey3 --pubkey)"
  --signer-keys "$(lucidchaind keys show attestorkey4 --pubkey)"
  --signature-threshold 1
  --not-after-height "$(awk '/^--not-after-height/{print $2}' "$F")")

while IFS= read -r line; do
  [[ $line == --current-set-signatures* ]] &&
    ROT_ARGS+=(--current-set-signatures "$(grep -o '{.*}' <<<"$line")")
done < "$F"

# the current height must not be past the limit you signed
echo "now=$(lucidchaind status | jq -r .sync_info.latest_block_height) limit=$(awk '/^--not-after-height/{print $2}' "$F")"

lucidchaind tx attestor update-attestor-signers "${ROT_ARGS[@]}" \
  --from attestor-operator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
```

You should see signer_set_version: "2", signature_threshold: 2 and a non-empty last_rotation_approver_bitmap.

To confirm the new keys and the emitted event, run:

```bash
sleep 6
lucidchaind query attestor attestor acme -o json | jq '.attestor | {
  signer_set_version,
  signature_threshold,
  keys: [.signer_keys[] | {type, value}]
}'

for i in 0 1; do
  chain=$(lucidchaind query attestor attestor acme -o json | jq -r ".attestor.signer_keys[$i].value")
  k3=$(lucidchaind keys show attestorkey3 --pubkey | jq -r '.key')
  k4=$(lucidchaind keys show attestorkey4 --pubkey | jq -r '.key')
  [ "$chain" = "$k3" ] && echo "signer $i = attestorkey3"
  [ "$chain" = "$k4" ] && echo "signer $i = attestorkey4"
done
```

## Check the current state

```bash
lucidchaind query attestor attestor acme | grep -E "status|signer_set_version|signature_threshold"
```


## How to dispute an attestation

### Create a challenger

```bash
lucidchaind keys add challenger --key-type ml_dsa_65
lucidchaind keys show challenger -a      # the address

# IMPORTANT: fund the wallet
lucidchaind tx bank send validator $(lucidchaind keys show challenger -a) 5000000uxlcd \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 6 # wait for block creation
# pull the attestation id for the next command
export ATTESTATION_ID=$(lucidchaind query attestor checkpoint-attestations hospitality-platform-01 1 -o json | jq -r '.attestations[0].id')

# raise a dispute
lucidchaind tx attestor raise-dispute \
  $ATTESTATION_ID \
  ipfs://test-evidence 100000 \
  --from challenger --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
```

### Resolve the dispute

Create the proposal file with the JSON below. The `dispute_id` comes from the raise-dispute transaction.

```bash
# pull the attestation id for the next command
export ATTESTATION_ID=$(lucidchaind query attestor checkpoint-attestations hospitality-platform-01 1 -o json | jq -r '.attestations[0].id')
export DISPUTE_ID=$(lucidchaind query txs --query "dispute_raised.attestation_id='$ATTESTATION_ID'" -o json \
  | jq -r '.txs[0].events[] | select(.type=="dispute_raised") | .attributes[] | select(.key=="dispute_id") | .value')

export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/resolution-proposal.json
{
  "messages": [{
    "@type": "/lucidchain.attestor.v1.MsgResolveDispute",
    "authority": "$GOV_ADDRESS",
    "dispute_id": "$DISPUTE_ID",
    "upheld": true,
    "rationale_uri": "ipfs://test-rationale"
  }],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Resolve dispute",
  "summary": "Resolve the test dispute"
}
EOF
```

```bash
lucidchaind tx gov submit-proposal $WORK/json/resolution-proposal.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind query gov proposal "$PID" -o json | jq '.proposal | {id, status, voting_end_time}'
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

echo Waiting for voting period to finish
sleep 65

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind query gov proposal "$PID" -o json | jq '.proposal | {status, failed_reason, voting_end_time}'
```



## How to suspend an attestor

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/suspend-attestor-proposal.json
{
  "messages": [{
    "@type": "/lucidchain.attestor.v1.MsgSuspendAttestor",
    "authority": "$GOV_ADDRESS",
    "id": "kyc-attestor-01",
    "reason": "dispute 19b6c8e1..."
  }],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Suspend kyc-attestor-01",
  "summary": "Suspend kyc-attestor-01"
}
EOF

lucidchaind tx gov submit-proposal $WORK/json/suspend-attestor-proposal.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind query gov proposal "$PID" -o json | jq '.proposal | {id, status, voting_end_time}'
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

echo Waiting for voting period to finish
sleep 65

lucidchaind query attestor attestor kyc-attestor-01 | grep status
```

## How to reinstate a suspended attestor

Only a SUSPENDED attestor can be reinstated. It becomes ACTIVE again.

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/reinstate-attestor-proposal.json
{
  "messages": [{
    "@type": "/lucidchain.attestor.v1.MsgReinstateAttestor",
    "authority": "$GOV_ADDRESS",
    "id": "kyc-attestor-01"
  }],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Reinstate kyc-attestor-01",
  "summary": "Reinstate kyc-attestor-01"
}
EOF

lucidchaind tx gov submit-proposal $WORK/json/reinstate-attestor-proposal.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

echo Waiting for voting period to end
sleep 65

lucidchaind query attestor attestor kyc-attestor-01 | grep status
```






### Key rotation for sidechain

Create the new keys and check the current state

```bash
for n in 4 5 6; do lucidchaind keys add sidechainkey$n --algo ml_dsa_65; done

lucidchaind query sidechain sidechain hospitality-platform-01   # note signer_set_version and threshold
HEIGHT=$(lucidchaind status | jq -r .sync_info.latest_block_height)
echo "$HEIGHT"
```

Sign the rotation

```bash
K1=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe -y)
K2=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe -y)

OUT=$(go run ./tools/qr-signrotation \
  -chain-id my-testnet-1 \
  -sidechain-id hospitality-platform-01 \
  -current-version 1 \
  -not-after-height $((HEIGHT + 500)) \
  -new-threshold 2 \
  -new-key "$(lucidchaind keys show sidechainkey4 --pubkey)" \
  -new-key "$(lucidchaind keys show sidechainkey5 --pubkey)" \
  -new-key "$(lucidchaind keys show sidechainkey6 --pubkey)" \
  -key 0="$K1" \
  -key 1="$K2" \
  > $WORK/out/sidechain-rotation-flags.txt)


echo "exit=$?"
unset K1 K2
```

Do the rotation

```bash
F=$WORK/out/sidechain-rotation-flags.txt

SC_ROT_SIG0=$(grep -o '{"signature":"[^"]*","signer_index":0}' "$F")
SC_ROT_SIG1=$(grep -o '{"signature":"[^"]*","signer_index":1}' "$F")
LIMIT=$(awk '/^--not-after-height/{print $2}' "$F")   # the exact height you signed

if [[ -n $SC_ROT_SIG0 && -n $SC_ROT_SIG1 && -n $LIMIT ]]; then
  SC_ROT_ARGS=(
    --signer-keys "$(lucidchaind keys show sidechainkey4 --pubkey)"
    --signer-keys "$(lucidchaind keys show sidechainkey5 --pubkey)"
    --signer-keys "$(lucidchaind keys show sidechainkey6 --pubkey)"
    --signature-threshold 2
    --not-after-height "$LIMIT"
    --current-set-signatures "$SC_ROT_SIG0"
    --current-set-signatures "$SC_ROT_SIG1"
  )
  echo "now=$(lucidchaind status | jq -r .sync_info.latest_block_height) limit=$LIMIT"
  # no --yes: it simulates first, then asks before sending
  lucidchaind tx sidechain update-signers hospitality-platform-01 "${SC_ROT_ARGS[@]}" \
    --from validator --chain-id my-testnet-1 \
    --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd
else
  echo "STOP: $F is missing signatures; sign again" >&2
fi
```

Validate

```bash
sleep 6 # wait for block creation

lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "signer_set_version|signature_threshold"
```


You should see signer_set_version: "2" and signature_threshold: 2


## How to suspend a sidechain

You will need to create a proposal file (`sidechain-suspension-proposal.json`).

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > $WORK/json/sidechain-suspension-proposal.json
{
  "messages": [
    {
      "@type": "/lucidchain.sidechain.v1.MsgSuspendSidechain",
      "authority": "$GOV_ADDRESS",
      "id": "hospitality-platform-01"
    }
  ],
  "metadata": "",
  "deposit": "10000000uxlcd",
  "title": "Suspend hospitality-platform-01",
  "summary": "Temporarily halt checkpoint submission for this sidechain."
}
EOF
send() {
  local res hash
  res=$(lucidchaind tx "$@" --from validator --chain-id my-testnet-1 \
    --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes -o json) || return 1
  [[ $(jq -r .code <<<"$res") == 0 ]] || { jq -r .raw_log <<<"$res" >&2; return 1; }
  hash=$(jq -r .txhash <<<"$res"); sleep 7
  res=$(lucidchaind query tx "$hash" -o json) || return 1
  [[ $(jq -r .code <<<"$res") == 0 ]] || { jq -r .raw_log <<<"$res" >&2; return 1; }
  echo "$res"
}

RES=$(send gov submit-proposal $WORK/json/sidechain-suspension-proposal.json) &&
PID=$(jq -r '.events[] | select(.type=="submit_proposal") | .attributes[] | select(.key=="proposal_id") | .value' <<<"$RES" | head -1) &&
echo "proposal $PID" &&
send gov vote "$PID" yes >/dev/null &&
echo "vote recorded, waiting" &&
sleep 65 &&
lucidchaind query gov proposal "$PID" -o json | jq '.proposal | {status, final_tally_result, failed_reason}' &&
lucidchaind query sidechain sidechain hospitality-platform-01 | grep status

```


## How to slash a sidechain

You will need to create a proposal file (`sidechain-slash-proposal.json`).

Set the values and record the current state

```bash
export SC=hospitality-platform-01
SLASH_FRACTION=0.100000000000000000                  # 10%
REASON="TEST: conflicting checkpoints signed"        # recorded with the proposal; use the real reason
PROPOSAL=$WORK/json/sidechain-slash-proposal.json
BEFORE=$(lucidchaind query sidechain sidechain "$SC")
grep -E "status|tier|amount|bond" <<<"$BEFORE"
```

Create the proposal file

```bash
GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')

cat > "$PROPOSAL" <<EOF2
{
  "messages": [
    {
      "@type": "/lucidchain.sidechain.v1.MsgSlashSidechain",
      "authority": "$GOV_ADDRESS",
      "id": "$SC",
      "slash_fraction": "$SLASH_FRACTION",
      "reason": "$REASON"
    }
  ],
  "metadata": "",
  "deposit": "10000000uxlcd",
  "title": "Slash $SC",
  "summary": "Burn part of the bond of $SC. Reason: $REASON"
}
EOF2

[[ $GOV_ADDRESS == cosmos1* ]] && jq . "$PROPOSAL" || echo "STOP: check GOV_ADDRESS and the file"
```

Submit and vote

```bash
send() {   # broadcast, wait, fail unless the tx succeeded; prints the result JSON
  local res hash
  res=$(lucidchaind tx "$@" --from validator --chain-id my-testnet-1 \
    --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes -o json) || return 1
  [[ $(jq -r .code <<<"$res") == 0 ]] || { jq -r .raw_log <<<"$res" >&2; return 1; }
  hash=$(jq -r .txhash <<<"$res"); sleep 7
  res=$(lucidchaind query tx "$hash" -o json) || return 1
  [[ $(jq -r .code <<<"$res") == 0 ]] || { jq -r .raw_log <<<"$res" >&2; return 1; }
  echo "$res"
}

unset PID
RES=$(send gov submit-proposal "$PROPOSAL") &&
PID=$(jq -r '.events[] | select(.type=="submit_proposal") | .attributes[] | select(.key=="proposal_id") | .value' <<<"$RES" | head -1) &&
echo "proposal $PID" &&
send gov vote "$PID" yes >/dev/null &&
echo "vote recorded" || echo "STOP: submit or vote failed"
```

Verify

```bash
sleep 65   # longer than the 1 minute voting period

lucidchaind query gov proposal "$PID" -o json | jq '.proposal | {status, final_tally_result, failed_reason}'

AFTER=$(lucidchaind query sidechain sidechain "$SC")
diff <(echo "$BEFORE") <(echo "$AFTER") || true
```

```text
You should see
<     amount: "10000000"
---
>     amount: "9000000"
31c31,33
<   status: SIDECHAIN_STATUS_SUSPENDED
---
>   slash_reason: 'TEST: conflicting checkpoints signed'
>   slashed_at: "2026-12-10T11:28:35.018958492Z"
>   status: SIDECHAIN_STATUS_SLASHED
```

## How to exit a sidechain

No proposals or voting is needed for this. There is a cooling-off period of 14 days, and the bond returns to the sidechain owner.

```bash
lucidchaind tx sidechain exit hospitality-platform-01 --from validator --chain-id my-testnet-1 --gas 600000 --yes
sleep 7
lucidchaind query sidechain sidechain hospitality-platform-01
```



# Using shielded wallets

Building the env 

```bash
cat << 'EOF' > ~/tmp_workarea/shield_env.sh
# shield_env.sh: variables and helpers for the x/shield test runbook.
# Usage: source ~/tmp_workarea/shield_env.sh   (first line of every runbook step)

# ---- paths and settings ----
source ~/tmp_workarea/env.sh   # WORK, REPO, DENOM
SW=$WORK/bin/shieldwallet
PROVER=$WORK/bin/av-shield-prover
SEED=~/.shieldwallet/seed.hex
KEY=shieldtest
ASSET_ID=1
GAS=10000000
TXFEE=250000uxlcd      # must be >= GAS x minimum-gas-prices

# ---- helpers ----

# usage: shield_vars; refreshes the values that change between deposits (CHAIN, SUB, ANCHOR)
shield_vars() {
  CHAIN=$(lucidchaind status | jq -r '.node_info.network')
  SUB=$(lucidchaind keys show $KEY -a)
  ANCHOR=$(lucidchaind q shield tree-state -o json | jq -r '.tree.root')
  echo "chain=$CHAIN submitter=$SUB"
}

# usage: shield_height; the node must keep producing blocks
shield_height() { lucidchaind status | jq -r '.sync_info.latest_block_height'; }

# usage: shield_bcast <signed.json>; broadcasts, waits a block, prints both results
shield_bcast() {
  local out h
  out=$(lucidchaind tx broadcast "$1" -o json)
  echo "$out" | jq -r '"check_tx code=\(.code) \(.raw_log)"'
  h=$(echo "$out" | jq -r '.txhash')
  [ -n "$h" ] && [ "$h" != "null" ] || { echo "no txhash returned"; return 1; }
  echo "txhash $h"; sleep 7        # adjust to your block time
  shield_check "$h"
}

# usage: shield_check <txhash>; needs no local tx files, everything comes from the chain
shield_check() {
  local h=$1 f nf n chain
  [ -n "$h" ] || { echo "usage: shield_check <txhash>"; return 1; }
  f=$WORK/out/tx_$h.json
  lucidchaind q tx "$h" -o json > "$f" 2>/dev/null || { echo "tx $h not found yet (not in a block?)"; return 1; }
  cp "$f" $WORK/out/last_tx.json
  jq -r '"deliver_tx code=\(.code) gas_used=\(.gas_used)/\(.gas_wanted)\n\(.raw_log)"' "$f"
  [ "$(jq -r '.code' "$f")" = "0" ] || { echo "tx failed: no events to read"; return 0; }
  chain=$(lucidchaind status | jq -r '.node_info.network')
  $SW scan --seed-file $SEED --chain-id "$chain" --denom $DENOM --asset-id $ASSET_ID --tx-json "$f"
  for n in nullifier_0 nullifier_1; do
    nf=$(jq -r --arg k "$n" '[.events[] | select(.type=="shield_transfer") | .attributes[] | select(.key==$k) | .value][0] // empty' "$f")
    if [ -n "$nf" ]; then echo "$n=$nf"; lucidchaind q shield nullifier --nullifier "$nf"
    else echo "$n: not in this tx's events"; fi
  done
  echo "tree next: $(lucidchaind q shield tree-state -o json | jq -r '.tree.next')"
  lucidchaind q shield pool --denom $DENOM
  lucidchaind q bank balances $(lucidchaind keys show $KEY -a) -o json | jq -c '.balances'
}
EOF

bash -n ~/tmp_workarea/shield_env.sh && echo "syntax ok"
source ~/tmp_workarea/shield_env.sh && type shield_check | head -1
```
### One-time setup

Build the seed

```bash
cd ~/go/src/github.com/lucidpay/lucidchain

source ~/tmp_workarea/env.sh
go build -o "$WORK/bin/shieldwallet" ./tools/shieldwallet
cp rust_reference/target/release/av-shield-prover "$WORK/bin/av-shield-prover"
ls -l "$WORK/bin/"


# seed: keep the 0700 directory; skip keygen if the seed exists
mkdir -p -m 700 ~/.shieldwallet
[ -f ~/.shieldwallet/seed.hex ] || "$WORK/bin/shieldwallet" keygen --seed-file ~/.shieldwallet/seed.hex
```

Create a testshield key and fund it

```bash
lucidchaind keys add shieldtest --key-type ml_dsa_65

source ~/tmp_workarea/shield_env.sh
shield_vars
lucidchaind tx bank send validator $SUB 60000000uxlcd \
  --chain-id "$CHAIN" --gas auto --gas-adjustment 1.5 --yes
sleep 7
lucidchaind q bank balances $SUB -o json | jq -c '.balances'      # expect 60000000uxlcd
lucidchaind q auth account $SUB -o json | jq -r '.account.value.address // .account.address'   # account now exists

```


### Step 0: Preflight (run first, every time)

```bash
source ~/tmp_workarea/shield_env.sh
for f in "$SW" "$PROVER" "$SEED"; do [ -e "$f" ] && echo "ok   $f" || echo "MISSING $f"; done
echo "height: $(shield_height)"                       # must be a number that rises
lucidchaind q shield params | head -8                  # module is up, asset registered
lucidchaind q bank balances $(lucidchaind keys show $KEY -a) -o json | jq -c '.balances'   # need >= 5.5M uxlcd
```

### Step 1: Deposit (shield 5,000,000)

```bash
source ~/tmp_workarea/shield_env.sh
shield_vars                                            # sets CHAIN, SUB, ANCHOR
STAMP=$(date +%Y%m%d_%H%M%S)
DEP=$WORK/json/deposit_$STAMP.json                     # one file per deposit, never overwritten

$SW deposit --seed-file $SEED \
  --chain-id "$CHAIN" --denom $DENOM --asset-id $ASSET_ID \
  --submitter "$SUB" --amount 5000000 --shield-fee 10 \
  --anchor "$ANCHOR" --tx-fee $TXFEE --gas $GAS \
  --prover $PROVER --out $DEP --note-out $WORK/out/note_$STAMP.json

lucidchaind tx sign $DEP --from $KEY --chain-id "$CHAIN" --output-document $WORK/json/signed_$STAMP.json
BCAST_OUT=$(shield_bcast $WORK/json/signed_$STAMP.json 2>&1)
echo "$BCAST_OUT"
TXHASH=$(awk '$1 == "txhash" {print $2}' <<< "$BCAST_OUT")

if [ -n "$TXHASH" ]; then
  echo "$TXHASH" > $WORK/out/last_deposit_txhash
else
  echo "WARNING: no txhash found, last_deposit_txhash not updated" >&2
fi
```



### Step 2: Re-check any transaction by hash

```bash
source ~/tmp_workarea/shield_env.sh
shield_check "$(cat $WORK/out/last_deposit_txhash)"   # last deposit from Step 1
# for any other transaction: shield_check <txhash>
```

### Step 3: Test, replay (double spend)

It reuses the last deposit's message, so its nullifiers are already spent.

```bash
source ~/tmp_workarea/shield_env.sh
if [ ! -s "$(cat $WORK/json/last_deposit_path 2>/dev/null)" ]; then
  echo "No previous deposit recorded: run Step 1 first"
else
  CHAIN=$(lucidchaind status | jq -r '.node_info.network')
  TREE0=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')
  lucidchaind tx sign "$(cat $WORK/json/last_deposit_path)" --from $KEY --chain-id "$CHAIN" \
    --output-document $WORK/json/replay.json
  shield_bcast $WORK/json/replay.json
  echo "tree next: before=$TREE0 after=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')"
fi
```
Expect deliver_tx code=1104, "nullifier already spent"

### Step 4: Fresh unsent deposit (needed by tests 5 and 6)

Never broadcast this file as it is. Steps 5 and 6 tamper with copies of it, so the nullifiers stay fresh and the verifier does the work.

```bash
source ~/tmp_workarea/shield_env.sh
shield_vars
rm -f $WORK/json/tx2.json

$SW deposit --seed-file $SEED --chain-id "$CHAIN" --denom $DENOM --asset-id $ASSET_ID \
  --submitter "$SUB" --amount 5000000 --shield-fee 10 --anchor "$ANCHOR" \
  --tx-fee $TXFEE --gas $GAS --prover $PROVER \
  --out $WORK/json/tx2.json --note-out $WORK/out/note2.json

if [ -s $WORK/json/tx2.json ]; then
  echo "built tx2.json ($(stat -c %s $WORK/json/tx2.json) bytes); height $(shield_height)"
else
  echo "FAILED: tx2.json was not created, see the error above"
fi
```

Expect a size of about 490 KB.

### Step 5: Test, one flipped ciphertext character

```bash
source ~/tmp_workarea/shield_env.sh
if [ ! -s $WORK/json/tx2.json ]; then
  echo "tx2.json is missing: run Step 4 first"
else
  CHAIN=$(lucidchaind status | jq -r '.node_info.network')
  TREE0=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')

  jq '.body.messages[0].ciphertexts[1] |= (.[0:100] + (if .[100:101]=="A" then "B" else "A" end) + .[101:])' \
    $WORK/json/tx2.json > $WORK/json/tx2_bad.json
  if lucidchaind tx sign $WORK/json/tx2_bad.json --from $KEY --chain-id "$CHAIN" \
       --output-document $WORK/json/bad.json && [ -s $WORK/json/bad.json ]; then
    shield_bcast $WORK/json/bad.json
    echo "height: $(shield_height)"; sleep 6; echo "height: $(shield_height)"      # must rise
    echo "tree next: before=$TREE0 after=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')"
  else
    echo "FAILED to sign tx2_bad.json: nothing was sent"
  fi
fi
```
Expect deliver_tx code 1105 with "shield proof is invalid: shield proof rejected"

### Step 6: Test, garbage proof (the node-halt check)

```bash
source ~/tmp_workarea/shield_env.sh
if [ ! -s $WORK/json/tx2.json ]; then
  echo "tx2.json is missing: run Step 4 first"
else
  CHAIN=$(lucidchaind status | jq -r '.node_info.network')
  TREE0=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')

  # the proof goes through a file (--rawfile), never an argument: 533 KB exceeds the OS argument limit
  head -c 400000 /dev/urandom | base64 -w0 > $WORK/json/badproof.b64
  jq --rawfile p $WORK/json/badproof.b64 '.body.messages[0].proof = $p' \
    $WORK/json/tx2.json > $WORK/json/tx2_garbage.json
  echo "garbage tx: $(stat -c %s $WORK/json/tx2_garbage.json) bytes"           # about 540000; 0 means jq failed

  if [ -s $WORK/json/tx2_garbage.json ] && lucidchaind tx sign $WORK/json/tx2_garbage.json \
       --from $KEY --chain-id "$CHAIN" --output-document $WORK/json/garbage.json \
       && [ -s $WORK/json/garbage.json ]; then
    shield_bcast $WORK/json/garbage.json
    echo "height: $(shield_height)"; sleep 6; echo "height: $(shield_height)"      # must rise
    echo "tree next: before=$TREE0 after=$(lucidchaind q shield tree-state -o json | jq -r '.tree.next')"
  else
    echo "FAILED to build or sign the garbage tx: nothing was sent"
  fi
fi
```
Expect deliver_tx with code 1105, and the message should say "malformed" instead of "invalid"

### Step 7: Final consistency check (run after any sequence of the above)

```bash
source ~/tmp_workarea/shield_env.sh
lucidchaind q shield pool --denom $DENOM                # pool == escrow, always
lucidchaind q shield tree-state -o json | jq -r '.tree.next'        # even number; +2 per successful deposit
lucidchaind q bank balances $(lucidchaind keys show $KEY -a) -o json | jq -c '.balances'
```

### Step 8: Cleanup (optional)

```bash
rm -f $WORK/json/{tx2,tx2_bad,tx2_garbage,bad,garbage,replay}.json
```

# x402


### How to use the x402 faciliatator

Run the facilitator

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
source ~/tmp_workarea/env.sh
(umask 077; openssl rand -hex 32 > "$WORK/secrets/x402_upload_secret")
export X402_UPLOAD_SECRET=$(cat "$WORK/secrets/x402_upload_secret")
ss -ltnp 'sport = :8402'    # should show no process
X402_FACILITATOR_TOKEN=devtoken go run ./cmd/x402facilitator \
  -config cmd/x402facilitator/x402-facilitator.json -bech32-prefix cosmos -store "sqlite:$WORK/db/x402.db"
```

Open a new terminal. 


create two keys

```bash
lucidchaind keys add payer --key-type ml_dsa_65
lucidchaind keys add payee --key-type ml_dsa_65     # a plain account, not a module account
```



Fund the wallet

```bash
# fund the wallet
lucidchaind tx bank send validator $(lucidchaind keys show payer -a) 10000000uxlcd \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes    
sleep 7
lucidchaind q bank balances "$(lucidchaind keys show payer -a)"
```


Execute a transaction

*Unordered txs: tx sign run online stamps the account's current sequence, which the chain rejects (ADR 070). Sign with --offline --account-number <n> --sequence 0 instead, and don't pass --unordered to tx sign; the unsigned file already carries it.*

```bash
source ~/tmp_workarea/env.sh
# execute the script
export X402_FACILITATOR_TOKEN=devtoken
chmod +x ./tools/x402/x402-e2e-pq.sh
DENOM=uxlcd ./tools/x402/x402-e2e-pq.sh
```

Run the x402 resource

```bash
source ~/tmp_workarea/env.sh
cd $REPO
go test ./cmd/x402resource
export X402_UPLOAD_SECRET=$(cat "$WORK/secrets/x402_upload_secret")
X402_FACILITATOR_TOKEN=devtoken go run ./cmd/x402resource \
  -pay-to "$(lucidchaind keys show payee -a)" \
  -records "$WORK/db/x402-records"

```

Open a new terminal. 


```bash
source ~/tmp_workarea/env.sh
cd $REPO
bash tools/x402/x402-client-e2e.sh send
bash tools/x402/x402-client-e2e.sh unshield
```

Test negative cases

```bash
# execute the negative script
export X402_FACILITATOR_TOKEN=devtoken
chmod +x ./tools/x402/x402-negative-pq.sh
DENOM=uxlcd ./tools/x402/x402-negative-pq.sh
```


# Clean up

Stop the node, facilitator and resource server first. This deletes every temporary file, including the checkpoint salts and trips, which cannot be recreated. It does not touch `~/.lucidchain` (chain and keyring) or `~/.shieldwallet` (wallet seed).

```bash
find ~/tmp_workarea/runs ~/tmp_workarea/secrets -type f -exec shred -u {} +   # private salts and secret
rm -rf ~/tmp_workarea
unset TMPDIR WORK
history -c
```

Close any other terminals that sourced `env.sh`, because their `TMPDIR` no longer exists.