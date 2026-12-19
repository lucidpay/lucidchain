# Jump start your node in both classic and post quantum mode.

If you have already run the node in post quantum mode, you will need to reset all including the keys.

## Build the platform. 

You need latest Ingnite, go compiler and Rust compiler

```bash
cd $HOME/go/src/github.com/lucidpay/lucidchain/rust_reference
chmod +x ./scripts/build_wasm.sh
chmod +x ./scripts/build_wasm_shield.sh
PQ_VERIFY=1 ./scripts/build_wasm.sh
PQ_VERIFY=1 ./scripts/build_wasm_shield.sh
cd ..
ignite cosmos chain build
cd

```

### Quick build: no Rust or Ignite needed

If you only want to run a node, you can skip the commands above. The compiled post-quantum verifier (`x/proofs/verifiers/wasm/embed/pq_verifier.wasm`) is committed to the repository and embedded into the node at build time, and its hash matches the pinned value in `x/proofs/verifiers/pq_wire.go`. You only need the Go compiler:

```bash
cd $HOME/go/src/github.com/lucidpay/lucidchain
make install
lucidchaind version
```

This installs `lucidchaind` into `$HOME/go/bin`, so make sure that folder is in your `PATH`. It produces the same binary as `ignite cosmos chain build`.

You only need Rust (and `build_wasm.sh`) if you change the code under `rust_reference/`. A different Rust version can produce a different `.wasm` hash, and the script then rewrites `pqWasmPinnedImageHex`, so check `git diff` before committing. Ignite is only needed for tasks such as `make proto-gen`. The prebuilt Ignite binary needs a recent glibc (2.38 or newer) and will not run on older systems such as Ubuntu 20.04.

## Set up the work area

Start by building your work area in your home directory after getting the source code.

```bash
mkdir tmp_workarea
cd tmp_workarea
mkdir keys-geo-groth16-bn254
mkdir keys-geo-plonk-bn254
mkdir json
mkdir out

# build the bins for both Groth16 and PLONK
cd ~/go/src/github.com/lucidpay/lucidchain
go run ./cmd/zkgeo setup -scheme plonk -capacity 8 -records-depth 5 -area-depth 4 -out ~/tmp_workarea/keys-geo-plonk-bn254
go run ./cmd/zkgeo setup -scheme groth16 -capacity 8 -records-depth 5 -area-depth 4 -out ~/tmp_workarea/keys-geo-groth16-bn254
cd
```

## Initialize the blockchain

```bash
lucidchaind init dev-test-node --chain-id my-testnet-1 # --consensus-key-algo ml_dsa_65 turns on quantum resistance

nano ~/.lucidchain/config/app.toml
```

### Modify app.toml with nano

```toml
minimum-gas-prices = "0uxlcd"
```

Press Ctrl+X, then Y, then Enter to save.

### Create the validator and genesis transaction

```bash
lucidchaind keys add validator

lucidchaind genesis add-genesis-account validator 1000000001000uxlcd

lucidchaind genesis gentx validator 1000000uxlcd --chain-id my-testnet-1

lucidchaind genesis collect-gentxs
```

## Set up the genesis

Enable secp256k1 in dev, for both sidechains and attestors. Do not do this for production, to keep the node quantum-resistant.

A fresh `lucidchaind init` also sets `auto_activate` to `false`, which leaves a new sidechain `PENDING` so every checkpoint is rejected. Set it to `true` for dev.

Make sure you are in your home directory.

```bash
G=~/.lucidchain/config/genesis.json
jq '.app_state.sidechain.params.allowed_pubkey_type_urls += ["/cosmos.crypto.secp256k1.PubKey"]
  | .app_state.attestor.params.allowed_pubkey_type_urls += ["/cosmos.crypto.secp256k1.PubKey"]
  | .app_state.sidechain.params.auto_activate = true' "$G" > /tmp/g.json && mv /tmp/g.json "$G"
```

### Set missed checkpoints policy
```bash

G=~/.lucidchain/config/genesis.json
jq '.app_state.sidechain.params.missed_checkpoint_policy_by_tier = []
  | .app_state.sidechain.params.missed_checkpoint_grace_seconds = "30"
  | .app_state.sidechain.params.max_block_gap_seconds = "600"' "$G" > /tmp/g.json && mv /tmp/g.json "$G"
unset G

```


### Add the verifiers

Add Groth16, PLONK, and BabyBear

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
chmod +x ./tools/gen-vk/add-verifier.sh
# ./tools/gen-vk/add-verifier.sh                       # defaults: ~/.lucidchain/config/genesis.json, ./vk.bin
./tools/gen-vk/add-verifier.sh ~/.lucidchain/config/genesis.json ~/tmp_workarea/keys-geo-plonk-bn254/vk.bin plonk-bn254 500000
./tools/gen-vk/add-verifier.sh ~/.lucidchain/config/genesis.json ~/tmp_workarea/keys-geo-groth16-bn254/vk.bin groth16-bn254 500000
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
jq '.app_state.gov.params.voting_period = "60s" | .app_state.gov.params.expedited_voting_period = "30s"' "$G" > /tmp/g.json && mv /tmp/g.json "$G"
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
]' "$G" > /tmp/g.json && mv /tmp/g.json "$G"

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

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
./tools/gen-vk/bind-av-zone-root.sh proposal ~/tmp_workarea/json/bind-av-zone.json
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/bind-av-zone.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 7
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
cd
```


## Check the node

Open a new terminal and run these commands one by one.

### Check that the verifiers are registered

```bash
lucidchaind query proofs verifiers
```

### Get the validator's address

```bash
lucidchaind keys show validator --address
```

### Check the validator's balance

```bash
lucidchaind query bank balances $(lucidchaind keys show validator --address)
```

### Get to know the chain

```bash
lucidchaind version
```

```bash
lucidchaind query upgrade module-versions
```

```bash
lucidchaind query auth module-account gov
```

```bash
lucidchaind query consensus comet block-latest
```

```bash
lucidchaind query bank total
```

```bash
lucidchaind query sidechain -h
```

```bash
lucidchaind tx sidechain -h
```

```bash
lucidchaind tx sidechain register-sidechain -h
```

## How to register a sidechain

### Create signer keys

```bash
lucidchaind keys add sidechainkey1

lucidchaind keys add sidechainkey2

lucidchaind keys add sidechainkey3
```

Write down the mnemonics so you can recover the keys in case they are deleted by mistake.

### Display the public keys

```bash
lucidchaind keys show sidechainkey1 --pubkey

lucidchaind keys show sidechainkey2 --pubkey

lucidchaind keys show sidechainkey3 --pubkey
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

You should see something similar to this:

```text
gas estimate: 121149
auth_info:
  fee:
    amount: []
    gas_limit: "121149"
    granter: ""
    payer: ""
  signer_infos: []
  tip: null
body:
  extension_options: []
  memo: ""
  messages:
  - '@type': /lucidchain.sidechain.v1.MsgRegisterSidechain
    bond:
      amount: "1000000"
      denom: uxlcd
    checkpoint_interval_seconds: "300"
    id: hospitality-platform-01
    metadata_uri: https://example.org/meta.json
    name: Hospitality Platform
    operator: cosmos18yem5p78w8efrx6dvc45dufjntvq0j6kng2ce0
    signature_threshold: 2
    signer_keys:
    - '@type': /cosmos.crypto.secp256k1.PubKey
      key: Aj3S0dAItEDqOpHm7lw2eU79vgigg29etjNMO0i+BgZF
    - '@type': /cosmos.crypto.secp256k1.PubKey
      key: AsxltdpDXisuwLfiuSC0S5MzJ/EN1ATdzULinSEZZKjM
    - '@type': /cosmos.crypto.secp256k1.PubKey
      key: Am9As0veC6DyLha69fjDFbeO7eUU78GQ7La0d474+T0Q
    tier: ASSURANCE_TIER_NOTARIZED
  non_critical_extension_options: []
  timeout_height: "0"
  timeout_timestamp: null
  unordered: false
signatures: []

confirm transaction before signing and broadcasting [y/N]: y

code: 0
codespace: ""
data: ""
events: []
gas_used: "0"
gas_wanted: "0"
height: "0"
info: ""
logs: []
raw_log: ""
timestamp: ""
tx: null
txhash: 3AA09EE67BCF0960D6F30FDEA10BE40365EE5C2B076FA427CB690ED2245320FA
```

Run:

```text
lucidchaind query tx <txhash> # will show information about the registration
```

```bash
lucidchaind query sidechain sidechains
```

You should see something similar to this:

```text
pagination:
  total: "1"
sidechains:
- activated_at: "2026-10-09T10:39:29.496697798Z"
  bond:
    amount: "1000000"
    denom: uxlcd
  checkpoint_interval_seconds: "300"
  id: hospitality-platform-01
  metadata_uri: https://example.org/meta.json
  name: Hospitality Platform
  operator: cosmos18yem5p78w8efrx6dvc45dufjntvq0j6kng2ce0
  registered_at: "2026-10-09T10:39:29.496697798Z"
  signature_threshold: 2
  signer_keys:
  - type: /cosmos.crypto.secp256k1.PubKey
    value: Aj3S0dAItEDqOpHm7lw2eU79vgigg29etjNMO0i+BgZF
  - type: /cosmos.crypto.secp256k1.PubKey
    value: AsxltdpDXisuwLfiuSC0S5MzJ/EN1ATdzULinSEZZKjM
  - type: /cosmos.crypto.secp256k1.PubKey
    value: Am9As0veC6DyLha69fjDFbeO7eUU78GQ7La0d474+T0Q
  signer_set_version: "1"
  status: SIDECHAIN_STATUS_ACTIVE
  tier: ASSURANCE_TIER_NOTARIZED
```

### Governance proposals (exempt sidechain, apply a custom policy, clear it):

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')

# exempt: strikes are recorded, nothing is burned and it is never suspended
cat << EOF > ~/tmp_workarea/json/sidechain-policy-exempt.json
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


lucidchaind tx gov submit-proposal ~/tmp_workarea/json/sidechain-policy-exempt.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

```

### Governance proposals (penalize sidechain)

```bash

export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/sidechain-policy-penalize.json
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
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/sidechain-policy-penalize.json --from validator --chain-id my-testnet-1 --yes
sleep 7
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --yes


```



## How to upgrade a sidechain

Upgrade to attested and deposit 4000000uxlcd on top of existing 1000000uxlcd  = 5000000uxlcd (required bond value)

```bash

lucidchaind tx sidechain upgrade-tier hospitality-platform-01 attested 4000000uxlcd \
  --from validator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes -o json | tee /tmp/upgrade.json
sleep 6
lucidchaind query tx $(jq -r .txhash /tmp/upgrade.json) | grep -E "^code|raw_log|sidechain_tier_upgraded|previous_tier|new_tier"
lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "tier|status|amount"

```

Upgrade to proven  and deposit 5000000uxlcd on top of exisitng 4000000uxlcd on top of existing 1000000uxlcd  = 10000000uxlcd (required bond value)

```bash
lucidchaind tx sidechain upgrade-tier hospitality-platform-01 proven 5000000uxlcd \
  --from validator --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes -o json | tee /tmp/upgrade.json
sleep 6
lucidchaind query tx $(jq -r .txhash /tmp/upgrade.json) | grep -E "^code|raw_log|sidechain_tier_upgraded|previous_tier|new_tier"
lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "tier|status|amount"
```


## How to work with checkpoints


> **Important:** These steps create a checkpoint with just a placeholder for the ZK anchor, which cannot be proved using ZKP. Example 2 can be proved.

### Example 1

```text
# Syntax
lucidchaind tx checkpoint submit-checkpoint \
  <sidechain-id> <lc-sequence> <state-root> ... \
  --signatures '{"signer_index":0,"signature":"..."}' \
  --zk-anchor '{"scheme":"ZK_HASH_SCHEME_MIMC_BN254","records_root":"...","records_tree_depth":20}' \
  --from <submitter> --chain-id <chain-id>
```

#### Steps

First build a signature. Make sure the folder `~/tools/signcheckpoint/` exists in your home directory and that the `signcheckpoint` binary is in it (`chmod +x signcheckpoint`). To build the binary, run the code below from the repository folder:

```bash
cd ~/go/src/github.com/lucidpay/lucidchain

go build -o ~/tools/signcheckpoint/signcheckpoint ./tools/signcheckpoint

chmod +x ./tools/zkgeo/submit-checkpoint-from-batch.sh

export ZK_ROOT=$(printf '%064x' 7)   # test value; use your real MiMC root for real proofs

# With a zk anchor the chain requires state_root to be derived from the anchor and the
# record count (readme §3.3 step 1), so let the tool compute it instead of choosing one:
export STATE_ROOT=$(~/tools/signcheckpoint/signcheckpoint \
  --sidechain-id hospitality-platform-01 --record-count 100 \
  --zk-records-root "$ZK_ROOT" --zk-tree-depth 20 \
  --derive-state-root --print-state-root)
export STATE_ROOT_B64=$(echo $STATE_ROOT | xxd -r -p | base64 -w0)

K1=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe)
K2=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe)

OUT=$(~/tools/signcheckpoint/signcheckpoint \
  --chain-id my-testnet-1 \
  --sidechain-id hospitality-platform-01 \
  --lc-sequence 1 \
  --derive-state-root \
  --previous-hash "" \
  --record-count 100 \
  --data-pointer "ipfs://test-checkpoint-1" \
  --signer-set-version 1 \
  --zk-records-root "$ZK_ROOT" \
  --zk-tree-depth 20 \
  --key 0="$K1" --key 1="$K2" 2>&1)

export SIG0=$(printf '%s\n' "$OUT" | grep -o '{"signature":"[^"]*","signer_index":0}')
export SIG1=$(printf '%s\n' "$OUT" | grep -o '{"signature":"[^"]*","signer_index":1}')
export ZK_ANCHOR=$(printf '%s\n' "$OUT" | grep -o '{"records_root":[^}]*}')

# sanity check: all three should print
echo "$SIG0"; echo "$SIG1"; echo "$ZK_ANCHOR"

unset K1 K2   # don't leave the private keys in your shell



# take the signatures and add them to submit-checkpoint (STATE_ROOT_B64 is the derived root from above)
export ZK_ROOT=$(printf '%064x' 7 | xxd -r -p | base64 -w0)   # test value; use your real MiMC root for real proofs

# NOTE: --zk-anchor is optional and nullable. But here it demonstrates how to use it
lucidchaind tx checkpoint submit-checkpoint \
  hospitality-platform-01 1 "$STATE_ROOT_B64" "" 100 "ipfs://test-checkpoint-1" 1 \
  --signatures "$SIG0" \
  --signatures "$SIG1" \
  --zk-anchor "$ZK_ANCHOR" \
  --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0.025uxlcd --yes
```

You should see something similar to this:

```text
gas estimate: 258096
code: 0
codespace: ""
data: ""
events: []
gas_used: "0"
gas_wanted: "0"
height: "0"
info: ""
logs: []
raw_log: ""
timestamp: ""
tx: null
txhash: 058043461378E698B4168564CFBB30963EABB252FE1A2D2B81F3097D9D2F310F
```

#### Queries

```bash
lucidchaind query checkpoint params
```

```bash
lucidchaind query checkpoint checkpoint hospitality-platform-01 1
```

```bash
lucidchaind query checkpoint latest-checkpoint hospitality-platform-01
```

You should see something similar to this:

```text
checkpoint:
  checkpoint_hash: 0VvDymCJ4DU02QeRm3Z423D1g2ICxKetgCLr1xq1zhs=
  data_pointer: ipfs://test-checkpoint-1
  finalized_at: "2026-10-09T06:17:54.235499177Z"
  finalized_height: "1239"
  lc_sequence: "2"
  previous_checkpoint_hash: KMsdoqcJeJIMp64OmPh8j7Ia5shHYU0rhfFmN3cTTBk=
  record_count: "50"
  sidechain_id: hospitality-platform-01
  signatures_digest: pd1NgFzaJxzI6l+FtZ54OYWAHP0WzQvXHdtzfx1xqG8=
  signer_bitmap: Aw==
  signer_set_version: "1"
  state_root: TDlx18fsUYPdjmEg7o1UKP2otukHED7xLvYB6ya1D1w=
```


### Example 2

This checkpoint is provable and has proper geo coordinates

```text
first create random seeds
"0x00$(openssl rand -hex 31)"
"0x00$(openssl rand -hex 31)"
```

Use the random seeds to create the `records.json` file. Template:

```text
[
  {"lon": 55.2700, "lat": 25.2000, "t": 1791817725, "salt": "0x00<62 hex digits>"}, <<== put random seeds here
  {"lon": 55.2705, "lat": 25.2002, "t": 1791817735, "salt": "0x00<62 hex digits>"}  <<== put random seeds here
]
```

```bash
export RAND_SALT1="0x00$(openssl rand -hex 31)"
export RAND_SALT2="0x00$(openssl rand -hex 31)"
cat << EOF > ~/tmp_workarea/json/records.json
[
  {"lon": 55.2700, "lat": 25.2000, "t": 1791817725, "salt": "$RAND_SALT1"},
  {"lon": 55.2705, "lat": 25.2002, "t": 1791817735, "salt": "$RAND_SALT2"}
]
EOF

unset RAND_SALT1 RAND_SALT2
```

Now build the batch.
Syntax:

```text
python3 build-batch.py --records records.json \
  --area-box <lon_min> <lat_min> <lon_max> <lat_max> \
  --out-dir ~/tmp_workarea/json
```

```bash
cd ~/go/src/github.com/lucidpay/lucidchain

python3 tools/zkgeo/build-batch.py --records ~/tmp_workarea/json/records.json --area-box 55.269 25.199 55.272 25.201 --out-dir ~/tmp_workarea/json
```

Look at the anchor the batch produces:

```bash
BATCH_OUT=$(go run ./cmd/batchroot -batch ~/tmp_workarea/json/batch.json -records-depth 5)
export ZK_RECORDS_ROOT=$(printf '%s\n' "$BATCH_OUT" | awk '/records_root \(hex\)/ {print $NF}')

# sanity check (this is the anchor's records root; the script derives state_root from it)
echo "$ZK_RECORDS_ROOT"

export K1=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe)
export K2=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe)

DRY_RUN=1 BATCH=~/tmp_workarea/json/batch.json tools/zkgeo/submit-checkpoint-from-batch.sh
BATCH=~/tmp_workarea/json/batch.json tools/zkgeo/submit-checkpoint-from-batch.sh
```

### Run a proof system

Build the record file.

Use the sequence the script printed, for example:

```text
next: SEQ=2 SCHEME=groth16 BATCH=/home/dev/tmp_workarea/json/batch.json tools/zkgeo/prove-and-submit-geo.sh
```

```bash
SEQ=<new sequence> SCHEME=groth16 BATCH=~/tmp_workarea/json/batch.json tools/zkgeo/prove-and-submit-geo.sh

```

The PLONK version, with the same sequence:

```bash
SEQ=<new sequence> SCHEME=plonk BATCH=~/tmp_workarea/json/batch.json tools/zkgeo/prove-and-submit-geo.sh
```

### Validate the proofs

```bash
lucidchaind query proofs proofs-for-checkpoint --sidechain-id hospitality-platform-01 --checkpoint-sequence 2 -o json \
  | jq '.proofs[] | {proof_system_id, claim_id, verified_height}'

  unset ZK_RECORDS_ROOT K1 K2
```

You should see something similar to this:

```text
{
  "proof_system_id": "groth16-bn254",
  "claim_id": "geofence.v1",
  "verified_height": "41"
}
{
  "proof_system_id": "plonk-bn254",
  "claim_id": "geofence.v1",
  "verified_height": "46"
}

```


## Working with PQ ZKP verifier

First increase the size of the proof bytes

*IMPORTANT: No need for this step anymore but kept for testing*

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/increase-params.json
{
  "messages": [{
    "@type": "/lucidchain.proofs.v1.MsgUpdateParams",
    "authority": "$GOV_ADDRESS",
    "params": {
      "base_verification_fee": "0",
      "fee_denom": "uxlcd",
      "max_proof_bytes": 524288,
      "max_public_input_bytes": 4096,
      "max_verification_key_bytes": 65536
    }
  }],
  "metadata": "", "deposit": "10000000uxlcd",
  "title": "Raise max_proof_bytes", "summary": "PQ proofs are about 270-500 KB"
}
EOF

lucidchaind tx gov submit-proposal ~/tmp_workarea/json/increase-params.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
  
echo Waiting for voting period to end...  
sleep 65
lucidchaind q gov proposal $PID -o json | jq '{status: .proposal.status, failed_reason: .proposal.failed_reason}'
lucidchaind q proofs params

```

## Example 3 - Tier 3 quantum resistant 

0. Environment and prover build (once per shell)
```bash
cat > ~/tmp_workarea/pq-env.sh <<'EOF'
cd ~/go/src/github.com/lucidpay/lucidchain
export PROVER=$HOME/tools/av-zone-prove/target/release/av-zone-prove
export SC=hospitality-platform-01
export CLAIM=av-zone
export SYSTEM=plonky3-babybear-v1
export FROM=validator
export CHAIN_ID=my-testnet-1
export OUT=/tmp/pq-out
export GAS_PRICES=0.025uxlcd
export VERIFY_GAS=1000000
export EXPECT_VK_ID=b81d579743df1e93a5f3a28f7b47392c2b075fab50dd3018024c62263bd9dbb8
EOF
chmod +x ~/tmp_workarea/pq-env.sh
source ~/tmp_workarea/pq-env.sh
cd ~/go/src/github.com/lucidpay/lucidchain

cargo build --release --manifest-path rust_reference/av-zone/Cargo.toml --bin av-zone-prove
export PROVER=$PWD/rust_reference/target/release/av-zone-prove   # workspace target dir
```

1. Generate the trip spec once, then freeze it
```bash
./tools/prove/make-demo-spec.sh 1024 > /tmp/trip.txt
mkdir -p $OUT && cp /tmp/trip.txt $OUT/trip.txt     # never regenerate: the salt changes the digest
export ZK_ROOT=$($PROVER /tmp/trip.txt --digest-only)
echo -n "$ZK_ROOT" | wc -c                           # must be 64
```

2. Build the anchor and read the chain tip
```bash
export ZK_ANCHOR=$(printf '{"records_root":"%s","records_tree_depth":0,"scheme":"ZK_HASH_SCHEME_POSEIDON2_BABYBEAR"}' \
  "$(echo "$ZK_ROOT" | xxd -r -p | base64 -w0)")


CP=$(lucidchaind query checkpoint latest-checkpoint $SC -o json)
export PREV_B64=$(echo "$CP" | jq -r '.checkpoint.checkpoint_hash')
export LATEST_SEQ=$(echo "$CP" | jq -r '.checkpoint.lc_sequence')
export NEXT_SEQ=$((LATEST_SEQ + 1))
export PREV_HEX=$(echo "$PREV_B64" | base64 -d | xxd -p -c64)

echo "latest=$LATEST_SEQ next=$NEXT_SEQ"

```

3. Derive the state root (required when an anchor is present)
```bash
export STATE_ROOT_B64=$(go run ./tools/signcheckpoint \
  -record-count 1 -zk-scheme poseidon2-babybear -zk-records-root $ZK_ROOT -zk-tree-depth 0 \
  -derive-state-root -print-state-root | xxd -r -p | base64 -w0)
```

4. Sign with signers 0 and 1 (threshold is 2 of 3)
```bash
K1=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe <<< y)
K2=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe <<< y)

go run ./tools/signcheckpoint \
  -chain-id $CHAIN_ID -sidechain-id $SC -lc-sequence $NEXT_SEQ \
  -previous-hash $PREV_HEX -record-count 1 -data-pointer "ipfs://pq-trip-1" \
  -signer-set-version 1 \
  -zk-scheme poseidon2-babybear -zk-records-root $ZK_ROOT -zk-tree-depth 0 \
  -derive-state-root \
  -key 0=$K1 -key 1=$K2 > /tmp/sigs.out
unset K1 K2

export SIG0=$(sed -n 1p /tmp/sigs.out | sed -E "s/^--signatures '(.*)' \\\\$/\1/")
export SIG1=$(sed -n 2p /tmp/sigs.out | sed -E "s/^--signatures '(.*)' \\\\$/\1/")
```

Check the stderr output: the pubkey lines must show signer 0 and signer 1. Optionally run 'go run ./tools/testsigner/main.go' and expect valid=true for both. 

5. Submit the checkpoint
```bash
lucidchaind tx checkpoint submit-checkpoint \
  $SC $NEXT_SEQ "$STATE_ROOT_B64" "$PREV_B64" 1 "ipfs://pq-trip-1" 1 \
  --signatures "$SIG0" --signatures "$SIG1" --zk-anchor "$ZK_ANCHOR" \
  --from $FROM --chain-id $CHAIN_ID \
  --gas auto --gas-adjustment 1.5 --gas-prices $GAS_PRICES --yes
sleep 6
lucidchaind query checkpoint latest-checkpoint $SC     # confirm lc_sequence and the Poseidon2 anchor
```

6. Prove and submit the proof (bound to that checkpoint)
```bash
export SEQ=$NEXT_SEQ        # must be exported, otherwise the script defaults to 1
export SPEC=/tmp/trip.txt
./tools/prove/prove-and-submit-pq.sh
```

Check that the printed vk_id equals $EXPECT_VK_ID and that the binding_hex is new.

7. Verify
```bash
lucidchaind q tx $(cat /tmp/pq-out/txhash) -o json | jq '{code, raw_log, height}'
lucidchaind q tx $(cat /tmp/pq-out/txhash) -o json | jq '.events[] | select(.type=="proof_verified")'
lucidchaind q proofs list     # new av-zone entry: checkpoint_sequence == NEXT_SEQ, verified: true
```



## How to work with attestors

### Create the needed keys

```bash
lucidchaind keys add attestor-operator
lucidchaind keys add attestorkey1
lucidchaind keys add attestorkey2

lucidchaind keys show attestor-operator --address
lucidchaind keys show attestorkey1 --address
lucidchaind keys show attestorkey2 --address
lucidchaind keys show attestor-operator --pubkey
lucidchaind keys show attestorkey1 --pubkey
lucidchaind keys show attestorkey2 --pubkey
```

### IMPORTANT STEP: Fund the wallet

```bash

lucidchaind tx bank send validator $(lucidchaind keys show attestor-operator -a) 5000000uxlcd \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes

```

### Register an attestor

```bash
export ATT_OPER_ADDRESS=$(lucidchaind keys show attestor-operator --address)
export ATT_KEY_PK=$(lucidchaind keys show attestorkey1 --pubkey)
cat << EOF > ~/tmp_workarea/json/register-attestor.json
{
  "body": {
    "messages": [{
      "@type": "/lucidchain.attestor.v1.MsgRegisterAttestor",
      "operator": "$ATT_OPER_ADDRESS",
      "id": "kyc-attestor-01",
      "name": "KYC Attestor 01",
      "authorized_schema_ids": ["kyc-v1"],
      "signer_keys": [$ATT_KEY_PK],
      "signature_threshold": 1,
      "bond_amount": "1000000",
      "credential_uri": "https://example.org/attestor.json"
    }],
    "memo": "",
    "timeout_height": "0",
    "extension_options": [],
    "non_critical_extension_options": []
  },
  "auth_info": {
    "signer_infos": [],
    "fee": {"amount": [], "gas_limit": "400000", "payer": "", "granter": ""}
  },
  "signatures": []
}
EOF

lucidchaind tx sign ~/tmp_workarea/json/register-attestor.json \
  --from attestor-operator --chain-id my-testnet-1 > ~/tmp_workarea/json/register-attestor.signed.json

lucidchaind tx broadcast ~/tmp_workarea/json/register-attestor.signed.json
```
Wait for the block creation

```bash
# check
lucidchaind query attestor attestor kyc-attestor-01
```

### Activate the attestor

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/activate-attestor.json
{
  "messages": [{
    "@type": "/lucidchain.attestor.v1.MsgActivateAttestor",
    "authority": "$GOV_ADDRESS",
    "id": "kyc-attestor-01"
  }],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Activate kyc-attestor-01",
  "summary": "Activate kyc-attestor-01"
}
EOF

lucidchaind tx gov submit-proposal ~/tmp_workarea/json/activate-attestor.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 7
lucidchaind query gov proposals -o json | jq '.proposals[-1] | {id, status}'
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --yes  # proposal id should be 1

echo Waiting for voting period to end
sleep 65
echo Validating the attestor
lucidchaind query gov proposal "$PID" -o json | jq '.proposal.messages[0]."@type", .proposal.title'
lucidchaind query attestor attestor kyc-attestor-01 | grep status
```

## How to submit an attestation

`submit-attestation.sh` expects schema `kyc-v1` and an ACTIVE attestor `acme` whose signer key is the `validator` key. Creating the schema and activating the attestor are governance-only, so set them up first.

### 1. Create the schema (governance)

Skip this step if you added `kyc-v1` to genesis above (Add attestors schema). Otherwise the proposal fails when it executes, with `"kyc-v1": attestation schema already exists`.

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/schema.json
{
  "messages": [{
    "@type": "/lucidchain.attestor.v1.MsgCreateAttestationSchema",
    "authority": "$GOV_ADDRESS",
    "schema": {
      "id": "kyc-v1",
      "title": "Revenue report",
      "domain": "hospitality",
      "claim_description": "Reported revenue matches the source data",
      "exclusions": "Does not verify transaction authenticity",
      "required_data_sources": ["pms"],
      "validity_period_seconds": "31536000",
      "dispute_window_seconds": "3600",
      "active": true
    }
  }],
  "metadata": "ipfs://test",
  "deposit": "10000000uxlcd",
  "title": "Create kyc-v1 schema",
  "summary": "Create kyc-v1 schema"
}
EOF
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/schema.json --from validator \
    --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7
lucidchaind query gov proposals -o json | jq '.proposals[-1] | {id, status}'
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --gas-prices 0uxlcd --yes  # proposal ID should be 2 if this is your first proposal
```

### 2. Register the attestor, with the validator key as its signer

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

### 3. Activate the attestor (governance)

Same proposal format as step 1, with this message:

```json
   {"@type": "/lucidchain.attestor.v1.MsgActivateAttestor",
    "authority": "$GOV_ADDRESS", "id": "acme"}
```

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/approve-attestor.json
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
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/approve-attestor.json --from validator \
    --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 7
lucidchaind query gov proposals -o json | jq '.proposals[-1] | {id, status}'
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --gas-prices 0uxlcd --yes  # proposal ID should be 2 if this is your first proposal
# give it a couple minutes then check
echo Waiting for voting period to end
sleep 65
lucidchaind query attestor attestor acme   # status should be ATTESTOR_STATUS_ACTIVE

# if it doesn't activate make sure your proposal-id is correct. You can list the proposals using
lucidchaind query gov proposals
```

### 4. Submit the attestation

The script is `tools/signbytes/submit-attestation.sh`. Copy it to the folder you work in and make it executable with `chmod +x submit-attestation.sh`.

First, create a claim:

```bash
printf '%s' '{"revenue":"1250000","period":"2026-09"}' > ~/tmp_workarea/json/claim.json

# run the shell script. shell script can be found under tools/signbytes
chmod +x tools/signbytes/submit-attestation.sh
# dry run
bash -n tools/signbytes/submit-attestation.sh
NO_SUBMIT=1 CLAIM_FILE=~/tmp_workarea/json/claim.json tools/signbytes/submit-attestation.sh
# actual run
CLAIM_FILE=~/tmp_workarea/json/claim.json tools/signbytes/submit-attestation.sh
```

You should see something similar to this:

```text
Checkpoint: sidechain=hospitality-platform-01 seq=1 hash=51e2aa1150901af2f76b4469c4c1ce4db21053c4cceeaecc49c49ed183dbd704
Signer key matches the attestor's registered key.
Wrote sigs.json
gas estimate: 174748
code: 0
codespace: ""
data: ""
events: []
gas_used: "0"
gas_wanted: "0"
height: "0"
info: ""
logs: []
raw_log: ""
timestamp: ""
tx: null
txhash: 5D1C540C4E110B77D05FDE3E74EAC2FE9D2685B522C77AB7BBE6993E52928AEB
```

### Verify the attestation

```bash
lucidchaind query attestor checkpoint-attestations hospitality-platform-01 3
```

You should see something similar to this:

```text
attestations:
- attestor_id: acme
  checkpoint_hash: UeKqEVCQGvL3a0RpxMHOTbIQU8TM7q7MScSe0YPb1wQ=
  checkpoint_sequence: "1"
  claim_payload: eyJyZXZlbnVlIjoiMTI1MDAwMCIsInBlcmlvZCI6IjIwMjYtMDkifQ==
  expires_at: "2027-10-09T15:20:14.54848753Z"
  id: 30dd87b708f6bbd7a6e6c6527aceec4340cce248ee583fdff0b8455eb03aaafc
  issued_at: "2026-10-09T15:20:14.54848753Z"
  issued_height: "383"
  schema_id: kyc-v1
  sidechain_id: hospitality-platform-01
  signatures_digest: XQLZ1BN9olL0dEc6OG8k1PCnciJyFtt/Txfs4b4Y/GU=
  signer_bitmap: AQ==
  signer_set_version: "1"
  status: ATTESTATION_STATUS_ACTIVE
pagination:
  total: "1"
```

## Key rotation

How to rotate an attestor’s signers?

Rotate acme from attestorkey2 to a new 2-of-2 set (attestorkey3, attestorkey4)

### Build the rotation signing tool

```bash
cd ~/go/src/github.com/lucidpay/lucidchain
mkdir -p ~/tools/signrotation
go build -o ~/tools/signrotation/signrotation ./tools/signrotation
chmod +x ~/tools/signrotation/signrotation
```

### Create the new signer keys

```bash
lucidchaind keys add attestorkey3
lucidchaind keys add attestorkey4
```

Write down the mnemonics. A rotation to keys you can’t use later locks the attestor out.

### Check the current state

```bash
lucidchaind query attestor attestor acme | grep -E "status|signer_set_version|signature_threshold"
```

### Sign the rotation approval with the CURRENT signer

```bash
# approval expires after this block height; sign and send within this window
export NOT_AFTER=$(( $(lucidchaind status | jq -r '.sync_info.latest_block_height') + 200 ))

K0=$(lucidchaind keys export attestorkey2 --unarmored-hex --unsafe)

OUT=$(~/tools/signrotation/signrotation \
  -chain-id my-testnet-1 \
  -attestor-id acme \
  -current-version 1 \
  -not-after-height "$NOT_AFTER" \
  -new-threshold 2 \
  -new-key "$(lucidchaind keys show attestorkey3 --pubkey)" \
  -new-key "$(lucidchaind keys show attestorkey4 --pubkey)" \
  -key 0="$K0" 2>/tmp/rotation-signbytes.txt)

export ROT_SIG0=$(printf '%s\n' "$OUT" | grep -o '{"signature":"[^"]*","signer_index":0}')

# sanity check: the signature should print; the sign bytes are in the file
echo "$ROT_SIG0"
cat /tmp/rotation-signbytes.txt

unset K0   # don't leave the private key in your shell
```

### Dry run

```bash
OPER=$(lucidchaind keys show attestor-operator -a)

ROT_ARGS=(
  --id acme
  --signer-keys "$(lucidchaind keys show attestorkey3 --pubkey)"
  --signer-keys "$(lucidchaind keys show attestorkey4 --pubkey)"
  --signature-threshold 2
  --not-after-height "$NOT_AFTER"
  --current-set-signatures "$ROT_SIG0"
)

# the keybase is not accessible in dry-run mode, so --from takes the operator's address
lucidchaind tx attestor update-attestor-signers "${ROT_ARGS[@]}" \
  --from "$OPER" --chain-id my-testnet-1 \
  --gas-adjustment 1.5 --gas-prices 0uxlcd --dry-run
echo "dry-run exit code: $?"
```

A pass prints a gas estimate: <N> line and exit code 0. A failure prints the handler’s error and a non-zero exit code.

### Actual run, only if the dry run passed

```bash
lucidchaind tx attestor update-attestor-signers "${ROT_ARGS[@]}" \
  --from attestor-operator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 6 # wait for block creation

lucidchaind query attestor attestor acme | grep -E "signer_set_version|signature_threshold|last_rotation_approver_bitmap"
```

You should see signer_set_version: "2", signature_threshold: 2 and a non-empty last_rotation_approver_bitmap.

To confirm the new keys and the emitted event, run:

```bash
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

## How to dispute an attestation

### Create a challenger

```bash
lucidchaind keys add challenger
lucidchaind keys show challenger -a      # the address

# IMPORTANT: fund the wallet
lucidchaind tx bank send validator $(lucidchaind keys show challenger -a) 5000000uxlcd \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes
sleep 6 # wait for block creation
# pull the attestation id for the next command
export ATTESTATION_ID=$(lucidchaind query attestor checkpoint-attestations hospitality-platform-01 3 -o json | jq -r '.attestations[0].id')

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
export ATTESTATION_ID=$(lucidchaind query attestor checkpoint-attestations hospitality-platform-01 3 -o json | jq -r '.attestations[0].id')
export DISPUTE_ID=$(lucidchaind query txs --query "dispute_raised.attestation_id='$ATTESTATION_ID'" -o json \
  | jq -r '.txs[0].events[] | select(.type=="dispute_raised") | .attributes[] | select(.key=="dispute_id") | .value')

export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/resolution-proposal.json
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
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/resolution-proposal.json --from validator \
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

More attestor commands:

```bash
lucidchaind query attestor -h
```

## How to suspend an attestor

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/suspend-attestor-proposal.json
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

lucidchaind tx gov submit-proposal ~/tmp_workarea/json/suspend-attestor-proposal.json --from validator \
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
cat << EOF > ~/tmp_workarea/json/reinstate-attestor-proposal.json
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

lucidchaind tx gov submit-proposal ~/tmp_workarea/json/reinstate-attestor-proposal.json --from validator \
  --chain-id my-testnet-1 --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 7   # long enough for inclusion in a block

PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

echo Waiting for voting period to end
sleep 65

lucidchaind query attestor attestor kyc-attestor-01 | grep status
```


## How to rotate a sidechain’s signers

Rotate hospitality-platform-01 from sidechainkey1..3 (2-of-3) to a new 2-of-3 set, sidechainkey4..6.

### Create the new signer keys

```bash
lucidchaind keys add sidechainkey4
lucidchaind keys add sidechainkey5
lucidchaind keys add sidechainkey6
```

Write down the mnemonics.

### Check the current state

```bash
lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "status|signer_set_version|signature_threshold"
```

signer_set_version must match -current-version

### Sign the rotation approval with the CURRENT signers

```bash
# approval expires after this block height; sign and send within this window
export NOT_AFTER=$(( $(lucidchaind status | jq -r '.sync_info.latest_block_height') + 200 ))

K0=$(lucidchaind keys export sidechainkey1 --unarmored-hex --unsafe)
K1=$(lucidchaind keys export sidechainkey2 --unarmored-hex --unsafe)

OUT=$(~/tools/signrotation/signrotation \
  -chain-id my-testnet-1 \
  -sidechain-id hospitality-platform-01 \
  -current-version 1 \
  -not-after-height "$NOT_AFTER" \
  -new-threshold 2 \
  -new-key "$(lucidchaind keys show sidechainkey4 --pubkey)" \
  -new-key "$(lucidchaind keys show sidechainkey5 --pubkey)" \
  -new-key "$(lucidchaind keys show sidechainkey6 --pubkey)" \
  -key 0="$K0" -key 1="$K1" 2>/tmp/sc-rotation-signbytes.txt)

export SC_ROT_SIG0=$(printf '%s\n' "$OUT" | grep -o '{"signature":"[^"]*","signer_index":0}')
export SC_ROT_SIG1=$(printf '%s\n' "$OUT" | grep -o '{"signature":"[^"]*","signer_index":1}')

# sanity check: both signatures should print; the sign bytes are in the file
echo "$SC_ROT_SIG0"; echo "$SC_ROT_SIG1"
cat /tmp/sc-rotation-signbytes.txt

unset K0 K1   # don't leave the private keys in your shell
```

### Dry run

```bash
OWNER=$(lucidchaind keys show validator -a)

SC_ROT_ARGS=(
  --signer-keys "$(lucidchaind keys show sidechainkey4 --pubkey)"
  --signer-keys "$(lucidchaind keys show sidechainkey5 --pubkey)"
  --signer-keys "$(lucidchaind keys show sidechainkey6 --pubkey)"
  --signature-threshold 2
  --not-after-height "$NOT_AFTER"
  --current-set-signatures "$SC_ROT_SIG0"
  --current-set-signatures "$SC_ROT_SIG1"
)

# the keybase is not accessible in dry-run mode, so --from takes the owner's address
lucidchaind tx sidechain update-signers hospitality-platform-01 "${SC_ROT_ARGS[@]}" \
  --from "$OWNER" --chain-id my-testnet-1 \
  --gas-adjustment 1.5 --gas-prices 0uxlcd --dry-run
echo "dry-run exit code: $?"
```

A pass prints a gas estimate: <N> line and exit code 0.

### Actual run, only if the dry run passed

```bash
lucidchaind tx sidechain update-signers hospitality-platform-01 "${SC_ROT_ARGS[@]}" \
  --from validator --chain-id my-testnet-1 \
  --gas auto --gas-adjustment 1.5 --gas-prices 0uxlcd --yes

sleep 6 # wait for block creation

lucidchaind query sidechain sidechain hospitality-platform-01 | grep -E "signer_set_version|signature_threshold"
```

You should see signer_set_version: "2" and signature_threshold: 2


## How to suspend a sidechain

You will need to create a proposal file (`sidechain-suspension-proposal.json`).

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/sidechain-suspension-proposal.json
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

lucidchaind tx gov submit-proposal ~/tmp_workarea/json/sidechain-suspension-proposal.json --from validator --chain-id my-testnet-1 --yes
sleep 7
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --yes

echo wait for the voting period to finish
sleep 65

lucidchaind query sidechain sidechain hospitality-platform-01
```

## How to slash a sidechain

You will need to create a proposal file (`sidechain-slash-proposal.json`).

```bash
export GOV_ADDRESS=$(lucidchaind query auth module-account gov -o json | jq -r '.account.value.address')
cat << EOF > ~/tmp_workarea/json/sidechain-slash-proposal.json
{
  "messages": [
    {
      "@type": "/lucidchain.sidechain.v1.MsgSlashSidechain",
      "authority": "$GOV_ADDRESS",
      "id": "hospitality-platform-01",
      "slash_fraction": "0.100000000000000000",
      "reason": "conflicting checkpoints signed at sequence 42"
    }
  ],
  "metadata": "",
  "deposit": "10000000uxlcd",
  "title": "Slash hospitality-platform-01",
  "summary": "Burn 10% of the bond for signing conflicting checkpoints."
}
EOF

# This will make submission and voting within the time frame
lucidchaind tx gov submit-proposal ~/tmp_workarea/json/sidechain-slash-proposal.json  --from validator --chain-id my-testnet-1 --yes
sleep 7
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind tx gov vote "$PID" yes --from validator --chain-id my-testnet-1 --yes

echo wait for the voting period to finish
sleep 65

lucidchaind query sidechain sidechain hospitality-platform-01
```

 you should see
  bond:
    amount: "900000"
    denom: uxlcd
 ...
 status: SIDECHAIN_STATUS_SLASHED

```bash
PID=$(lucidchaind query gov proposals -o json | jq -r '.proposals[-1].id')
lucidchaind query gov proposal "$PID"
```

## How to exit a sidechain

No proposals or voting is needed for this. There is a cooling-off period of 14 days, and the bond returns to the sidechain owner.

```bash
lucidchaind tx sidechain exit hospitality-platform-01 --from validator --chain-id my-testnet-1 --yes
```


### How to use the x402 faciliatator

Run the facilitator

```bash
# run the facilitator
cd ~/go/src/github.com/lucidpay/lucidchain
X402_FACILITATOR_TOKEN=devtoken go run ./cmd/x402facilitator \
  -config cmd/x402facilitator/x402-facilitator.json -bech32-prefix cosmos -store sqlite:../x402.db
```

Open a new terminal. Create three wallets

```bash
# create the wallets
lucidchaind keys add payer-classic
lucidchaind keys add payer-pq --key-type ml_dsa_65
lucidchaind keys add payee
```

Check the balances

```bash
# check balances
for k in $(lucidchaind keys list --output json | jq -r '.[].name'); do
  printf "%-20s " "$k"
  lucidchaind q bank balances "$(lucidchaind keys show "$k" -a)" -o json | jq -c '.balances'
done
```

Fund the wallets

```bash
# fund the wallets
FUNDER=validator
DENOM=uxlcd
CHAIN=$(lucidchaind status | jq -r .node_info.network)
echo "chain-id: $CHAIN"        # should match the chain-id in your facilitator's network

for k in payer-classic payer-pq; do
  lucidchaind tx bank send "$FUNDER" "$(lucidchaind keys show "$k" -a)" 10000000$DENOM \
    --chain-id "$CHAIN" --fees 2000$DENOM -y
  sleep 7
done

lucidchaind q bank balances "$(lucidchaind keys show payer-classic -a)"
lucidchaind q bank balances "$(lucidchaind keys show payer-pq -a)"
```

Execute 2 transactions

*Unordered txs: tx sign run online stamps the account's current sequence, which the chain rejects (ADR 070). Sign with --offline --account-number <n> --sequence 0 instead, and don't pass --unordered to tx sign; the unsigned file already carries it.*

```bash
# execute the script
export X402_FACILITATOR_TOKEN=devtoken
chmod +x ./tools/x402/x402-e2e.sh
DENOM=uxlcd ./tools/x402/x402-e2e.sh
```


Test negative cases

```bash
# execute the negative script
export X402_FACILITATOR_TOKEN=devtoken
chmod +x ./tools/x402/x402-negative-pq.sh
DENOM=uxlcd ./tools/x402/x402-negative-pq.sh
```


### Clean up

```bash
shred -u /tmp/trip.txt $OUT/trip.txt   # holds the private salt
history -c                             # clears the exported key material
```