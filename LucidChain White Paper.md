# LucidChain: A Public Assurance Layer for Private Chains

Technical White Paper · Draft v1.0 · December 2026

Based on the post-quantum-only runbook as of 22 December 2026

## Abstract

Organizations increasingly run private ledgers because they need to keep data and execution confidential. Private ledgers have a structural weakness, though: whoever controls them can rewrite history, and outsiders have no independent way to check what the ledger said at a given moment. LucidChain addresses this gap. It is a public, proof-of-stake blockchain, run in a single post-quantum-only mode, that acts as a neutral assurance layer for private sidechains.

Sidechains keep their data and execution private. They periodically publish compact cryptographic commitments, called checkpoints, to LucidChain. In return they receive a tamper-evident, independently timestamped record and, at higher assurance tiers, signed attestations from qualified third parties or cryptographic validity proofs. The chain also carries a shielded pool for private transfers, and its accounts can pay for web services over HTTP through the x402 protocol. LucidChain is deliberately minimal. It has no general-purpose smart contract virtual machine, only five purpose-built native modules. It runs on one token, XLCD, which secures the chain, backs bonds and pays for services.

This paper describes the problem, the architecture, the three assurance tiers, shielded transfers and x402 payments, the security and incentive model, the current state of quantum resistance, and the known limitations of the design.

## 1. Introduction

Private and permissioned ledgers are common in hospitality, finance, identity, logistics and municipal infrastructure. Their operators keep sensitive data off public networks for good reasons: confidentiality, regulation, performance and cost. The same privacy makes their records hard to trust from outside. A customer, auditor or regulator who is shown a record from a private ledger has to take the operator's word that the record existed at the claimed time and has not been altered.

LucidChain does not try to move private data onto a public chain. It separates two questions that are often conflated:

- **What does the data say?** This stays private, on the sidechain.
- **Can anyone prove the data has not been changed since a given time?** This is answered publicly, by LucidChain.

The design principle is that a public chain should store as little as possible and prove as much as possible. A single 32-byte root can commit to a million off-chain records, and the chain can finalize that root, order it, and make it immutable.

## 2. The Problem

**Mutable history.** An operator of a private ledger can restate past records. Without an external anchor, nobody can show that they did.

**No independent time.** A private ledger's timestamps are the operator's own. A relying party cannot tell whether a record was created when it claims, or backdated.

**Unverifiable claims.** Even when records are authentic, higher-level claims about them ("revenue matches the source data", "this subject passed KYC", "this device stayed inside the permitted area") are statements that someone must check. Today those checks live in PDFs and emails, not in a form that machines and counterparties can verify.

**Heavy general-purpose chains.** Putting this logic into smart contracts on a general-purpose chain brings a large attack surface, unpredictable costs and an execution environment that most of these use cases do not need.

**A looming cryptographic deadline.** Records that must stay trustworthy for years, such as audit trails, identity and compliance evidence, will outlive the classical signature schemes that protect most chains today. A sufficiently capable quantum computer could forge those signatures.

## 3. Design Overview

### 3.1 Principles

1. **Anchor first.** The core function is a finalized, append-only record of checkpoints. Everything else is optional and additive.
2. **Minimal on-chain surface.** Five native modules, no smart contract VM. Each module does one job and exposes a narrow interface to the others.
3. **Additive assurance.** Attestations and proofs never replace the anchor. They are evidence layered on top of an already-finalized checkpoint.
4. **Skin in the game.** Sidechains and attestors post bonds. Misbehavior costs money.
5. **Post-quantum only.** One mode, one signature scheme for every key (ML-DSA-65), and hash-based proofs. Classical algorithms are not supported.
6. **Honest about limits.** Where a guarantee depends on operational policy, centralized interim authority or unfinished work, the specification says so. This paper does the same (Sections 7 and 11).

### 3.2 Technology base

LucidChain is built with the Cosmos SDK and CometBFT (Tendermint) consensus, scaffolded with Ignite CLI. All five modules are standard Cosmos SDK modules with Protobuf-defined types, keeper-based state and standard message routing. The specification targets Cosmos SDK v0.55 and later. Proof verifiers are written in Rust, compiled to WebAssembly and embedded in the node binary.

### 3.3 Architecture

| Module | Role | Depends on |
| --- | --- | --- |
| `x/sidechain` | Registry of sidechains: identity, signer keys, bonds, status, assurance tier | none |
| `x/checkpoint` | Accepts, verifies and finalizes signed checkpoints into an append-only chain per sidechain | `x/sidechain` |
| `x/attestor` | Registers staked attestors and claim schemas, accepts signed attestations about checkpoints, handles disputes | `x/checkpoint`, `x/sidechain` |
| `x/proofs` | Registers validity-proof verifiers and verifies proofs about checkpoints on-chain | `x/checkpoint` |
| `x/shield` | Shielded pool: deposits, private transfers and withdrawals, each verified with a hash-based zero-knowledge proof | none (uses the standard bank module) |

The dependency structure is strict. `x/sidechain` depends on nothing else, and `x/checkpoint` depends on neither `x/attestor` nor `x/proofs`. A checkpoint is finalized whether or not anyone ever attests to it or proves anything about it. `x/shield` is independent of the four assurance modules.

x402 payment support is not a module. It is an off-chain facilitator service that verifies and settles ordinary LucidChain transactions (Section 5.6).

A relying party's workflow is simple: query `x/checkpoint` for the anchor, then query `x/attestor` and `x/proofs` for whatever additional assurance the sidechain's declared tier provides.

## 4. Assurance Tiers

Every sidechain declares a tier at registration and can raise it later. Tiers are cumulative, and each has its own minimum bond, set by governance.

| Tier | Name | What it provides |
| --- | --- | --- |
| 1 | Notarized | A timestamped, signed, chained commitment. Nothing beyond the anchor. |
| 2 | Attested | Everything in Tier 1, plus signed claims from staked third parties (certification bodies, auditors, regulators) about specific checkpoints, with a bonded dispute process. |
| 3 | Proven | Everything in Tier 2's foundation, plus every checkpoint must carry a zero-knowledge anchor, so that validity proofs can be verified on-chain against it. |

Tiers can be upgraded but never downgraded. Allowing downgrades would release bond immediately and bypass the exit cooldown that gives governance time to slash. Upgrading requires the resulting bond to meet the new tier's minimum. As an illustration, with minimum bonds of 1,000,000, 5,000,000 and 10,000,000 `uxlcd`, a sidechain holding 1,000,000 needs a 4,000,000 top-up to reach Attested, or 9,000,000 to jump directly to Proven.

**Tier 3 activation is staged.** The post-quantum verifier is registered in the reference genesis and the runbook covers the full Proven flow: checkpoint, binding, proof, on-chain verification. Tier 3 is planned for activation at a later stage on the live network, because proof verification is compute-intensive and runs inside a WebAssembly runtime. Deferring it keeps minimum validator hardware and running costs low in the early stages.

## 5. Protocol Modules

### 5.1 Sidechain registry (`x/sidechain`)

A sidechain registers by posting a bond and declaring:

- an identity (`id`, name, metadata URI),
- an **operator** account, the only account that can run operator actions,
- a set of ML-DSA-65 **checkpoint signer keys** and a **signature threshold** (for example, 2 of 3),
- an expected checkpoint interval, and
- its assurance tier.

Registration can be permissionless (the bond is the only gate) or governance-gated, depending on the `auto_activate` parameter. A sidechain moves through a defined lifecycle:

- `PENDING`, `ACTIVE`, `SUSPENDED`, `SLASHED`, `EXITED`.
- Governance can suspend, resume and slash. Only the operator can exit.
- Slashing burns part of the bond and moves the sidechain to `SLASHED`, with the reason and time recorded on-chain.
- `EXITED` is terminal. The remaining bond is returned after a cooldown (14 days in the reference configuration).

**Missed checkpoints.** A sidechain that misses its checkpoint interval plus a grace period receives a strike. What happens next is set by policy, per tier or, through governance, for an individual sidechain:

| Action | Effect of a miss |
| --- | --- |
| None | The strike is recorded. Nothing is burned. |
| Penalize | A set fraction of the bond is burned and the sidechain stays active. |
| Suspend | The sidechain is suspended on the first miss. |

A policy can also suspend a sidechain after a set number of strikes, and can clear strikes after a run of on-time checkpoints. For example, a policy may burn 1% per miss, suspend after 2 strikes and clear one strike after 10 on-time checkpoints. With no policy set, which is the reference configuration, misses are only recorded. Sidechains are not penalized for outages of LucidChain itself: if the gap between two blocks exceeds a limit (600 seconds by default), affected deadlines are reset without a strike.

Signer sets are versioned. Every rotation increments `signer_set_version`, and each checkpoint records the version it was signed under. To prevent a compromised operator account from swapping the entire signer set in one transaction, a rotation must also carry signatures from at least a threshold of the **current** signers over a purpose-built signing document. Each approval is valid for exactly one rotation and expires at a stated block height.

### 5.2 Checkpoints (`x/checkpoint`)

A checkpoint is a signed commitment to a batch of off-chain records. It carries a state root, a record count, a pointer to where the data is held, a link to the previous checkpoint, and signatures from the sidechain's signers.

When a checkpoint is submitted, the module checks, in order:

1. Message size and field limits.
2. That the sidechain exists, is `ACTIVE`, and that the signer-set version matches the current one.
3. Tier requirements (Proven sidechains must include a ZK anchor).
4. Strict sequencing: the sequence number must be exactly the last accepted number plus one, and the previous-checkpoint hash must match. Gaps and replays are rejected.
5. Every submitted signature, against the registered keys and threshold. Any invalid, duplicate or out-of-range signature rejects the whole message.
6. Fee payment.

The whole handler runs in a cached context, so a failure at any step leaves no partial state. Once written, a checkpoint is immutable. No message in the module can update or delete it.

The checkpoint hash is SHA-256 over a domain-separated signing document that includes the chain ID, sidechain ID, sequence, state root, previous hash, record count, signer-set version, data pointer and optional ZK anchor. The checkpoint record also stores a bitmap of which signers signed. Each checkpoint hash is linked into the next, so a sidechain's history forms a hash chain that anyone can replay and verify.

**Proving a single record.** The chain stores only the root. A relying party who wants to prove that a specific record was included obtains the record and its Merkle path from the sidechain operator, recomputes the root, and compares it with the finalized on-chain value. The chain never sees the record itself.

**Batching.** Fees follow `base_fee + per_record_fee × record_count`. Because the marginal on-chain cost of a checkpoint is essentially constant regardless of how many records it represents (one state write and one signature check), high-volume sources such as IoT fleets can aggregate millions of records into a single checkpoint.

### 5.3 Attestations and disputes (`x/attestor`)

Tier 2 recognizes that many claims about real-world facts cannot be checked by code. Instead, institutional parties with a stake in their reputation make signed claims, and the system provides a way to challenge them.

**Attestors** register with a bond and are activated by governance. Each is authorized for specific schemas only, and signs with ML-DSA-65 keys under its own signature threshold. Attestor signer sets are versioned and rotate the same way as sidechain signer sets: the current signers must approve the new set, and the approval expires at a stated block height. Governance can suspend an attestor and later reinstate it.

**Schemas** are governance-published definitions of exactly what a claim asserts, what it excludes, which data sources it relies on, how long it stays valid, and how long it can be disputed. Schemas are immutable. To change one, governance retires it and publishes a new version, so a reader of an old attestation always knows precisely what was and was not claimed.

**Attestations** bind a claim payload to a specific checkpoint. The checkpoint's hash is part of the signed document, so an attestation cannot reference a nonexistent or future checkpoint, and each (schema, sidechain, sequence, attestor) combination can be attested only once.

**Disputes.** Any account other than the attestor's own operator can challenge an active attestation within its dispute window by posting a bond and an evidence URI.

- If the dispute is **upheld**, the attestor is slashed by a configured fraction of its bond. The challenger recovers its bond and receives a share of the slashed amount, and the remainder is burned. The attestation is marked overturned.
- If the dispute is **dismissed**, the challenger's bond is burned, which discourages frivolous challenges.

**Conflict of interest.** An attestor cannot attest to a sidechain with which it shares an operator or any signer-key address. This check runs at submission time and fails closed.

**Reputation.** Each attestor carries a reputation score (plus one per attestation, minus two per upheld dispute). It is explicitly informational, for explorers and user interfaces only, and never gates consensus-critical logic.

### 5.4 Validity proofs (`x/proofs`)

Tier 3 removes the need to trust anyone's honesty for narrow, mathematically expressible claims. A prover submits a zero-knowledge proof about a specific checkpoint and claim. The chain verifies it synchronously inside the transaction. Either the proof is valid and is recorded, or the transaction fails. There is no dispute window because there is nothing to dispute.

**Binding.** Every proof must be tied to exactly one checkpoint and claim on this chain. The module computes a 32-byte binding from the chain ID, sidechain ID, checkpoint sequence, state root, checkpoint hash and claim ID. The first 16 public inputs of the proof must equal this binding, split into 16-bit limbs, so a valid proof cannot be replayed against a different checkpoint, claim or chain. Further public inputs can be required to equal the checkpoint's ZK-anchor records root, its record count, or a fixed value.

**Verifiers are code, not data.** A verification key is registered for a `(proof_system_id, claim_id)` pair, at genesis or later through governance, but the verification logic itself is compiled into the node binary. Governance cannot make the chain accept a new proof system without a coordinated software upgrade. This is a deliberate safety property: arbitrary verification logic is never accepted as untrusted on-chain data.

**Proof system.** A LucidChain deployment registers one proof system, `plonky3-babybear-v1`, a hash-based STARK with no pairing or elliptic-curve assumption. Section 7 describes it.

**Fault handling.** A panic inside a verifier becomes an ordinary deterministic rejection, so a malformed proof cannot crash block execution. An infrastructure fault is never reported as an invalid proof. During block execution, it halts the affected node rather than letting it diverge from consensus.

**One checkpoint, one record set.** When a ZK anchor is present, the checkpoint's state root must be derived from the anchor and the record count. A proof verified against the anchor is therefore a proof about the same records that the Tier 1 commitment covers. The anchor uses a hash-based scheme, Poseidon2 over the BabyBear field.

**Reference claim: `av-zone`.** The first implemented claim proves that a vehicle's trip stayed inside a zone during a time window, without revealing the positions. The zone and the window are public. The trip appears only as a salted digest, and that digest is pinned to the checkpoint's records root, so a proof is accepted only for the trip the sidechain signed. The proof shows that the committed positions satisfy the claim. It does not show that they came from a real vehicle. That remains the job of a signing device or an attestor.

### 5.5 Shielded transfers (`x/shield`)

Checkpoints keep a sidechain's data private. `x/shield` does the same for value held on LucidChain itself. Users move coins into a shielded pool, where balances exist as encrypted notes instead of public account entries.

**One transaction type.** A single message, `MsgShieldedTransfer`, covers three operations: deposit (public to shielded), private transfer (shielded to shielded) and withdrawal, or unshield (shielded to public). Every transaction consumes two notes and creates two, with dummies filling the gaps, so its shape does not reveal how many real notes are involved.

**How it works.**

- **Commitments.** Each new note is added as a commitment to an append-only Merkle tree of depth 32. The commitment hides the owner and the amount.
- **Nullifiers.** Spending a note publishes its nullifier, a one-time value that cannot be linked to the note by an observer. The chain rejects a nullifier it has already seen, which prevents double spending.
- **Anchors.** A proof refers to a recent tree root. The chain records roots at the end of each block and accepts those in a sliding window (1,000 by default), so a note can be spent from the block after it was created.
- **Proof.** A zero-knowledge proof shows that the spent notes exist, that the spender owns them, that the nullifiers are correct and that value is conserved. It is a hash-based Plonky3 STARK, verified under the same rules as Tier 3 proofs, by its own pinned WebAssembly module.
- **Binding.** The proof is tied to the chain ID, the verifier, the asset, the submitter, the recipient and the note ciphertexts. Nobody who sees the transaction can redirect a withdrawal, swap a ciphertext or replay the proof on another chain.
- **Encryption.** Note contents are encrypted to the recipient with ML-KEM-768 and AES-256-GCM. The chain treats them as opaque bytes, and a wallet finds its notes by scanning.

**Escrow.** Shielded coins are held by the module account, and the recorded pool for each asset must equal the escrow balance. A withdrawal larger than the pool is rejected.

**What is public and what is not.** The asset, the submitting account, any amount entering or leaving the pool, and the recipient of a withdrawal are public. The owners and amounts of notes inside the pool are not, and neither is which note was spent. Privacy therefore depends on how much the pool is used: a deposit followed quickly by a withdrawal of the same amount is easy to link.

**Controls.** Only assets registered in the module's parameters can be shielded, and none is registered by default. Withdrawals to blocked addresses are refused.

**Status.** The module, the prover and a command-line wallet for deposit, scan and withdrawal are implemented. A shielded transaction is about 490 KB, almost all of it proof. The reference wallet does not yet build shielded-to-shielded transfers, which the on-chain message supports.

### 5.6 x402 payments

x402 is an open protocol that lets a client, including an automated agent, pay for a web resource as part of an ordinary HTTP exchange. The server answers a request with status 402 and its payment terms, the client attaches a signed payment, and the server returns the resource once the payment is settled.

LucidChain supports the x402 `exact` scheme through a **facilitator**, an off-chain service that verifies a payment for the seller, broadcasts it and confirms it in a block. The payer signs the complete transaction, so the facilitator cannot change the amount or the recipient.

| Method | What the payer signs | What is public |
| --- | --- | --- |
| `send` | A standard bank transfer to the seller | Payer, seller and amount |
| `unshield` | A withdrawal from the shielded pool to the seller | Submitting account, seller and amount, but not which notes funded it |

- **Replay protection.** Payments are unordered transactions with a short expiry. Each carries a unique payment ID in its memo, and the chain rejects a repeated transaction.
- **Verification.** Before settling, the facilitator checks the network, asset, exact amount, recipient, expiry, key type, signature and balance, and simulates the transaction.
- **Post-quantum payers.** Payers use ML-DSA-65 accounts. A signed `send` payment is roughly 5 to 6 KB and travels in the HTTP header. An `unshield` payment carries a proof, so it is uploaded separately with a short-lived ticket and the header holds only a reference.

The facilitator, a sample paid resource server and end-to-end and negative test scripts are part of the reference code.

## 6. Security Model

**Signatures and replay protection.** Every signed document carries a unique domain prefix, the chain ID and a signer-set version. A signature made for one purpose, chain or key set cannot be valid in another.

**Atomicity.** Handlers for checkpoints, attestations and proofs run in cached contexts. Failed messages leave no partial state. A shielded transfer writes nothing until its proof has verified.

**Cheap checks first.** Handlers run inexpensive validation (tier, size limits, existence) before expensive signature or proof verification, and gas for verification is charged per operation. This limits the cost an attacker can impose with malformed submissions.

**Bond accounting invariant.** The bond held in each module account equals the sum of all recorded bonds, across registrations, upgrades, slashes and exits. Keeper tests assert this after every operation. The shielded pool has a matching rule: the recorded pool equals the escrow balance for every asset.

**No cross-module slashing.** A sidechain's bond can be reduced in only two ways: a governance slash, or a missed-checkpoint penalty under a policy that governance has set. Other modules have no way to do it.

**Exit cooldowns.** Operators cannot withdraw bonds instantly. Sidechain exit uses a cooldown, and attestor exit waits for the longer of the cooldown and the longest dispute window among its schemas, and only once no dispute is open.

**Bounded failure.** Bond returns are processed in isolated contexts, so a bad entry is logged and skipped rather than halting the chain.

**Testing.** The test plan covers unit tests per keeper method, tier-upgrade tests, simulation-based fuzzing of message sequences against invariants, multi-validator integration tests and load tests of the checkpoint path at high record counts. The runbook adds negative tests on a live node. For shielded transfers, a replayed transaction, an altered ciphertext and a random proof must each be rejected while the node keeps producing blocks. For x402, invalid payments must be refused without moving funds.

## 7. Quantum Resistance

LucidChain has one operating mode: post-quantum only. Classical signature algorithms such as secp256k1 and ed25519 are not supported. This section states what that covers and what it does not.

| Area | Post-quantum mechanism |
| --- | --- |
| Validator consensus keys | ML-DSA-65, the only key type allowed in genesis |
| Account keys | ML-DSA-65 for every account: payers, payees, proposers, operators |
| Sidechain and attestor signers | ML-DSA-65, the only type the modules accept by default |
| Validity proofs (Tier 3) | Hash-based STARK, `plonky3-babybear-v1` |
| Shielded transfers | Hash-based STARK, with ML-KEM-768 for note encryption |

ML-DSA-65 and ML-KEM-768 are NIST standards (FIPS 204 and FIPS 203).

**What is not covered.** Node-to-node transport, and anything else outside signatures, keys and proofs, is not claimed to be quantum-resistant.

**How the policy is enforced.** Consensus, sidechain and attestor keys are restricted by chain configuration. For ordinary accounts the rule is currently operational: no classical key may exist in any keyring, genesis account or on-chain account, and one found in an audit is treated as a defect. A chain-level check that refuses classical account keys is not yet in place (Section 11). A node that has ever run with classical keys must start again from a clean home directory with new keys.

**What this costs.** ML-DSA-65 public keys are 1,952 bytes and signatures are 3,309 bytes. Transactions are larger, a signed transaction needs about 1,000,000 gas for signature verification in the reference setup, and the first transaction from an account also writes its public key to state. Checkpoints are capped at 7 signatures and 24,000 signature bytes, which fits seven ML-DSA-65 signatures.

**Hash-based proof verification.** Proofs use Plonky3 over the BabyBear field. The design works as follows:

- **Go validates, Rust decides.** A Go adapter checks and canonicalizes everything it can: the key, the public inputs, the checkpoint binding and the size limits. Only then does it ask an isolated verifier for a verdict: valid, invalid or malformed.
- **Keys are identifiers, not key material.** A verification key is a 32-byte `vk_id` that commits to the circuit, the field, the hash, the FRI parameters, the public-input layout and the verifier version. The parameters live in the pinned verifier image, never in the proof. Each `vk_id` must be on an allowlist compiled into the node binary.
- **One encoding per input.** Public inputs are a count followed by canonical BabyBear field elements, and trailing bytes are rejected. The first 16 elements are the checkpoint binding, split into 16-bit limbs.
- **Pinned verifier image.** The verifier is a single WebAssembly module embedded in the node binary. At startup the node checks its SHA-256 against a pinned hash and refuses to start on a mismatch, so all validators run the identical verifier.
- **Hash-based anchor binding.** A hash-based anchor scheme now binds each proof to the checkpoint's records root. No elliptic-curve construction is involved.
- **Faults are never verdicts.** A trap, timeout, memory-limit breach or instantiation failure is an infrastructure fault that halts the node, as in the existing design. Only the verifier's own answer can reject a proof. Proof size is capped at 524,288 bytes (512 KiB) before the verifier is called, so it cannot be used to amplify load. The largest proof the pinned parameters accept (2^14 trace rows) is about 515,000 bytes, so the cap leaves little headroom.
- **Startup self-check.** At startup the node runs known-answer proofs for every allowlisted `vk_id` through the real module. A genuine proof must verify. The same proof with one byte flipped must not. A changed public value must be rejected as invalid, and a window end outside the statement's time range must be malformed. Anything else stops the node from starting, instead of halting it on the first real proof.

**Transport.** The verifier is compiled to WebAssembly and runs in-process under the wazero runtime. The module's only imports are four stub functions that grant no capability (an empty environment, discarded output, and an exit call that counts as a fault). It has no access to files, clocks, randomness or the network, and the host checks the exact import and export set at startup. The transport caps concurrent calls and guest memory, enforces a per-call execution timeout that excludes time spent queueing, and uses a fresh instance for every call, discarding it afterwards. Shielded transfers use a second module with its own pinned image, runtime instance and startup self-check.

The WebAssembly transport is tested with real proofs at 2^8 and 2^14 rows. The tests confirm that tampered, truncated and padded proofs are deterministic rejections rather than faults, and that a timeout or starved memory is a fault from which the transport recovers.

**What remains before Tier 3 is activated on a live network:**

- **Key metadata.** The number of public values is a constant in the adapter and should be held per `vk_id`.
- **Deterministic limits.** Timeouts are wall-clock, which can differ between validators. Verification cost also needs a deterministic bound (Section 11). The same applies to shielded transfers, whose timeout and memory limits are still placeholders.
- **Gas.** Verification gas must be benchmarked on validator hardware, for both Tier 3 proofs and shielded transfers.

## 8. Economics and Incentives

LucidChain uses a single token, XLCD. It secures the chain, backs every bond and pays for every service. There is no stablecoin and no separate utility token. The base denomination is `uxlcd`: 1 XLCD = 1,000,000 `uxlcd`.

| Use of XLCD | Who uses it |
| --- | --- |
| Validator staking and governance voting power | Validators and delegators |
| Sidechain, attestor and dispute bonds | Sidechain operators, attestors, challengers |
| Checkpoint fees, proof fees and gas | Sidechain operators, provers and other users of the chain |
| x402 payments | Clients, software agents and the services they pay |

Using one token ties demand for the chain's services to the asset that secures it, and keeps fees, bonds and staking in one unit. The trade-off is that XLCD has a market price, so the real-world cost of fees and the real-world value of bonds move with it. Fees and minimum bonds are parameters, and governance can adjust them.

This paper does not specify supply, distribution or pricing.

**Bonds.** Sidechains, attestors and challengers post bonds in XLCD. Bonds make misbehavior costly and spam expensive. A tier minimum set in XLCD can become too small after a price fall, or too large after a rise.

**Slashing.** Slashed sidechain bonds and missed-checkpoint penalties are burned: nobody is paid, and the total supply of XLCD falls by the burned amount. Slashed attestor bonds are split between the successful challenger, as a reward, and a burn.

**Fees.** All fees are paid in XLCD.

- Checkpoint fee: `base_fee + per_record_fee × record_count`. Both default to zero in the reference configuration and are tuned by governance. The per-record component is deliberately a fraction of true per-record cost, because the chain's marginal cost per checkpoint is nearly constant.
- Proof fee: a flat `base_verification_fee`, plus per-registration verification gas that is spent whether or not the proof is valid, which discourages spam.
- Shielded transfers: a fixed verification gas charge, because the proof shape is fixed. A transfer can also pay a fee from the pool to the account that submits it.
- Gas: signature and proof verification gas is parameterized. Current values are placeholders pending benchmarks on validator hardware.

**Bond adequacy.** The tier minimum is checked when a sidechain upgrades, not afterwards. A governance increase of minimums, a slash or a fall in the price of XLCD can leave a sidechain holding less security than its tier implies. Whether to require top-ups, or to express minimums in value terms, is an open design question.

## 9. Governance

Governance is exercised through the standard Cosmos `x/gov` module and is used for:

- activating attestors and, optionally, sidechains,
- publishing and retiring attestation schemas,
- registering and deprecating proof verifiers (limited to proof systems already compiled into the binary),
- suspending, resuming and slashing sidechains,
- setting, or clearing, a missed-checkpoint policy for an individual sidechain,
- suspending and reinstating attestors,
- resolving attestation disputes (by default), and
- updating module parameters, including the list of assets that can be shielded (assets can be added, not removed).

Using governance for dispute resolution is a deliberate interim choice. A decentralized arbitration mechanism involves juror selection, incentive compatibility and evidence handling, and deserves its own specification once there is real dispute volume to learn from. A placeholder would probably have to be redesigned. The resolver address is configurable.

## 10. Use Cases

The following are illustrative. They draw on the examples used in the specification and development guides.

**Business reporting integrity (Tier 1 to 2).** A hospitality platform keeps its transaction ledger private and anchors batches of records every few minutes. A staffed auditor then attests that reported monthly revenue matches the source data, under a schema that also states what the check does not cover (for example, transaction authenticity).

**Identity and KYC evidence (Tier 2).** A certification body attests that a subject passed a KYC check, under a schema with a one-year validity period and an explicit exclusion for sanctions screening. A counterparty can verify who attested, when, against which checkpoint, and whether the attestation was later disputed.

**Provable compliance (Tier 3).** A fleet operator proves, without revealing individual locations, that a batch of records satisfies a geofence condition. The reference tooling demonstrates this with the `av-zone` claim: timestamped positions, committed as a salted digest and proven with a hash-based STARK. AML-style threshold checks are a likely next class of claim.

**High-volume sensor data.** IoT and smart-city sources can aggregate very large numbers of readings at the edge and anchor a single root per interval, with a per-checkpoint limit of one million records in the reference configuration.

**Pay-per-use services and agent payments.** An API, data feed or content server charges per request over x402. A client or software agent pays from an ML-DSA-65 account and receives the resource in the same exchange, without opening an account with the seller. Paying from the shielded pool hides which funds were used.

## 11. Roadmap

The items below follow from the specification's stated plans. They are directions, not dated commitments.

- **Fraud-proof specification** for sidechain slashing, ahead of mainnet.
- **Gas benchmarking** of ML-DSA-65 and proof verification on validator hardware.
- **Tier 3 activation:** per-key public-value counts, deterministic verification bounds and gas benchmarks, then activation on the live network. The hash-based verifier, anchor scheme, 512 KiB proof-size cap and in-process WebAssembly transport are done.
- **Account-key enforcement:** a chain-level rule that accepts only ML-DSA-65 account keys, replacing today's operational policy.
- **Shielded transfers:** shielded-to-shielded transfers in the reference wallet, measured verification limits, and a review of disclosure needs and the regulatory position before any production asset is registered.
- **Attestor operations:** HSM-backed key custody, and an attestor-availability mechanism.
- **Decentralized dispute arbitration,** once dispute volume justifies it.
- **IBC light-client wiring** to let other chains consume checkpoints.
- **Additional proof claims,** driven by demand (geofencing and AML thresholds are the first candidates).

## 12. Conclusion

Private ledgers need public accountability, and public chains do not need to see private data to provide it. LucidChain splits the problem cleanly. A minimal, post-quantum-only public chain finalizes compact commitments, and two optional layers of evidence, staked human attestation and cryptographic proof, can be added per sidechain according to how much assurance its counterparties need. Shielded transfers and x402 payments extend the same approach to value: disclose as little as possible, and prove the rest.

The design is deliberately narrow, and it is candid about its boundaries. The anchor is solid, signatures are post-quantum, and proofs are hash-based. Tier 3 activation, account-key enforcement and several governance and economic parameters are still to be finalized. For organizations that want their records to be verifiable by outsiders without being exposed, that is a coherent and incrementally adoptable foundation.

## Appendix A: Glossary

- **Anchor:** the finalized, on-chain checkpoint that commits to off-chain records.
- **Attestor:** a staked institutional party that signs claims about checkpoints.
- **Binding:** a 32-byte hash that ties a proof to one chain, sidechain, checkpoint and claim.
- **Checkpoint:** a signed commitment to a batch of off-chain records.
- **Facilitator:** an off-chain service that verifies and settles x402 payments for a seller.
- **ML-DSA-65:** a NIST-standardized post-quantum digital signature scheme.
- **ML-KEM-768:** a NIST-standardized post-quantum key-encapsulation scheme, used to encrypt shielded notes.
- **Note:** a shielded coin, stored on-chain only as a commitment and a ciphertext.
- **Nullifier:** a one-time value published when a note is spent, which prevents spending it twice.
- **Schema:** an immutable, governance-approved definition of what an attestation claims and excludes.
- **Shielded pool:** the coins held by `x/shield` on behalf of note owners.
- **Sidechain:** a private chain that registers with LucidChain and publishes checkpoints.
- **STARK:** a type of zero-knowledge-capable proof whose security rests on hash functions.
- **State root:** the Merkle or binding hash committed in a checkpoint.
- **Strike:** a recorded missed checkpoint.
- **vk\_id:** a 32-byte identifier for a verification key in the hash-based verifier. It commits to the circuit, parameters and verifier version.
- **x402:** an open protocol for paying for web resources over HTTP.
- **XLCD:** the chain's only token, used for staking, bonds, governance, fees and payments. Its base unit is `uxlcd`.
- **ZK anchor:** an optional commitment inside a checkpoint that validity proofs bind to.

## Appendix B: Reference Parameters (Draft)

| Parameter | Reference value | Note |
| --- | --- | --- |
| Max records per checkpoint | 1,000,000 | Governance-tunable |
| Max signatures per checkpoint | 7 | Sized for ML-DSA-65 |
| Max signature bytes per checkpoint | 24,000 | 7 × 3,309 = 23,163 bytes, plus headroom |
| Max data pointer size | 256 bytes |  |
| State root size limit | 64 bytes | Normally 32 |
| Allowed signer key type | ML-DSA-65 | Sidechain and attestor signers |
| Signature verification gas | 50,000 | Per checkpoint signature, placeholder |
| Missed-checkpoint grace | 1 hour | The development runbook uses 30 seconds |
| Maximum block gap before deadlines reset | 600 seconds | Protects sidechains from chain outages |
| Sidechain exit cooldown | 14 days | Reference configuration |
| Example tier bonds | 1,000,000 / 5,000,000 / 10,000,000 `uxlcd` (1 / 5 / 10 XLCD) | Illustrative |
| Max proof size | 524,288 bytes (512 KiB) | Tier 3 proofs and shielded transfers |
| Shielded note tree depth | 32 |  |
| Shielded anchor window | 1,000 block-end roots | Governance-tunable |
| Shielded transfer gas | 3,000,000 plus 200,000 per new note | Placeholder, two new notes per transfer |