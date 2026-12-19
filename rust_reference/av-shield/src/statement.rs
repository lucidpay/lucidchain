//! The public statement of one shielded transaction (shield, transfer or unshield: one circuit).
//!
//! A proof of this statement says: *there exist* N_IN input notes and N_OUT output notes, hidden
//! from the verifier, such that
//!   1. each input is either a dummy (value 0, no membership check) or a real note whose
//!      commitment is a leaf of the tree with root `anchor`;
//!   2. the prover knows the secret key of every input (pk = H_PK(sk) is inside its commitment),
//!      and `nullifiers[i] = H_NF(sk_i, rho_i)`;
//!   3. output j is a note whose rho is `nullifiers[j]` (unique by construction, so no two notes
//!      ever share a commitment or a nullifier) and whose commitment is `cm_out[j]`;
//!   4. over the integers: sum(in) + v_pub_in = sum(out) + v_pub_out + fee, every value < 2^64;
//!   5. every note in the transaction is of the public `asset`.
//!
//! It says NOTHING about who may submit it or where the fee goes. Both belong in `binding`:
//! the chain computes a hash over (chain_id, nullifiers, cm_out, note ciphertexts, fee, fee
//! recipient, ...) and the proof is tied to it as a public input. p3-uni-stark absorbs the
//! public values into the Fiat-Shamir transcript, so changing any limb invalidates the proof
//! (pin that with a test once the prover exists).
//!
//! Public values (all canonical BabyBear elements), NUM_PUBLIC_VALUES = 69:
//!   0..16     binding limbs, 16 x 16 bits, least significant first (same split as av-zone)
//!   16        asset
//!   17..25    anchor (Merkle root)
//!   25..41    nullifiers, N_IN x 8
//!   41..57    output commitments, N_OUT x 8
//!   57..61    v_pub_in   (4 x 16-bit limbs): transparent value entering the pool
//!   61..65    v_pub_out  (4 x 16-bit limbs): transparent value leaving the pool
//!   65..69    fee        (4 x 16-bit limbs)
//!
//! Rules every verifier enforces on the public values (`Statement::from_values`), because the
//! AIR is only sound for statements that pass them:
//!   * canonical elements; 16-bit limbs where limbs are expected;
//!   * nullifiers pairwise distinct (a note cannot be spent twice inside one transaction);
//!   * output commitments pairwise distinct;
//!   * at most one of v_pub_in / v_pub_out is nonzero: only the net transparent flow is public.
//!
//! Go's PQPublicInputs / maxPQPublicValues (currently 64) must be raised to at least 69.

pub use crate::hash::{Digest, MODULUS};
use crate::hash::{amount_to_limbs, is_canonical, limbs_to_amount, AMOUNT_LIMBS, DIGEST_ELEMS};

pub const N_IN: usize = 2;
pub const N_OUT: usize = 2;
pub const TREE_DEPTH: usize = 32;
pub const BINDING_LIMBS: usize = 16;

pub const PV_BINDING: usize = 0;
pub const PV_ASSET: usize = PV_BINDING + BINDING_LIMBS;
pub const PV_ANCHOR: usize = PV_ASSET + 1;
pub const PV_NF: usize = PV_ANCHOR + DIGEST_ELEMS;
pub const PV_CM_OUT: usize = PV_NF + N_IN * DIGEST_ELEMS;
pub const PV_V_IN: usize = PV_CM_OUT + N_OUT * DIGEST_ELEMS;
pub const PV_V_OUT: usize = PV_V_IN + AMOUNT_LIMBS;
pub const PV_FEE: usize = PV_V_OUT + AMOUNT_LIMBS;
pub const NUM_PUBLIC_VALUES: usize = PV_FEE + AMOUNT_LIMBS;

/// Output rho is the nullifier of the input with the same index, so there must be no more
/// outputs than inputs.
const _: () = assert!(N_OUT <= N_IN);
const _: () = assert!(NUM_PUBLIC_VALUES == 69);

/// Permutations the AIR needs (one per row): per input pk (1) + cm (3) + nf (2) + path (TREE_DEPTH),
/// per output cm (3). 82 of the 256 rows that the hiding budget forces anyway: the rest is padding.
pub const PERMS_PER_INPUT: usize = 1 + 3 + 2 + TREE_DEPTH;
pub const PERMS_PER_OUTPUT: usize = 3;
pub const NUM_PERMS: usize = N_IN * PERMS_PER_INPUT + N_OUT * PERMS_PER_OUTPUT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub binding: [u32; BINDING_LIMBS],
    pub asset: u32,
    pub anchor: Digest,
    pub nullifiers: [Digest; N_IN],
    pub cm_out: [Digest; N_OUT],
    pub v_pub_in: u64,
    pub v_pub_out: u64,
    pub fee: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementError {
    WrongLength,
    NotCanonical,
    BindingLimbTooLarge,
    AmountLimbTooLarge,
    DuplicateNullifier,
    DuplicateCommitment,
    BothPublicFlows,
}

fn digest_at(v: &[u32], at: usize) -> Digest {
    let mut d = [0u32; DIGEST_ELEMS];
    d.copy_from_slice(&v[at..at + DIGEST_ELEMS]);
    d
}

fn amount_at(v: &[u32], at: usize) -> Result<u64, StatementError> {
    let mut l = [0u32; AMOUNT_LIMBS];
    l.copy_from_slice(&v[at..at + AMOUNT_LIMBS]);
    limbs_to_amount(&l).ok_or(StatementError::AmountLimbTooLarge)
}

impl Statement {
    /// Parses and fully validates public values. Every verifier must run this first.
    pub fn from_values(v: &[u32]) -> Result<Self, StatementError> {
        if v.len() != NUM_PUBLIC_VALUES {
            return Err(StatementError::WrongLength);
        }
        if !is_canonical(v) {
            return Err(StatementError::NotCanonical);
        }
        let mut binding = [0u32; BINDING_LIMBS];
        binding.copy_from_slice(&v[..BINDING_LIMBS]);
        if binding.iter().any(|&x| x >= 1 << 16) {
            return Err(StatementError::BindingLimbTooLarge);
        }
        let nullifiers: [Digest; N_IN] = core::array::from_fn(|i| digest_at(v, PV_NF + i * DIGEST_ELEMS));
        let cm_out: [Digest; N_OUT] = core::array::from_fn(|j| digest_at(v, PV_CM_OUT + j * DIGEST_ELEMS));
        for i in 0..N_IN {
            for k in i + 1..N_IN {
                if nullifiers[i] == nullifiers[k] {
                    return Err(StatementError::DuplicateNullifier);
                }
            }
        }
        for i in 0..N_OUT {
            for k in i + 1..N_OUT {
                if cm_out[i] == cm_out[k] {
                    return Err(StatementError::DuplicateCommitment);
                }
            }
        }
        let (v_pub_in, v_pub_out, fee) = (amount_at(v, PV_V_IN)?, amount_at(v, PV_V_OUT)?, amount_at(v, PV_FEE)?);
        if v_pub_in != 0 && v_pub_out != 0 {
            return Err(StatementError::BothPublicFlows);
        }
        Ok(Self {
            binding,
            asset: v[PV_ASSET],
            anchor: digest_at(v, PV_ANCHOR),
            nullifiers,
            cm_out,
            v_pub_in,
            v_pub_out,
            fee,
        })
    }

    pub fn to_values(&self) -> Vec<u32> {
        let mut v = Vec::with_capacity(NUM_PUBLIC_VALUES);
        v.extend_from_slice(&self.binding);
        v.push(self.asset);
        v.extend_from_slice(&self.anchor);
        for nf in &self.nullifiers {
            v.extend_from_slice(nf);
        }
        for cm in &self.cm_out {
            v.extend_from_slice(cm);
        }
        for a in [self.v_pub_in, self.v_pub_out, self.fee] {
            v.extend_from_slice(&amount_to_limbs(a));
        }
        v
    }
}
