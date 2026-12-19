//! The pinned proof system configuration for the shielded-pool statement. Everything in this
//! file is part of the vk_id: changing any constant changes the identity of the verifier.
//!
//! Deliberately a copy of av-zone's configuration, not a shared crate: the two statements must
//! be upgradeable independently, so neither may share consensus parameters with the other.
//!
//!  * Hash-based commitments only (FRI over Merkle trees): no pairings, no elliptic curves.
//!  * Keccak-256 for Merkle trees and Fiat-Shamir.
//!  * Hiding FRI (zero-knowledge): salted leaves, randomised trace and quotient. The PROVER must
//!    supply real entropy; the verifier never uses it.
//!  * BabyBear with a degree-5 extension as the challenge field (~155 bits).
//!  * The trace height is FIXED (LOG_ROWS): every shielded proof has the same shape and size, so
//!    proof size cannot fingerprint a transaction.

use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeField32;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::air::{ShieldAir, LOG_ROWS};
use crate::hash::{DOM_NF, DOM_NOTE, DOM_PK};
use crate::statement::*;

pub type Val = BabyBear;
/// Challenge field degree. Degree 4 (~124 bits) caps the estimated security at ~111 bits however many
/// FRI queries are used; degree 5 (~155 bits) lifts the cap, so the pinned shape reaches 128.
pub const EXT_DEGREE: usize = 5;
pub type Challenge = BinomialExtensionField<Val, EXT_DEGREE>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    4,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

// ---- pinned FRI parameters ----
pub const LOG_BLOWUP: usize = 3;
pub const LOG_FINAL_POLY_LEN: usize = 0;
pub const MAX_LOG_ARITY: usize = 1;
pub const NUM_QUERIES: usize = 100;
pub const BATCH_POW_BITS: usize = 10;
pub const COMMIT_POW_BITS: usize = 0;
pub const QUERY_POW_BITS: usize = 20;
pub const NUM_RANDOM_CODEWORDS: usize = EXT_DEGREE; // the hiding PCS needs at least the extension degree

/// Hard cap on proof bytes accepted before any decoding.
pub const MAX_PROOF_BYTES: usize = 512 * 1024;

/// The hiding PCS needs at least this many rows to hide everything the verifier learns.
pub const fn min_rows_for_zk(num_queries: usize) -> usize {
    (2 * (EXT_DEGREE * 2 + num_queries)).next_power_of_two()
}
const _: () = assert!((1 << LOG_ROWS) >= min_rows_for_zk(NUM_QUERIES));

pub fn fri_params(mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: BATCH_POW_BITS,
        commit_proof_of_work_bits: COMMIT_POW_BITS,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs,
    }
}

/// Builds the configuration. `entropy` seeds the zero-knowledge randomness and MUST come from the
/// operating system's CSPRNG when proving. Verification never consumes it.
pub fn make_config(entropy: &[u8; 64]) -> Config {
    let byte_hash = ByteHash {};
    let u64_hash = U64Hash::new(KeccakF {});
    let field_hash = FieldHash::new(u64_hash);
    let compress = Compress::new(u64_hash);

    let mut seed_a = [0u8; 32];
    let mut seed_b = [0u8; 32];
    seed_a.copy_from_slice(&entropy[..32]);
    seed_b.copy_from_slice(&entropy[32..]);

    let val_mmcs = ValMmcs::new(field_hash, compress, 0, StdRng::from_seed(seed_a));
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_params(challenge_mmcs),
        NUM_RANDOM_CODEWORDS,
        StdRng::from_seed(seed_b),
    );
    Config::new(pcs, Challenger::from_hasher(vec![], byte_hash))
}

pub fn verifier_config() -> Config {
    make_config(&[0u8; 64])
}

/// Bump `VERSION` whenever the AIR's constraints change. The row program (the periodic columns)
/// and every numeric constant are folded into the vk_id automatically.
pub const VERSION: &str = "av-shield.stage2.v1";

/// Hash of the fixed row program, so editing the layout cannot leave the vk_id unchanged.
pub fn program_hash() -> String {
    use p3_air::BaseAir;
    let mut bytes = Vec::new();
    for col in BaseAir::<Val>::periodic_columns(&ShieldAir).iter() {
        bytes.extend_from_slice(&(col.len() as u32).to_le_bytes());
        for v in col {
            bytes.extend_from_slice(&v.as_canonical_u32().to_le_bytes());
        }
    }
    ByteHash {}.hash_iter(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn vk_descriptor() -> String {
    format!(
        "{VERSION}|p3=0.8.0|field=babybear|challenge=ext{EXT_DEGREE}|hash=keccak256|zk=hiding({NUM_RANDOM_CODEWORDS})\
|n_in={N_IN}|n_out={N_OUT}|depth={TREE_DEPTH}|binding_limbs={BINDING_LIMBS}|public_values={NUM_PUBLIC_VALUES}\
|cols={}|perms={NUM_PERMS}|rows=2^{LOG_ROWS}|program={}\
|dom(pk={DOM_PK},note={DOM_NOTE},nf={DOM_NF})\
|hash=poseidon2-babybear16(rf={},rp={},rc=plonky3-default,rate={},digest={})\
|fri(log_blowup={LOG_BLOWUP},final={LOG_FINAL_POLY_LEN},arity={MAX_LOG_ARITY},queries={NUM_QUERIES},\
batch_pow={BATCH_POW_BITS},commit_pow={COMMIT_POW_BITS},query_pow={QUERY_POW_BITS})|max_proof={MAX_PROOF_BYTES}",
        crate::air::WIDTH,
        program_hash(),
        crate::air::P2_HALF * 2,
        crate::air::P2_PARTIAL,
        crate::hash::RATE,
        crate::hash::DIGEST_ELEMS,
    )
}

pub fn vk_id() -> [u8; 32] {
    ByteHash {}.hash_iter(vk_descriptor().bytes())
}

/// Candidate or pinned FRI shape, for the security estimator.
#[derive(Clone, Copy, Debug)]
pub struct FriShape {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub batch_pow: usize,
    pub commit_pow: usize,
    pub query_pow: usize,
}

pub const PINNED: FriShape = FriShape {
    log_blowup: LOG_BLOWUP,
    num_queries: NUM_QUERIES,
    batch_pow: BATCH_POW_BITS,
    commit_pow: COMMIT_POW_BITS,
    query_pow: QUERY_POW_BITS,
};

/// (proven_bits, conjectured_bits) from Plonky3's own estimator for a FRI shape.
pub fn security_report(shape: FriShape) -> (usize, usize) {
    security_report_ext::<Challenge>(shape, 31 * EXT_DEGREE)
}

/// Same estimate for another challenge field (`field_bits` = its size in bits).
pub fn security_report_ext<EF: p3_field::ExtensionField<Val>>(shape: FriShape, field_bits: usize) -> (usize, usize) {
    use p3_air::symbolic::AirLayout;
    use p3_field::coset::TwoAdicMultiplicativeCoset;
    use p3_field::PrimeCharacteristicRing;
    use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};

    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(
        FieldHash::new(u64_hash),
        Compress::new(u64_hash),
        0,
        StdRng::from_seed([0; 32]),
    );
    let fri = FriParameters {
        log_blowup: shape.log_blowup,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: shape.num_queries,
        batch_proof_of_work_bits: shape.batch_pow,
        commit_proof_of_work_bits: shape.commit_pow,
        query_proof_of_work_bits: shape.query_pow,
        mmcs: ChallengeMmcs::new(val_mmcs),
    };
    let air = ShieldAir;
    let params = StarkSecurityParams::from_air::<Val, EF, _>(
        fri.security_regime(),
        &air,
        AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, LOG_ROWS).unwrap(),
        field_bits,
        128, // collision resistance of the Merkle hash, in bits (classical)
        2,   // the AIR reads the current and next row
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        fri.grinding_sites(),
    );
    let degree_bits = LOG_ROWS + 1;
    (
        ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits(),
        ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits,
    )
}
