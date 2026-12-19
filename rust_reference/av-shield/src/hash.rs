//! Domain-separated Poseidon2 hashing (BabyBear, width 16, rate 8, capacity 8) for the shielded pool.
//!
//! Same permutation and sponge conventions as av-zone's `commit.rs`, so the same
//! `Poseidon2Air` + `SubBuilder` machinery proves every hash here, one permutation per row.
//!
//!   fresh(domain, cap) : rate = 0; capacity[0] = domain; capacity[1..8] = cap (zero-padded)
//!   absorb(block)      : rate += block; state = Poseidon2(state)
//!   digest             : state[0..8]
//!
//! Every hash below is a fixed number of permutations, so row counts are static.
//!
//!   pk    = H_PK  (sk)                      1 perm   sk: 8 elements in the rate
//!   cm    = H_NOTE(pk | rho | v,asset,rand) 3 perms  rand[0..7] in capacity, rand[7..10] in block 3
//!   nf    = H_NF  (sk | rho)                2 perms
//!   node  = Poseidon2(left | right)[0..8]   1 perm   full-state compression, as Plonky3's
//!                                                    TruncatedPermutation (no room for a tag)
//!
//! Security notes (for the audit):
//!  * Digests are 8 BabyBear elements (~248 bits): ~124-bit classical collision resistance. That is
//!    the ceiling for supply integrity (a commitment collision lets value be inflated).
//!  * Secrets are 8 elements (sk) and 10 elements (note randomness): >= 248 bits, so Grover search
//!    still leaves >= 2^124 work.
//!  * Tree nodes are untagged. Safe here because the depth is fixed, leaves are outputs of the
//!    tagged note sponge, and a path must have exactly TREE_DEPTH steps. Flagged for review.

use std::sync::OnceLock;

use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

pub const STATE_WIDTH: usize = 16;
pub const RATE: usize = 8;
pub const DIGEST_ELEMS: usize = 8;
pub const SK_ELEMS: usize = 8;
/// Note randomness held in capacity[1..8].
pub const CAP_RAND_ELEMS: usize = STATE_WIDTH - RATE - 1;
/// Extra randomness in the three spare rate slots of the last note block (free: no extra permutation).
pub const RATE_RAND_ELEMS: usize = 3;
pub const NOTE_RAND_ELEMS: usize = CAP_RAND_ELEMS + RATE_RAND_ELEMS; // 10, about 310 bits
pub const AMOUNT_LIMBS: usize = 4;
pub const LIMB_BITS: usize = 16;

/// BabyBear modulus. Every value that enters a hash or a public input must be below it.
pub const MODULUS: u32 = 2_013_265_921;

// Domain tags ("AVS" + id), all below the modulus and pairwise distinct.
pub const DOM_PK: u32 = 0x4156_5301;
pub const DOM_NOTE: u32 = 0x4156_5302;
pub const DOM_NF: u32 = 0x4156_5303;

pub type Digest = [u32; DIGEST_ELEMS];
pub type SecretKey = [u32; SK_ELEMS];
pub type NoteRand = [u32; NOTE_RAND_ELEMS];
pub const ZERO_DIGEST: Digest = [0; DIGEST_ELEMS];

type State = [BabyBear; STATE_WIDTH];

pub fn is_canonical(xs: &[u32]) -> bool {
    xs.iter().all(|&x| x < MODULUS)
}

fn perm() -> &'static impl Permutation<[BabyBear; STATE_WIDTH]> {
    static P: OnceLock<p3_baby_bear::Poseidon2BabyBear<STATE_WIDTH>> = OnceLock::new();
    P.get_or_init(default_babybear_poseidon2_16)
}

fn fresh(domain: u32) -> State {
    let mut s = [BabyBear::ZERO; STATE_WIDTH];
    s[RATE] = BabyBear::from_u32(domain);
    s
}

fn absorb(state: &mut State, block: &[u32; RATE]) {
    for (a, &b) in state[..RATE].iter_mut().zip(block) {
        *a += BabyBear::from_u32(b);
    }
    perm().permute_mut(state);
}

fn digest(state: &State) -> Digest {
    let mut out = [0u32; DIGEST_ELEMS];
    for (o, e) in out.iter_mut().zip(state.iter()) {
        *o = e.as_canonical_u32();
    }
    out
}

/// Value as four 16-bit limbs, least significant first.
pub fn amount_to_limbs(v: u64) -> [u32; AMOUNT_LIMBS] {
    core::array::from_fn(|j| ((v >> (LIMB_BITS * j)) & 0xffff) as u32)
}

pub fn limbs_to_amount(l: &[u32; AMOUNT_LIMBS]) -> Option<u64> {
    if l.iter().any(|&x| x >= 1 << LIMB_BITS) {
        return None;
    }
    Some(l.iter().enumerate().fold(0u64, |acc, (j, &x)| acc | (x as u64) << (LIMB_BITS * j)))
}

/// Owner key: pk = H_PK(sk).
pub fn derive_pk(sk: &SecretKey) -> Digest {
    let mut s = fresh(DOM_PK);
    absorb(&mut s, sk);
    digest(&s)
}

/// Note commitment. `asset` is public in every transaction and shared by all notes in it.
pub fn note_commitment(pk: &Digest, value: u64, asset: u32, rho: &Digest, rand: &NoteRand) -> Digest {
    note_commitment_limbs(pk, &amount_to_limbs(value), asset, rho, rand)
}

/// Same, over explicit limbs. Honest code uses `note_commitment`; this exists so tests can build
/// the commitment an attacker with out-of-range limbs would publish.
pub fn note_commitment_limbs(
    pk: &Digest,
    limbs: &[u32; AMOUNT_LIMBS],
    asset: u32,
    rho: &Digest,
    rand: &NoteRand,
) -> Digest {
    let mut s = fresh(DOM_NOTE);
    for (d, &x) in s[RATE + 1..].iter_mut().zip(&rand[..CAP_RAND_ELEMS]) {
        *d = BabyBear::from_u32(x);
    }
    absorb(&mut s, pk);
    absorb(&mut s, rho);
    let mut b3 = [0u32; RATE];
    b3[..AMOUNT_LIMBS].copy_from_slice(limbs);
    b3[AMOUNT_LIMBS] = asset;
    b3[AMOUNT_LIMBS + 1..].copy_from_slice(&rand[CAP_RAND_ELEMS..]);
    absorb(&mut s, &b3);
    digest(&s)
}

/// Nullifier: nf = H_NF(sk | rho). Unique per note because rho is unique (see model.rs).
pub fn nullifier(sk: &SecretKey, rho: &Digest) -> Digest {
    let mut s = fresh(DOM_NF);
    absorb(&mut s, sk);
    absorb(&mut s, rho);
    digest(&s)
}

/// Merkle node: first 8 outputs of the permutation of (left | right).
pub fn compress(left: &Digest, right: &Digest) -> Digest {
    let mut s = [BabyBear::ZERO; STATE_WIDTH];
    for (a, &b) in s[..DIGEST_ELEMS].iter_mut().zip(left) {
        *a = BabyBear::from_u32(b);
    }
    for (a, &b) in s[DIGEST_ELEMS..].iter_mut().zip(right) {
        *a = BabyBear::from_u32(b);
    }
    perm().permute_mut(&mut s);
    digest(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SK: SecretKey = [1, 2, 3, 4, 5, 6, 7, 8];
    const RHO: Digest = [11, 12, 13, 14, 15, 16, 17, 18];
    const RAND: NoteRand = [21, 22, 23, 24, 25, 26, 27, 28, 29, 30];

    #[test]
    fn domain_tags_are_canonical_and_distinct() {
        assert!(is_canonical(&[DOM_PK, DOM_NOTE, DOM_NF]));
        assert!(DOM_PK != DOM_NOTE && DOM_PK != DOM_NF && DOM_NOTE != DOM_NF);
    }

    #[test]
    fn same_input_under_different_domains_differs() {
        // pk = H_PK(sk) and the first nullifier block both absorb sk; only the tag keeps them apart.
        let pk = derive_pk(&SK);
        let mut s = fresh(DOM_NF);
        absorb(&mut s, &SK);
        assert_ne!(pk, digest(&s));
        assert_ne!(nullifier(&SK, &RHO), pk);
    }

    #[test]
    fn note_commitment_depends_on_every_field() {
        let pk = derive_pk(&SK);
        let base = note_commitment(&pk, 5, 1, &RHO, &RAND);
        let mut pk2 = pk;
        pk2[0] ^= 1;
        assert_ne!(base, note_commitment(&pk2, 5, 1, &RHO, &RAND));
        assert_ne!(base, note_commitment(&pk, 6, 1, &RHO, &RAND));
        assert_ne!(base, note_commitment(&pk, 5 + (1 << 63), 1, &RHO, &RAND));
        assert_ne!(base, note_commitment(&pk, 5, 2, &RHO, &RAND));
        let mut rho2 = RHO;
        rho2[7] += 1;
        assert_ne!(base, note_commitment(&pk, 5, 1, &rho2, &RAND));
        for i in 0..NOTE_RAND_ELEMS {
            let mut r = RAND;
            r[i] += 1;
            assert_ne!(base, note_commitment(&pk, 5, 1, &RHO, &r), "rand[{i}] does not matter");
        }
    }

    #[test]
    fn nullifier_depends_on_sk_and_rho() {
        let base = nullifier(&SK, &RHO);
        let mut sk2 = SK;
        sk2[7] += 1;
        let mut rho2 = RHO;
        rho2[0] += 1;
        assert_ne!(base, nullifier(&sk2, &RHO));
        assert_ne!(base, nullifier(&SK, &rho2));
    }

    #[test]
    fn compress_is_ordered() {
        let (a, b) = ([1u32; 8], [2u32; 8]);
        assert_ne!(compress(&a, &b), compress(&b, &a));
    }

    #[test]
    fn amount_limbs_round_trip() {
        for v in [0u64, 1, 0xffff, 0x1_0000, u64::MAX, 0x0123_4567_89ab_cdef] {
            assert_eq!(limbs_to_amount(&amount_to_limbs(v)), Some(v));
        }
        assert_eq!(limbs_to_amount(&[1 << 16, 0, 0, 0]), None);
    }

    /// Known answers for the Go port (hash, tree) and the AIR. Any change here changes the vk_id.
    /// Inputs: SK, RHO, RAND above; note value 5, asset 1; node = compress(RHO, pk).
    const KAT_PK: Digest = [321859570, 1538464872, 1051911368, 1200107489, 1948552753, 834593280, 1720972006, 1185051296];
    const KAT_CM: Digest = [1961785245, 1569181139, 1653362951, 1291979543, 561627228, 1832239701, 565104843, 1603162131];
    const KAT_NF: Digest = [1677154158, 352795829, 822030736, 305751121, 807805123, 393623291, 1939762237, 1963270819];
    const KAT_NODE: Digest = [492048464, 957876581, 320475571, 999460487, 445725888, 614870340, 198459373, 206981892];

    #[test]
    fn known_answers() {
        let pk = derive_pk(&SK);
        assert_eq!(pk, KAT_PK);
        assert_eq!(note_commitment(&pk, 5, 1, &RHO, &RAND), KAT_CM);
        assert_eq!(nullifier(&SK, &RHO), KAT_NF);
        assert_eq!(compress(&RHO, &pk), KAT_NODE);
    }
}
