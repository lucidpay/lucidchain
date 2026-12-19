//! Plain-integer reference model of what the AIR will prove, plus the witness types.
//! It is the oracle the AIR is tested against, and what a wallet uses to refuse to build a
//! proof for a transaction that violates the statement.

use crate::hash::{
    derive_pk, is_canonical, note_commitment, nullifier, Digest, NoteRand, SecretKey, ZERO_DIGEST,
};
use crate::statement::*;
use crate::tree::root_from_path;

#[derive(Debug, Clone)]
pub struct InputNote {
    pub sk: SecretKey,
    pub rho: Digest,
    pub value: u64,
    pub rand: NoteRand,
    /// false: a dummy. Its value must be 0 and its membership is not checked. Its nullifier is
    /// still published, so dummies are indistinguishable from real inputs. Use a fresh random sk.
    pub real: bool,
    pub index: u64,
    pub path: [Digest; TREE_DEPTH],
}

impl InputNote {
    pub fn dummy(sk: SecretKey, rho: Digest, rand: NoteRand) -> Self {
        Self { sk, rho, value: 0, rand, real: false, index: 0, path: [ZERO_DIGEST; TREE_DEPTH] }
    }
}

#[derive(Debug, Clone)]
pub struct OutputNote {
    /// Recipient's owner key (from their address). A zero-value output to a random pk is a dummy.
    pub pk: Digest,
    pub value: u64,
    pub rand: NoteRand,
}

#[derive(Debug, Clone)]
pub struct Witness {
    pub inputs: [InputNote; N_IN],
    pub outputs: [OutputNote; N_OUT],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// A witness value is not below the field modulus (it would alias another value in the AIR).
    NonCanonicalWitness,
    DummyHasValue { index: usize },
    NullifierMismatch { index: usize },
    IndexOutOfRange { index: usize },
    NotInTree { index: usize },
    CommitmentMismatch { index: usize },
    Unbalanced,
}

/// Public values a wallet must publish for this witness (nullifiers and output commitments are
/// derived, never chosen).
pub fn build_statement(
    binding: [u32; BINDING_LIMBS],
    asset: u32,
    anchor: Digest,
    v_pub_in: u64,
    v_pub_out: u64,
    fee: u64,
    w: &Witness,
) -> Statement {
    let nullifiers = core::array::from_fn(|i| nullifier(&w.inputs[i].sk, &w.inputs[i].rho));
    let cm_out = core::array::from_fn(|j| {
        let o = &w.outputs[j];
        note_commitment(&o.pk, o.value, asset, &nullifiers[j], &o.rand)
    });
    Statement { binding, asset, anchor, nullifiers, cm_out, v_pub_in, v_pub_out, fee }
}

fn witness_is_canonical(w: &Witness) -> bool {
    w.inputs.iter().all(|n| {
        is_canonical(&n.sk) && is_canonical(&n.rho) && is_canonical(&n.rand) && n.path.iter().all(|d| is_canonical(d))
    }) && w.outputs.iter().all(|o| is_canonical(&o.pk) && is_canonical(&o.rand))
}

pub fn check_transfer(st: &Statement, w: &Witness) -> Result<(), Violation> {
    if !witness_is_canonical(w) {
        return Err(Violation::NonCanonicalWitness);
    }
    let mut total_in: u128 = st.v_pub_in as u128;
    for (i, n) in w.inputs.iter().enumerate() {
        if !n.real && n.value != 0 {
            return Err(Violation::DummyHasValue { index: i });
        }
        if nullifier(&n.sk, &n.rho) != st.nullifiers[i] {
            return Err(Violation::NullifierMismatch { index: i });
        }
        if n.real {
            if n.index >> TREE_DEPTH != 0 {
                return Err(Violation::IndexOutOfRange { index: i });
            }
            let cm = note_commitment(&derive_pk(&n.sk), n.value, st.asset, &n.rho, &n.rand);
            if root_from_path(&cm, n.index, &n.path) != st.anchor {
                return Err(Violation::NotInTree { index: i });
            }
        }
        total_in += n.value as u128;
    }
    let mut total_out: u128 = st.v_pub_out as u128 + st.fee as u128;
    for (j, o) in w.outputs.iter().enumerate() {
        // rho of output j is the nullifier of input j
        if note_commitment(&o.pk, o.value, st.asset, &st.nullifiers[j], &o.rand) != st.cm_out[j] {
            return Err(Violation::CommitmentMismatch { index: j });
        }
        total_out += o.value as u128;
    }
    if total_in != total_out {
        return Err(Violation::Unbalanced);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Tree;

    const ASSET: u32 = 1;
    const BINDING: [u32; BINDING_LIMBS] = [7; BINDING_LIMBS];

    fn sk(seed: u32) -> SecretKey {
        core::array::from_fn(|i| seed * 1000 + i as u32 + 1)
    }
    fn rnd(seed: u32) -> NoteRand {
        core::array::from_fn(|i| seed * 1000 + 500 + i as u32)
    }
    fn dg(seed: u32) -> Digest {
        core::array::from_fn(|i| seed * 1000 + 900 + i as u32)
    }

    /// Adds a note owned by `sk` to the tree and returns the spendable input.
    fn fund(t: &mut Tree, owner: &SecretKey, value: u64, seed: u32) -> InputNote {
        let (rho, rand) = (dg(seed), rnd(seed));
        let cm = note_commitment(&derive_pk(owner), value, ASSET, &rho, &rand);
        let index = t.append(cm);
        let mut path = [ZERO_DIGEST; TREE_DEPTH];
        path.copy_from_slice(&t.auth_path(index));
        InputNote { sk: *owner, rho, value, rand, real: true, index, path }
    }

    /// Refresh a note's path after later appends (the tree root changed).
    fn refresh(t: &Tree, n: &mut InputNote) {
        n.path.copy_from_slice(&t.auth_path(n.index));
    }

    fn out(pk: Digest, value: u64, seed: u32) -> OutputNote {
        OutputNote { pk, value, rand: rnd(seed) }
    }

    fn world() -> (Tree, SecretKey, SecretKey, InputNote, InputNote) {
        let (alice, bob) = (sk(1), sk(2));
        let mut t = Tree::new(TREE_DEPTH);
        let mut a = fund(&mut t, &alice, 70, 11);
        let mut b = fund(&mut t, &alice, 30, 12);
        refresh(&t, &mut a);
        refresh(&t, &mut b);
        (t, alice, bob, a, b)
    }

    fn transfer_fixture() -> (Statement, Witness, Tree, SecretKey, SecretKey) {
        let (t, alice, bob, a, b) = world();
        // 100 in = 60 to Bob + 38 change + 2 fee
        let w = Witness {
            inputs: [a, b],
            outputs: [out(derive_pk(&bob), 60, 21), out(derive_pk(&alice), 38, 22)],
        };
        let st = build_statement(BINDING, ASSET, t.root(), 0, 0, 2, &w);
        (st, w, t, alice, bob)
    }

    #[test]
    fn counts() {
        assert_eq!(NUM_PUBLIC_VALUES, 69);
        assert_eq!(NUM_PERMS, 82);
    }

    #[test]
    fn private_transfer_is_accepted_and_round_trips() {
        let (st, w, ..) = transfer_fixture();
        assert_eq!(check_transfer(&st, &w), Ok(()));
        assert_eq!(Statement::from_values(&st.to_values()), Ok(st));
    }

    #[test]
    fn shield_with_dummy_inputs() {
        let (t, alice, ..) = world();
        // 100 transparent in = 97 to Alice + 0 dummy output + 3 fee
        let w = Witness {
            inputs: [InputNote::dummy(sk(90), dg(90), rnd(90)), InputNote::dummy(sk(91), dg(91), rnd(91))],
            outputs: [out(derive_pk(&alice), 97, 31), out(dg(77), 0, 32)],
        };
        let st = build_statement(BINDING, ASSET, t.root(), 100, 0, 3, &w);
        assert_eq!(check_transfer(&st, &w), Ok(()));
        assert!(Statement::from_values(&st.to_values()).is_ok());
    }

    #[test]
    fn unshield() {
        let (t, _, _, a, b) = world();
        let w = Witness { inputs: [a, b], outputs: [out(dg(5), 0, 41), out(dg(6), 0, 42)] };
        let st = build_statement(BINDING, ASSET, t.root(), 0, 95, 5, &w);
        assert_eq!(check_transfer(&st, &w), Ok(()));
    }

    #[test]
    fn full_u64_values_do_not_wrap() {
        let alice = sk(1);
        let mut t = Tree::new(TREE_DEPTH);
        let mut a = fund(&mut t, &alice, u64::MAX, 51);
        let mut b = fund(&mut t, &alice, u64::MAX, 52);
        refresh(&t, &mut a);
        refresh(&t, &mut b);
        let w = Witness {
            inputs: [a, b],
            outputs: [out(derive_pk(&alice), u64::MAX, 53), out(derive_pk(&alice), u64::MAX, 54)],
        };
        let st = build_statement(BINDING, ASSET, t.root(), 0, 0, 0, &w);
        assert_eq!(check_transfer(&st, &w), Ok(()));
        // ... and one unit more out than in is rejected, not wrapped
        let st2 = build_statement(BINDING, ASSET, t.root(), 0, 0, 1, &w);
        assert_eq!(check_transfer(&st2, &w), Err(Violation::Unbalanced));
    }

    #[test]
    fn each_violation_is_caught() {
        let (st, w, ..) = transfer_fixture();

        let mut s = st.clone();
        s.fee += 1;
        assert_eq!(check_transfer(&s, &w), Err(Violation::Unbalanced));

        let mut s = st.clone();
        s.anchor[0] ^= 1;
        assert_eq!(check_transfer(&s, &w), Err(Violation::NotInTree { index: 0 }));

        let mut s = st.clone();
        s.nullifiers[1][3] ^= 1;
        assert_eq!(check_transfer(&s, &w), Err(Violation::NullifierMismatch { index: 1 }));

        let mut s = st.clone();
        s.cm_out[0][0] ^= 1;
        assert_eq!(check_transfer(&s, &w), Err(Violation::CommitmentMismatch { index: 0 }));

        // output value changed after the statement was built
        let mut w2 = w.clone();
        w2.outputs[1].value += 1;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::CommitmentMismatch { index: 1 }));

        // wrong leaf position
        let mut w2 = w.clone();
        w2.inputs[0].index ^= 1;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::NotInTree { index: 0 }));

        let mut w2 = w.clone();
        w2.inputs[0].index = 1 << TREE_DEPTH;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::IndexOutOfRange { index: 0 }));

        // claimed value differs from the committed one
        let mut w2 = w.clone();
        w2.inputs[1].value += 1;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::NotInTree { index: 1 }));

        // a dummy that carries value would mint money
        let mut w2 = w.clone();
        w2.inputs[0].real = false;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::DummyHasValue { index: 0 }));

        // note committed under another asset cannot be spent in this one
        let mut s = st.clone();
        s.asset = 2;
        assert_eq!(check_transfer(&s, &w), Err(Violation::NotInTree { index: 0 }));

        // non-canonical witness word
        let mut w2 = w.clone();
        w2.inputs[0].sk[0] = crate::hash::MODULUS;
        assert_eq!(check_transfer(&st, &w2), Err(Violation::NonCanonicalWitness));
    }

    #[test]
    fn spending_someone_elses_note_fails() {
        let (st, w, ..) = transfer_fixture();
        let mut w2 = w.clone();
        let eve = sk(66);
        w2.inputs[0].sk = eve; // Eve knows rho, value, rand and the path, but not Alice's sk
        let mut s = st.clone();
        s.nullifiers[0] = nullifier(&eve, &w2.inputs[0].rho);
        s.cm_out[0] = note_commitment(&w2.outputs[0].pk, w2.outputs[0].value, ASSET, &s.nullifiers[0], &w2.outputs[0].rand);
        assert_eq!(check_transfer(&s, &w2), Err(Violation::NotInTree { index: 0 }));
    }

    #[test]
    fn same_note_twice_gives_equal_nullifiers_and_is_rejected_publicly() {
        let (t, alice, _, a, _) = world();
        let w = Witness {
            inputs: [a.clone(), a],
            outputs: [out(derive_pk(&alice), 70, 61), out(derive_pk(&alice), 70, 62)],
        };
        let st = build_statement(BINDING, ASSET, t.root(), 0, 0, 0, &w);
        assert_eq!(check_transfer(&st, &w), Ok(()), "the private statement alone cannot see it");
        assert_eq!(Statement::from_values(&st.to_values()), Err(StatementError::DuplicateNullifier));
    }

    #[test]
    fn public_value_rules() {
        let (st, ..) = transfer_fixture();
        let ok = st.to_values();

        assert_eq!(Statement::from_values(&ok[..ok.len() - 1]), Err(StatementError::WrongLength));

        let mut v = ok.clone();
        v[PV_ASSET] = MODULUS;
        assert_eq!(Statement::from_values(&v), Err(StatementError::NotCanonical));

        let mut v = ok.clone();
        v[0] = 1 << 16;
        assert_eq!(Statement::from_values(&v), Err(StatementError::BindingLimbTooLarge));

        let mut v = ok.clone();
        v[PV_FEE + 3] = 1 << 16;
        assert_eq!(Statement::from_values(&v), Err(StatementError::AmountLimbTooLarge));

        let mut v = ok.clone();
        v[PV_V_IN] = 1;
        v[PV_V_OUT] = 1;
        assert_eq!(Statement::from_values(&v), Err(StatementError::BothPublicFlows));

        let mut v = ok.clone();
        let (a, b) = (PV_CM_OUT, PV_CM_OUT + 8);
        let first: Vec<u32> = v[a..a + 8].to_vec();
        v[b..b + 8].copy_from_slice(&first);
        assert_eq!(Statement::from_values(&v), Err(StatementError::DuplicateCommitment));
    }

    #[test]
    fn output_rho_binding_makes_commitments_unique_per_transaction() {
        // Two otherwise identical outputs get different commitments because rho = nf_j differs.
        let (st, ..) = transfer_fixture();
        assert_ne!(st.cm_out[0], st.cm_out[1]);
        assert_ne!(st.nullifiers[0], st.nullifiers[1]);
    }
}
