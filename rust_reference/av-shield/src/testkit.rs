//! Deterministic fixtures: a funded tree and ready-made shield / transfer / unshield transactions.
//! For tests and for generating Go-side fixtures. Never use these keys or randomness for real funds.

use crate::hash::{derive_pk, note_commitment, Digest, NoteRand, SecretKey, ZERO_DIGEST};
use crate::model::{build_statement, InputNote, OutputNote, Witness};
use crate::statement::*;
use crate::tree::Tree;

pub const ASSET: u32 = 1;
pub const BINDING: [u32; BINDING_LIMBS] = [7; BINDING_LIMBS];

pub fn sk(seed: u32) -> SecretKey {
    core::array::from_fn(|i| seed * 1000 + i as u32 + 1)
}
pub fn rnd(seed: u32) -> NoteRand {
    core::array::from_fn(|i| seed * 1000 + 500 + i as u32)
}
pub fn dg(seed: u32) -> Digest {
    core::array::from_fn(|i| seed * 1000 + 900 + i as u32)
}

/// Adds a note owned by `owner` to the tree and returns the spendable input.
pub fn fund(t: &mut Tree, owner: &SecretKey, value: u64, seed: u32) -> InputNote {
    let (rho, rand) = (dg(seed), rnd(seed));
    let cm = note_commitment(&derive_pk(owner), value, ASSET, &rho, &rand);
    let index = t.append(cm);
    let mut path = [ZERO_DIGEST; TREE_DEPTH];
    path.copy_from_slice(&t.auth_path(index));
    InputNote { sk: *owner, rho, value, rand, real: true, index, path }
}

pub fn refresh(t: &Tree, n: &mut InputNote) {
    n.path.copy_from_slice(&t.auth_path(n.index));
}

pub fn out(pk: Digest, value: u64, seed: u32) -> OutputNote {
    OutputNote { pk, value, rand: rnd(seed) }
}

/// Alice holds notes of 70 and 30; Bob exists.
pub fn world() -> (Tree, SecretKey, SecretKey, InputNote, InputNote) {
    let (alice, bob) = (sk(1), sk(2));
    let mut t = Tree::new(TREE_DEPTH);
    let mut a = fund(&mut t, &alice, 70, 11);
    let mut b = fund(&mut t, &alice, 30, 12);
    refresh(&t, &mut a);
    refresh(&t, &mut b);
    (t, alice, bob, a, b)
}

/// 100 in = 60 to Bob + 38 change + 2 fee.
pub fn transfer() -> (Statement, Witness) {
    let (t, alice, bob, a, b) = world();
    let w = Witness {
        inputs: [a, b],
        outputs: [out(derive_pk(&bob), 60, 21), out(derive_pk(&alice), 38, 22)],
    };
    (build_statement(BINDING, ASSET, t.root(), 0, 0, 2, &w), w)
}

/// 100 transparent in = 97 to Alice + 0 dummy output + 3 fee; both inputs are dummies.
pub fn shield() -> (Statement, Witness) {
    let (t, alice, ..) = world();
    let w = Witness {
        inputs: [InputNote::dummy(sk(90), dg(90), rnd(90)), InputNote::dummy(sk(91), dg(91), rnd(91))],
        outputs: [out(derive_pk(&alice), 97, 31), out(dg(77), 0, 32)],
    };
    (build_statement(BINDING, ASSET, t.root(), 100, 0, 3, &w), w)
}

/// 100 shielded in = 95 transparent out + 5 fee; both outputs are zero-value dummies.
pub fn unshield() -> (Statement, Witness) {
    let (t, _, _, a, b) = world();
    let w = Witness { inputs: [a, b], outputs: [out(dg(5), 0, 41), out(dg(6), 0, 42)] };
    (build_statement(BINDING, ASSET, t.root(), 0, 95, 5, &w), w)
}

/// A real input mixed with a dummy: 70 in = 69 out + 1 fee.
pub fn one_real_one_dummy() -> (Statement, Witness) {
    let (t, alice, _, a, _) = world();
    let w = Witness {
        inputs: [a, InputNote::dummy(sk(92), dg(92), rnd(92))],
        outputs: [out(derive_pk(&alice), 69, 51), out(dg(78), 0, 52)],
    };
    (build_statement(BINDING, ASSET, t.root(), 0, 0, 1, &w), w)
}
