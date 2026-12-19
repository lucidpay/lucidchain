//! The AIR for the shielded-transaction statement, and its trace builder.
//!
//! One Poseidon2 permutation per row (the stock `Poseidon2Air`, reused through `SubBuilder` exactly
//! as in av-zone), 2^LOG_ROWS rows, and a FIXED row program: which hash step a row performs is
//! given by periodic columns (public constants, never committed), not by prover-chosen witness.
//!
//! Row program (r = row index; row 0 and rows past the program are padding permutations):
//!   input i  at rows 1 + 38 i ..:  PK, N1, N2, N3, M_0 .. M_31, B1, B2
//!   output j at rows 1 + 38 N_IN + 3 j ..: O1, O2, O3
//!     PK  pk = H_PK(sk)                    N1/N2/N3  the three absorptions of the note commitment
//!     M_h Merkle level h (swap by dir)     B1/B2     the two absorptions of the nullifier
//!     O1/O2/O3 output note commitment (rho = the public nullifier of input j)
//! Every role constrains the NEXT row's permutation inputs against THIS row's permutation output, so
//! each selector is "the role of row r+1" (`next`-aligned), except the three checks on a finished
//! hash (Merkle root, nullifier, output commitment), which are `local`-aligned.
//!
//! Long-lived secrets (sk, rho, value limbs, real flag, output pk) live in REGISTER columns that are
//! constant across all rows, so any row can use them with no routing. They are free witness.
//!
//! Range checks (every note value limb is 16 bits) are bit-serial in the spare rows: 16 lanes, one
//! bit per row, MSB first, accumulator acc' = 2 acc + bit, checked against the register at the end.
//! The balance equation is then exact over the integers (limb sums with three small carries).
//!
//! Free witness (deliberately unconstrained, the commitment randomness): N1/O1 capacity[1..8] and
//! the three spare rate slots of N3/O3.
//!
//! Maximum constraint degree is 3 (Poseidon2 S-box with one register; selector x swap).

use core::borrow::Borrow;
use std::borrow::Cow;
use std::sync::OnceLock;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear, BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS,
    BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, BABYBEAR_POSEIDON2_RC_16_INTERNAL,
    BABYBEAR_S_BOX_DEGREE,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

use crate::hash::{
    AMOUNT_LIMBS, DIGEST_ELEMS, DOM_NF, DOM_NOTE, DOM_PK, RATE, SK_ELEMS, STATE_WIDTH,
};
use crate::model::Witness;
use crate::statement::*;

pub const LOG_ROWS: usize = 8;
pub const ROWS: usize = 1 << LOG_ROWS;

// ---- the Poseidon2 block (identical to av-zone's) ----
pub const P2_HALF: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS;
pub const P2_PARTIAL: usize = BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16;
pub type P2Air = Poseidon2Air<
    BabyBear,
    GenericPoseidon2LinearLayersBabyBear,
    STATE_WIDTH,
    { BABYBEAR_S_BOX_DEGREE },
    1,
    P2_HALF,
    P2_PARTIAL,
>;
pub type P2Cols<T> = Poseidon2Cols<T, STATE_WIDTH, { BABYBEAR_S_BOX_DEGREE }, 1, P2_HALF, P2_PARTIAL>;
pub const P2_COLS: usize = num_cols::<STATE_WIDTH, { BABYBEAR_S_BOX_DEGREE }, 1, P2_HALF, P2_PARTIAL>();

fn p2_constants() -> RoundConstants<BabyBear, STATE_WIDTH, P2_HALF, P2_PARTIAL> {
    RoundConstants::new(
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_16_INTERNAL,
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

fn p2_air() -> &'static P2Air {
    static AIR: OnceLock<P2Air> = OnceLock::new();
    AIR.get_or_init(|| P2Air::new(p2_constants()))
}

// ---- columns ----
const IN_REG_LEN: usize = SK_ELEMS + DIGEST_ELEMS + AMOUNT_LIMBS + 1;
pub const R_SK: usize = 0;
pub const R_RHO: usize = SK_ELEMS;
pub const R_VAL: usize = SK_ELEMS + DIGEST_ELEMS;
pub const R_REAL: usize = SK_ELEMS + DIGEST_ELEMS + AMOUNT_LIMBS;
pub const fn in_reg(i: usize) -> usize {
    i * IN_REG_LEN
}
const OUT_REG_LEN: usize = DIGEST_ELEMS + AMOUNT_LIMBS;
pub const R_PK: usize = 0;
pub const R_OVAL: usize = DIGEST_ELEMS;
pub const fn out_reg(j: usize) -> usize {
    N_IN * IN_REG_LEN + j * OUT_REG_LEN
}
/// Balance carries k_0..k_2, each as k + 4 in 3 bits.
pub const KB: usize = N_IN * IN_REG_LEN + N_OUT * OUT_REG_LEN;
pub const KB_LEN: usize = 9;
pub const REG_END: usize = KB + KB_LEN;

pub const LANES: usize = AMOUNT_LIMBS * (N_IN + N_OUT);
pub const COL_SIB: usize = REG_END;
pub const COL_DIR: usize = COL_SIB + DIGEST_ELEMS;
pub const COL_BITS: usize = COL_DIR + 1;
pub const COL_ACC: usize = COL_BITS + LANES;
pub const COL_P2: usize = COL_ACC + LANES;
pub const WIDTH: usize = COL_P2 + P2_COLS;

/// First row of the bit-serial range-check window (after the program, 16-aligned).
pub const WIN0: usize = (1 + NUM_PERMS).next_multiple_of(16);
const _: () = assert!(WIN0 + 17 < ROWS);
const _: () = assert!(TREE_DEPTH == 32 && LANES == 16);

// ---- the fixed row program ----
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Pad,
    Pk(usize),
    N1(usize),
    N2(usize),
    N3(usize),
    Merkle(usize, usize),
    B1(usize),
    B2(usize),
    O1(usize),
    O2(usize),
    O3(usize),
}

pub fn role(r: usize) -> Role {
    if r == 0 {
        return Role::Pad;
    }
    let k = r - 1;
    if k < N_IN * PERMS_PER_INPUT {
        let (i, o) = (k / PERMS_PER_INPUT, k % PERMS_PER_INPUT);
        return match o {
            0 => Role::Pk(i),
            1 => Role::N1(i),
            2 => Role::N2(i),
            3 => Role::N3(i),
            o if o < 4 + TREE_DEPTH => Role::Merkle(i, o - 4),
            o if o == 4 + TREE_DEPTH => Role::B1(i),
            _ => Role::B2(i),
        };
    }
    let k = k - N_IN * PERMS_PER_INPUT;
    if k < N_OUT * PERMS_PER_OUTPUT {
        let (j, o) = (k / PERMS_PER_OUTPUT, k % PERMS_PER_OUTPUT);
        return match o {
            0 => Role::O1(j),
            1 => Role::O2(j),
            _ => Role::O3(j),
        };
    }
    Role::Pad
}

// Periodic column indices. `P_*` selectors are aligned to the NEXT row's role unless noted.
const P_PK: usize = 0;
const P_N1: usize = P_PK + N_IN;
const P_N2: usize = P_N1 + N_IN;
const P_N3: usize = P_N2 + N_IN;
const P_B1: usize = P_N3 + N_IN;
const P_B2: usize = P_B1 + N_IN;
const P_O1: usize = P_B2 + N_IN;
const P_O2: usize = P_O1 + N_OUT;
const P_O3: usize = P_O2 + N_OUT;
const P_M: usize = P_O3 + N_OUT;
// local-aligned: the hash that finishes in THIS row is checked against a public value
const P_ROOT: usize = P_M + 1;
const P_NF: usize = P_ROOT + N_IN;
const P_CM: usize = P_NF + N_IN;
// range window, next-aligned
const P_WIN: usize = P_CM + N_OUT;
const P_START: usize = P_WIN + 1;
const P_CHK: usize = P_START + 1;
pub const NUM_PERIODIC: usize = P_CHK + 1;

fn periodic_table() -> &'static Vec<Vec<BabyBear>> {
    static T: OnceLock<Vec<Vec<BabyBear>>> = OnceLock::new();
    T.get_or_init(|| {
        let one = BabyBear::ONE;
        let mut c = vec![vec![BabyBear::ZERO; ROWS]; NUM_PERIODIC];
        for r in 0..ROWS {
            if r + 1 < ROWS {
                match role(r + 1) {
                    Role::Pad => {}
                    Role::Pk(i) => c[P_PK + i][r] = one,
                    Role::N1(i) => c[P_N1 + i][r] = one,
                    Role::N2(i) => c[P_N2 + i][r] = one,
                    Role::N3(i) => c[P_N3 + i][r] = one,
                    Role::B1(i) => c[P_B1 + i][r] = one,
                    Role::B2(i) => c[P_B2 + i][r] = one,
                    Role::O1(j) => c[P_O1 + j][r] = one,
                    Role::O2(j) => c[P_O2 + j][r] = one,
                    Role::O3(j) => c[P_O3 + j][r] = one,
                    Role::Merkle(..) => c[P_M][r] = one,
                }
            }
            match role(r) {
                Role::Merkle(i, h) if h == TREE_DEPTH - 1 => c[P_ROOT + i][r] = one,
                Role::B2(i) => c[P_NF + i][r] = one,
                Role::O3(j) => c[P_CM + j][r] = one,
                _ => {}
            }
        }
        for t in 0..16 {
            c[P_WIN][WIN0 + t] = one;
        }
        c[P_START][WIN0 - 1] = one;
        c[P_CHK][WIN0 + 15] = one;
        c
    })
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ShieldAir;

impl BaseAir<BabyBear> for ShieldAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<BabyBear>]> {
        Cow::Borrowed(periodic_table().as_slice())
    }
}

// ---- a window onto a sub-range of the row, so the stock Poseidon2 AIR is reused unchanged ----
#[derive(Clone, Copy)]
struct SubWindow<'a, V> {
    cur: &'a [V],
    nxt: &'a [V],
}

impl<V> WindowAccess<V> for SubWindow<'_, V> {
    fn current_slice(&self) -> &[V] {
        self.cur
    }
    fn next_slice(&self) -> &[V] {
        self.nxt
    }
}

struct SubBuilder<'a, 'w, AB: AirBuilder> {
    inner: &'a mut AB,
    win: SubWindow<'w, AB::Var>,
}

impl<'w, AB: AirBuilder> AirBuilder for SubBuilder<'_, 'w, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = SubWindow<'w, AB::Var>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        self.win
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.inner.preprocessed()
    }
    fn is_first_row(&self) -> Self::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.inner.is_transition()
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.inner.assert_zero(x)
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        self.inner.public_values()
    }
    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.inner.periodic_values()
    }
}

fn dom<AB: AirBuilder<F = BabyBear>>(d: u32) -> AB::Expr {
    AB::Expr::from(BabyBear::from_u32(d))
}

/// Next row starts a fresh sponge: rate = `rate`, capacity[0] = domain, and the rest of the
/// capacity either zero or left free (commitment randomness).
fn start<AB: AirBuilder<F = BabyBear>>(
    b: &mut AB,
    sel: AB::PeriodicVar,
    nxt: &P2Cols<AB::Var>,
    rate: Vec<AB::Expr>,
    domain: u32,
    zero_capacity: bool,
) {
    for (j, e) in rate.into_iter().enumerate() {
        b.when(sel).assert_eq(nxt.inputs[j], e);
    }
    b.when(sel).assert_eq(nxt.inputs[RATE], dom::<AB>(domain));
    if zero_capacity {
        for j in RATE + 1..STATE_WIDTH {
            b.when(sel).assert_zero(nxt.inputs[j]);
        }
    }
}

/// Next row continues the sponge: inputs = this row's output + `adds` on the rate (None = free
/// witness slot), capacity carried unchanged.
fn chain<AB: AirBuilder<F = BabyBear>>(
    b: &mut AB,
    sel: AB::PeriodicVar,
    nxt: &P2Cols<AB::Var>,
    out: &[AB::Var; STATE_WIDTH],
    adds: Vec<Option<AB::Expr>>,
) {
    for j in 0..STATE_WIDTH {
        let o: AB::Expr = out[j].into();
        if j < RATE {
            if let Some(a) = &adds[j] {
                b.when(sel).assert_eq(nxt.inputs[j], o + a.clone());
            }
        } else {
            b.when(sel).assert_eq(nxt.inputs[j], o);
        }
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for ShieldAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis: Vec<AB::PublicVar> = builder.public_values().to_vec();
        let per: Vec<AB::PeriodicVar> = builder.periodic_values().to_vec();
        let pubv = |k: usize| -> AB::Expr { pis[k].into() };
        let lv = |c: usize| -> AB::Expr { local[c].into() };

        // ---- booleans and constant registers ----
        for c in COL_BITS..COL_BITS + LANES {
            builder.assert_bool(local[c]);
        }
        builder.assert_bool(local[COL_DIR]);
        for c in KB..KB + KB_LEN {
            builder.assert_bool(local[c]);
        }
        for i in 0..N_IN {
            builder.assert_bool(local[in_reg(i) + R_REAL]);
        }
        for c in 0..REG_END {
            builder.when_transition().assert_eq(next[c], local[c]);
        }

        // ---- a dummy input carries no value ----
        for i in 0..N_IN {
            for m in 0..AMOUNT_LIMBS {
                let real = lv(in_reg(i) + R_REAL);
                builder.assert_zero(lv(in_reg(i) + R_VAL + m) * (AB::Expr::ONE - real));
            }
        }

        // ---- value balance over the integers: limb sums with three small carries ----
        let kexpr = |j: usize| -> AB::Expr {
            let mut a = AB::Expr::ZERO;
            for b in 0..3 {
                a += AB::Expr::from_u64(1 << b) * lv(KB + 3 * j + b);
            }
            a - AB::Expr::from_u64(4)
        };
        for m in 0..AMOUNT_LIMBS {
            let mut d = pubv(PV_V_IN + m) - pubv(PV_V_OUT + m) - pubv(PV_FEE + m);
            for i in 0..N_IN {
                d += lv(in_reg(i) + R_VAL + m);
            }
            for j in 0..N_OUT {
                d -= lv(out_reg(j) + R_OVAL + m);
            }
            let cin = if m == 0 { AB::Expr::ZERO } else { kexpr(m - 1) };
            let cout = if m == AMOUNT_LIMBS - 1 { AB::Expr::ZERO } else { kexpr(m) };
            builder.assert_zero(d + cin - AB::Expr::from_u64(1 << 16) * cout);
        }

        // ---- every row is a correct Poseidon2 permutation of its own inputs ----
        let win = SubWindow {
            cur: &local[COL_P2..COL_P2 + P2_COLS],
            nxt: &next[COL_P2..COL_P2 + P2_COLS],
        };
        {
            let mut sub = SubBuilder { inner: &mut *builder, win };
            <P2Air as Air<SubBuilder<'_, '_, AB>>>::eval(p2_air(), &mut sub);
        }

        // ---- the row program ----
        let cur: &P2Cols<AB::Var> = local[COL_P2..COL_P2 + P2_COLS].borrow();
        let nxt: &P2Cols<AB::Var> = next[COL_P2..COL_P2 + P2_COLS].borrow();
        let out = &cur.ending_full_rounds[P2_HALF - 1].post;
        let out_rate = || -> Vec<AB::Expr> { (0..RATE).map(|j| out[j].into()).collect() };
        let asset = pubv(PV_ASSET);

        for i in 0..N_IN {
            let base = in_reg(i);
            let sk: Vec<AB::Expr> = (0..SK_ELEMS).map(|j| lv(base + R_SK + j)).collect();
            let rho: Vec<Option<AB::Expr>> = (0..DIGEST_ELEMS).map(|j| Some(lv(base + R_RHO + j))).collect();
            let mut v: Vec<Option<AB::Expr>> = (0..AMOUNT_LIMBS).map(|m| Some(lv(base + R_VAL + m))).collect();
            v.push(Some(asset.clone()));
            v.extend([None, None, None]);

            start::<AB>(builder, per[P_PK + i], nxt, sk.clone(), DOM_PK, true);
            start::<AB>(builder, per[P_N1 + i], nxt, out_rate(), DOM_NOTE, false);
            chain::<AB>(builder, per[P_N2 + i], nxt, out, rho.clone());
            chain::<AB>(builder, per[P_N3 + i], nxt, out, v);
            start::<AB>(builder, per[P_B1 + i], nxt, sk, DOM_NF, true);
            chain::<AB>(builder, per[P_B2 + i], nxt, out, rho);

            // nullifier published, and (for a real input) the path ends at the anchor
            for j in 0..DIGEST_ELEMS {
                builder.when(per[P_NF + i]).assert_eq(out[j], pubv(PV_NF + i * DIGEST_ELEMS + j));
                builder
                    .when(per[P_ROOT + i])
                    .assert_zero(lv(base + R_REAL) * (AB::Expr::from(out[j]) - pubv(PV_ANCHOR + j)));
            }
        }

        for j in 0..N_OUT {
            let base = out_reg(j);
            let pk: Vec<AB::Expr> = (0..DIGEST_ELEMS).map(|k| lv(base + R_PK + k)).collect();
            // rho of output j is the public nullifier of input j
            let rho: Vec<Option<AB::Expr>> =
                (0..DIGEST_ELEMS).map(|k| Some(pubv(PV_NF + j * DIGEST_ELEMS + k))).collect();
            let mut v: Vec<Option<AB::Expr>> = (0..AMOUNT_LIMBS).map(|m| Some(lv(base + R_OVAL + m))).collect();
            v.push(Some(asset.clone()));
            v.extend([None, None, None]);

            start::<AB>(builder, per[P_O1 + j], nxt, pk, DOM_NOTE, false);
            chain::<AB>(builder, per[P_O2 + j], nxt, out, rho);
            chain::<AB>(builder, per[P_O3 + j], nxt, out, v);
            for k in 0..DIGEST_ELEMS {
                builder.when(per[P_CM + j]).assert_eq(out[k], pubv(PV_CM_OUT + j * DIGEST_ELEMS + k));
            }
        }

        // Merkle level: next = (cur | sib) or (sib | cur) by the direction bit; cur is this row's output.
        let d: AB::Expr = next[COL_DIR].into();
        for j in 0..DIGEST_ELEMS {
            let cur_j: AB::Expr = out[j].into();
            let sib: AB::Expr = next[COL_SIB + j].into();
            let swap = d.clone() * (sib.clone() - cur_j.clone());
            builder.when(per[P_M]).assert_eq(nxt.inputs[j], cur_j.clone() + swap.clone());
            builder.when(per[P_M]).assert_eq(nxt.inputs[DIGEST_ELEMS + j], sib - swap);
        }

        // ---- bit-serial 16-bit range check of every note value limb ----
        for l in 0..LANES {
            let (n, m) = (l / AMOUNT_LIMBS, l % AMOUNT_LIMBS);
            let reg = if n < N_IN { in_reg(n) + R_VAL + m } else { out_reg(n - N_IN) + R_OVAL + m };
            let acc_next: AB::Expr = next[COL_ACC + l].into();
            let acc = lv(COL_ACC + l);
            builder
                .when(per[P_WIN])
                .assert_eq(acc_next.clone(), acc * AB::Expr::TWO + lv(COL_BITS + l));
            builder.when(per[P_START]).assert_zero(acc_next.clone());
            builder.when(per[P_CHK]).assert_eq(acc_next, lv(reg));
        }
    }
}

fn f(x: u32) -> BabyBear {
    BabyBear::from_u32(x)
}

/// Public values as field elements, in the layout the AIR reads.
pub fn public_values(st: &Statement) -> Vec<BabyBear> {
    st.to_values().into_iter().map(f).collect()
}

/// The value limbs the trace carries for each note. Honest provers use `Limbs::honest`; tests use
/// explicit limbs to play an attacker who tries out-of-range limbs.
#[derive(Clone, Debug)]
pub struct Limbs {
    pub ins: [[u32; AMOUNT_LIMBS]; N_IN],
    pub outs: [[u32; AMOUNT_LIMBS]; N_OUT],
}

impl Limbs {
    pub fn honest(w: &Witness) -> Self {
        Self {
            ins: core::array::from_fn(|i| crate::hash::amount_to_limbs(w.inputs[i].value)),
            outs: core::array::from_fn(|j| crate::hash::amount_to_limbs(w.outputs[j].value)),
        }
    }
}

/// Builds the trace for a witness WITHOUT checking the statement (the caller, `prove_transfer`,
/// runs the reference model first). An unsatisfiable witness yields an unsatisfiable trace.
pub fn build_trace(st: &Statement, w: &Witness) -> RowMajorMatrix<BabyBear> {
    build_trace_with_limbs(st, w, &Limbs::honest(w))
}

pub fn build_trace_with_limbs(st: &Statement, w: &Witness, limbs: &Limbs) -> RowMajorMatrix<BabyBear> {
    let consts = p2_constants();
    let asset = f(st.asset);
    let mut values = vec![BabyBear::ZERO; ROWS * WIDTH];

    // constant registers
    let mut regs = vec![BabyBear::ZERO; REG_END];
    for (i, n) in w.inputs.iter().enumerate() {
        let b = in_reg(i);
        for j in 0..SK_ELEMS {
            regs[b + R_SK + j] = f(n.sk[j]);
        }
        for j in 0..DIGEST_ELEMS {
            regs[b + R_RHO + j] = f(n.rho[j]);
        }
        for (m, l) in limbs.ins[i].iter().enumerate() {
            regs[b + R_VAL + m] = f(*l);
        }
        regs[b + R_REAL] = BabyBear::from_bool(n.real);
    }
    for (j, o) in w.outputs.iter().enumerate() {
        let b = out_reg(j);
        for k in 0..DIGEST_ELEMS {
            regs[b + R_PK + k] = f(o.pk[k]);
        }
        for (m, l) in limbs.outs[j].iter().enumerate() {
            regs[b + R_OVAL + m] = f(*l);
        }
    }
    // balance carries, computed on field residues centred around zero, exactly as the AIR sees them:
    // k_j = floor((D_j + k_{j-1}) / 2^16); an unbalanced witness leaves a nonzero remainder
    {
        let pubs = [st.v_pub_in, st.v_pub_out, st.fee];
        let p = MODULUS as i128;
        let center = |x: i128| {
            let r = x.rem_euclid(p);
            if r > p / 2 { r - p } else { r }
        };
        let mut cin: i128 = 0;
        for m in 0..AMOUNT_LIMBS {
            let pl = |v: u64| ((v >> (16 * m)) & 0xffff) as i128;
            let mut d = pl(pubs[0]) - pl(pubs[1]) - pl(pubs[2]);
            d += limbs.ins.iter().map(|l| l[m] as i128).sum::<i128>();
            d -= limbs.outs.iter().map(|l| l[m] as i128).sum::<i128>();
            let k = center(d + cin).div_euclid(1 << 16);
            if m < AMOUNT_LIMBS - 1 {
                let kb = ((k + 4) & 7) as u32;
                for b in 0..3 {
                    regs[KB + 3 * m + b] = f((kb >> b) & 1);
                }
            }
            cin = k;
        }
    }
    for r in 0..ROWS {
        values[r * WIDTH..r * WIDTH + REG_END].copy_from_slice(&regs);
    }

    // permutation rows
    let mut prev = [BabyBear::ZERO; STATE_WIDTH];
    for r in 0..ROWS {
        let mut s = [BabyBear::ZERO; STATE_WIDTH];
        let add_rate = |s: &mut [BabyBear; STATE_WIDTH], adds: &[BabyBear]| {
            *s = prev;
            for (a, b) in s.iter_mut().zip(adds) {
                *a += *b;
            }
        };
        let row = &mut values[r * WIDTH..(r + 1) * WIDTH];
        match role(r) {
            Role::Pad => {}
            Role::Pk(i) | Role::B1(i) => {
                let d = if matches!(role(r), Role::Pk(_)) { DOM_PK } else { DOM_NF };
                for j in 0..SK_ELEMS {
                    s[j] = f(w.inputs[i].sk[j]);
                }
                s[RATE] = f(d);
            }
            Role::N1(i) => {
                s = prev;
                s[RATE] = f(DOM_NOTE);
                for k in 0..crate::hash::CAP_RAND_ELEMS {
                    s[RATE + 1 + k] = f(w.inputs[i].rand[k]);
                }
            }
            Role::N2(i) | Role::B2(i) => {
                let rho: Vec<BabyBear> = w.inputs[i].rho.iter().map(|&x| f(x)).collect();
                add_rate(&mut s, &rho);
            }
            Role::N3(i) => {
                let n = &w.inputs[i];
                let mut blk: Vec<BabyBear> = limbs.ins[i].iter().map(|&x| f(x)).collect();
                blk.push(asset);
                blk.extend(n.rand[crate::hash::CAP_RAND_ELEMS..].iter().map(|&x| f(x)));
                add_rate(&mut s, &blk);
            }
            Role::Merkle(i, h) => {
                let n = &w.inputs[i];
                let dir = (n.index >> h) & 1;
                let sib = &n.path[h];
                for j in 0..DIGEST_ELEMS {
                    let (c, sj) = (prev[j], f(sib[j]));
                    if dir == 0 {
                        s[j] = c;
                        s[DIGEST_ELEMS + j] = sj;
                    } else {
                        s[j] = sj;
                        s[DIGEST_ELEMS + j] = c;
                    }
                    row[COL_SIB + j] = sj;
                }
                row[COL_DIR] = BabyBear::from_u64(dir);
            }
            Role::O1(j) => {
                for k in 0..DIGEST_ELEMS {
                    s[k] = f(w.outputs[j].pk[k]);
                }
                s[RATE] = f(DOM_NOTE);
                for k in 0..crate::hash::CAP_RAND_ELEMS {
                    s[RATE + 1 + k] = f(w.outputs[j].rand[k]);
                }
            }
            Role::O2(j) => {
                let nf: Vec<BabyBear> = st.nullifiers[j].iter().map(|&x| f(x)).collect();
                add_rate(&mut s, &nf);
            }
            Role::O3(j) => {
                let o = &w.outputs[j];
                let mut blk: Vec<BabyBear> = limbs.outs[j].iter().map(|&x| f(x)).collect();
                blk.push(asset);
                blk.extend(o.rand[crate::hash::CAP_RAND_ELEMS..].iter().map(|&x| f(x)));
                add_rate(&mut s, &blk);
            }
        }
        let perm = generate_trace_rows::<
            BabyBear,
            GenericPoseidon2LinearLayersBabyBear,
            STATE_WIDTH,
            { BABYBEAR_S_BOX_DEGREE },
            1,
            P2_HALF,
            P2_PARTIAL,
        >(vec![s], &consts, 0);
        row[COL_P2..COL_P2 + P2_COLS].copy_from_slice(&perm.values);
        let cols: &P2Cols<BabyBear> = perm.values.as_slice().borrow();
        prev = cols.ending_full_rounds[P2_HALF - 1].post;
    }

    // range-check window: MSB-first bits and accumulators
    for l in 0..LANES {
        let (n, m) = (l / AMOUNT_LIMBS, l % AMOUNT_LIMBS);
        let full = if n < N_IN { limbs.ins[n][m] } else { limbs.outs[n - N_IN][m] };
        let limb = full & 0xffff; // an out-of-range limb cannot be written in 16 bits
        let mut acc = 0u32;
        for t in 0..16 {
            let bit = (limb >> (15 - t)) & 1;
            values[(WIN0 + t) * WIDTH + COL_BITS + l] = f(bit);
            values[(WIN0 + t) * WIDTH + COL_ACC + l] = f(acc);
            acc = 2 * acc + bit;
        }
        values[(WIN0 + 16) * WIDTH + COL_ACC + l] = f(acc);
    }
    RowMajorMatrix::new(values, WIDTH)
}
