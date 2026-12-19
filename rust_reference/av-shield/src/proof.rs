//! Proving and verification entry points.
//!
//! `verify_bytes` is the function the WASM guest calls. It is a total function: every input yields
//! a verdict, never a panic. A shielded proof has exactly one valid shape (fixed trace height).

use p3_uni_stark::{prove, verify, Proof, VerificationError};

use crate::air::{build_trace, public_values, ShieldAir, LOG_ROWS};
use crate::config::*;
use crate::model::{check_transfer, Violation, Witness};
use crate::statement::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    Malformed,
}

#[derive(Debug)]
pub enum ProveError {
    Statement(StatementError),
    Violation(Violation),
    Prover(String),
}

/// Proves that `w` satisfies `st`. `entropy` is fresh OS randomness for the zero-knowledge of the
/// proof; it must never be reused or chosen by anyone else.
pub fn prove_transfer(st: &Statement, w: &Witness, entropy: &[u8; 64]) -> Result<Vec<u8>, ProveError> {
    Statement::from_values(&st.to_values()).map_err(ProveError::Statement)?;
    check_transfer(st, w).map_err(ProveError::Violation)?;
    prove_trace(st, build_trace(st, w), entropy)
}

/// Proves an arbitrary trace. Exposed for negative tests; honest callers use `prove_transfer`.
pub fn prove_trace(
    st: &Statement,
    trace: p3_matrix::dense::RowMajorMatrix<Val>,
    entropy: &[u8; 64],
) -> Result<Vec<u8>, ProveError> {
    let config = make_config(entropy);
    let pis = public_values(st);
    let proof = prove(&config, &ShieldAir, trace, &pis).map_err(|e| ProveError::Prover(format!("{e:?}")))?;
    postcard::to_allocvec(&proof).map_err(|e| ProveError::Prover(e.to_string()))
}

/// Verifies a proof against public values (canonical u32 elements). Pure and deterministic.
///
///  * `Malformed`: the public values or the proof encoding are not canonical, or the proof's shape
///    is outside the pinned parameters.
///  * `Invalid`: well formed, but the proof does not verify.
pub fn verify_bytes(public_values_u32: &[u32], proof_bytes: &[u8]) -> Verdict {
    let Ok(st) = Statement::from_values(public_values_u32) else {
        return Verdict::Malformed;
    };
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF_BYTES {
        return Verdict::Malformed;
    }
    let Ok(proof) = postcard::from_bytes::<Proof<Config>>(proof_bytes) else {
        return Verdict::Malformed;
    };
    // One valid encoding per proof: re-encoding must reproduce the input.
    match postcard::to_allocvec(&proof) {
        Ok(again) if again == proof_bytes => {}
        _ => return Verdict::Malformed,
    }
    // Fixed height. Hiding FRI commits one extra bit, so degree_bits = LOG_ROWS + 1.
    if proof.degree_bits != LOG_ROWS + 1 {
        return Verdict::Malformed;
    }
    let config = verifier_config();
    match verify(&config, &ShieldAir, &proof, &public_values(&st)) {
        Ok(()) => Verdict::Valid,
        Err(VerificationError::InvalidProofShape(_)) => Verdict::Malformed,
        Err(_) => Verdict::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::*;
    use crate::air::*;
    use p3_baby_bear::BabyBear;
    use crate::hash::{note_commitment_limbs, MODULUS};
    use crate::model::build_statement;
    use p3_air::check_all_constraints;
    use p3_field::PrimeCharacteristicRing;
    use std::time::Instant;

    fn fixtures() -> Vec<(&'static str, Statement, Witness)> {
        let mut v = vec![];
        for (name, (st, w)) in [
            ("transfer", transfer()),
            ("shield", shield()),
            ("unshield", unshield()),
            ("mixed", one_real_one_dummy()),
        ] {
            v.push((name, st, w));
        }
        v
    }

    #[test]
    fn constraints_hold_on_honest_traces() {
        for (name, st, w) in fixtures() {
            let trace = build_trace(&st, &w);
            let report = check_all_constraints(&ShieldAir, &trace, &public_values(&st), Some(10));
            assert!(report.is_ok(), "{name}: {:?}", &report.failures[..report.failures.len().min(5)]);
        }
    }

    #[test]
    fn honest_proofs_verify() {
        for (name, st, w) in fixtures() {
            let t = Instant::now();
            let proof = prove_transfer(&st, &w, &[0x5a; 64]).unwrap();
            let tp = t.elapsed();
            let t = Instant::now();
            let verdict = verify_bytes(&st.to_values(), &proof);
            println!("{name}: proof={} bytes prove={tp:?} verify={:?}", proof.len(), t.elapsed());
            assert_eq!(verdict, Verdict::Valid, "{name}");
        }
    }

    fn failing_rows(st: &Statement, w: &Witness) -> Vec<usize> {
        let trace = build_trace(st, w);
        let report = check_all_constraints(&ShieldAir, &trace, &public_values(st), Some(500));
        let mut rows: Vec<usize> = report.failures.iter().map(|f| f.row).collect();
        rows.sort_unstable();
        rows.dedup();
        rows
    }

    fn row_of(r: Role) -> usize {
        (0..ROWS).find(|&i| role(i) == r).unwrap()
    }

    #[test]
    fn security_meets_the_target() {
        let (proven, conjectured) = security_report(PINNED);
        println!("security bits: proven={proven} conjectured={conjectured}");
        assert!(proven >= 128 && conjectured >= 128, "pinned FRI shape below 128 bits");
    }

    #[test]
    fn every_public_value_is_bound_by_the_proof() {
        let (st, w) = transfer();
        let proof = prove_transfer(&st, &w, &[0x33; 64]).unwrap();
        let vals = st.to_values();
        let mut row = String::new();
        for i in 0..NUM_PUBLIC_VALUES {
            let mut bad = vals.clone();
            bad[i] ^= 1;
            row.push(match verify_bytes(&bad, &proof) {
                Verdict::Valid => 'V',
                Verdict::Invalid => '1',
                Verdict::Malformed => '2',
            });
        }
        println!("verdict per mutated public value: {row}");
        assert_eq!(row, "1".repeat(NUM_PUBLIC_VALUES), "binding limbs included: all must be INVALID");
    }

    #[test]
    fn tampered_proofs_never_verify() {
        let (st, w) = shield();
        let proof = prove_transfer(&st, &w, &[0x44; 64]).unwrap();
        let vals = st.to_values();
        assert_eq!(verify_bytes(&vals, &proof), Verdict::Valid);
        let n = proof.len();
        let mut positions: Vec<usize> = (0..60).map(|k: usize| k.wrapping_mul(2_654_435_761) % n).collect();
        positions.extend([0, 1, 2, 3, n / 2, n - 2, n - 1]);
        for (k, &pos) in positions.iter().enumerate() {
            let mut m = proof.clone();
            m[pos] ^= 1 << (k % 8);
            assert_ne!(verify_bytes(&vals, &m), Verdict::Valid, "flip at {pos}");
        }
        assert_eq!(verify_bytes(&vals, &proof[..n - 1]), Verdict::Malformed);
        assert_eq!(verify_bytes(&vals, &[proof.clone(), vec![0]].concat()), Verdict::Malformed);
        assert_eq!(verify_bytes(&vals, &[]), Verdict::Malformed);
        assert_eq!(verify_bytes(&vals[..vals.len() - 1], &proof), Verdict::Malformed);
    }

    #[test]
    fn fresh_entropy_gives_distinct_proofs_that_both_verify() {
        let (st, w) = transfer();
        let (a, b) = (prove_transfer(&st, &w, &[1; 64]).unwrap(), prove_transfer(&st, &w, &[2; 64]).unwrap());
        assert_ne!(a, b, "hiding randomness must change the proof");
        assert_eq!(verify_bytes(&st.to_values(), &a), Verdict::Valid);
        assert_eq!(verify_bytes(&st.to_values(), &b), Verdict::Valid);
    }

    #[test]
    fn the_air_rejects_each_cheating_witness() {
        let (st, w) = transfer();

        // value created from nothing
        let mut s = st.clone();
        s.fee += 1;
        assert!(!failing_rows(&s, &w).is_empty(), "unbalanced");

        // wrong anchor: only the root check of each real input fails
        let mut s = st.clone();
        s.anchor[0] ^= 1;
        assert_eq!(failing_rows(&s, &w), vec![row_of(Role::Merkle(0, 31)), row_of(Role::Merkle(1, 31))]);

        // a real input relabelled dummy still carries value
        let mut w2 = w.clone();
        w2.inputs[0].real = false;
        assert!(!failing_rows(&st, &w2).is_empty(), "dummy with value");

        // published nullifier / output commitment that the circuit does not produce
        let mut s = st.clone();
        s.nullifiers[0][0] ^= 1;
        assert!(!failing_rows(&s, &w).is_empty(), "wrong nullifier");
        let mut s = st.clone();
        s.cm_out[1][0] ^= 1;
        assert_eq!(failing_rows(&s, &w), vec![row_of(Role::O3(1))]);

        // a note that is not in the tree: Eve knows rho, value, rand and the path, not Alice's sk
        let mut w2 = w.clone();
        w2.inputs[0].sk = sk(66);
        let s = build_statement(BINDING, ASSET, st.anchor, 0, 0, st.fee, &w2);
        assert_eq!(failing_rows(&s, &w2), vec![row_of(Role::Merkle(0, 31))]);

        // a forged sibling on the path
        let mut w2 = w.clone();
        w2.inputs[1].path[5][2] ^= 1;
        assert_eq!(failing_rows(&st, &w2), vec![row_of(Role::Merkle(1, 31))]);
    }

    /// The attack the range check exists for. Without it, limbs are field elements and the balance
    /// equation holds modulo p, so X + (p - X + 98) + 2 = 100 "balances" while the two notes carry
    /// about p units between them. Every other constraint must pass; only the range window may fail.
    #[test]
    fn range_check_blocks_field_wraparound_minting() {
        let (st, w) = transfer();
        let x = 1_000_000_000u32;
        let limbs = Limbs {
            outs: [[x, 0, 0, 0], [MODULUS - x + 98, 0, 0, 0]],
            ..Limbs::honest(&w)
        };
        let mut s = st.clone();
        for j in 0..N_OUT {
            s.cm_out[j] = note_commitment_limbs(&w.outputs[j].pk, &limbs.outs[j], ASSET, &s.nullifiers[j], &w.outputs[j].rand);
        }
        assert!(Statement::from_values(&s.to_values()).is_ok());
        let trace = build_trace_with_limbs(&s, &w, &limbs);
        let report = check_all_constraints(&ShieldAir, &trace, &public_values(&s), Some(500));
        let rows: Vec<usize> = report.failures.iter().map(|f| f.row).collect();
        assert!(!rows.is_empty(), "the minting trace was accepted");
        assert!(rows.iter().all(|&r| r == WIN0 + 15), "only the range check may fail, got rows {rows:?}");
    }

    /// Every live cell of an honest trace is constrained: changing any one makes some constraint
    /// fail. Only the dead cells below (unused lanes and Merkle columns on rows that do not use them)
    /// may change freely.
    #[test]
    fn every_live_trace_cell_is_constrained() {
        let (st, w) = transfer();
        let trace = build_trace(&st, &w);
        let pubs = public_values(&st);
        let is_dead = |row: usize, col: usize| -> bool {
            let merkle = matches!(role(row), Role::Merkle(..));
            let in_win = (WIN0..WIN0 + 16).contains(&row);
            (col >= COL_SIB && col < COL_DIR + 1 && !merkle)
                || (col >= COL_BITS && col < COL_ACC && !in_win)
                || (col >= COL_ACC && col < COL_P2 && !(WIN0..=WIN0 + 16).contains(&row))
        };
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let (mut checked, mut dead) = (0, 0);
        for _ in 0..400 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let (row, col) = (((state >> 33) as usize) % ROWS, ((state >> 12) as usize) % WIDTH);
            let mut t = trace.clone();
            t.values[row * WIDTH + col] += BabyBear::ONE;
            let report = check_all_constraints(&ShieldAir, &t, &pubs, Some(1));
            if report.is_ok() {
                assert!(is_dead(row, col), "unconstrained live cell at row {row} col {col}");
                dead += 1;
            }
            checked += 1;
        }
        println!("mutated {checked} cells, {dead} were dead (allowed), the rest were all caught");
    }
}
