//! The shield guest's only entry point, end to end, with proofs made in-process from testkit fixtures
//! (TEST keys and entropy: never real funds). Mirrors pq-verifier-guest/tests/serve_frame.rs, plus the
//! statement rules a verifier must enforce BEFORE it looks at the proof.
use av_shield::config::vk_id;
use av_shield::proof::prove_transfer;
use av_shield::statement::*;
use av_shield::testkit::{one_real_one_dummy, shield, transfer, unshield};
use pq_shield_guest::wasm::{serve_frame, FAULT};

const ENTROPY: [u8; 64] = [0x11; 64];

fn encode_pub(vals: &[u32]) -> Vec<u8> {
    let mut v = (vals.len() as u32).to_le_bytes().to_vec();
    for x in vals {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn frame(version: u8, vk: &[u8; 32], pubs: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut f = vec![version];
    f.extend_from_slice(vk);
    f.extend_from_slice(&(pubs.len() as u32).to_le_bytes());
    f.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    f.extend_from_slice(pubs);
    f.extend_from_slice(proof);
    f
}

#[test]
fn real_proof_through_the_wasm_framing_layer() {
    let (st, w) = transfer();
    let proof = prove_transfer(&st, &w, &ENTROPY).unwrap();
    let pubs = encode_pub(&st.to_values());
    let vk = vk_id();
    println!("shield proof: {} bytes", proof.len());

    assert_eq!(serve_frame(&frame(2, &vk, &pubs, &proof)), 0, "valid proof");

    // a different, still well-formed statement: deterministic INVALID, not a fault
    let mut bad = st.clone();
    bad.asset += 1;
    assert_eq!(serve_frame(&frame(2, &vk, &encode_pub(&bad.to_values()), &proof)), 1, "asset + 1");

    // flipped proof bytes -> 1 or 2, never 0, never a fault
    for pos in [0usize, 1, 100, proof.len() / 2, proof.len() - 1] {
        let mut m = proof.clone();
        m[pos] ^= 0x40;
        let s = serve_frame(&frame(2, &vk, &pubs, &m));
        assert!(s == 1 || s == 2, "flip at {pos}: status {s}");
    }

    // infrastructure problems are faults, never verdicts
    assert_eq!(serve_frame(&frame(1, &vk, &pubs, &proof)), FAULT, "bad version");
    assert_eq!(serve_frame(&frame(2, &[9; 32], &pubs, &proof)), FAULT, "unknown vk_id");
    assert_eq!(serve_frame(&frame(2, &vk, &pubs, &proof)[..40]), FAULT, "short frame");
    let mut trailing = frame(2, &vk, &pubs, &proof);
    trailing.push(0);
    assert_eq!(serve_frame(&trailing), FAULT, "length mismatch");
    // pq self-check shaped request (16 values, 1-byte proof): Malformed
    assert_eq!(serve_frame(&frame(2, &vk, &encode_pub(&[0u32; 16]), &[0])), 2);
}

/// The statement rules the AIR relies on are enforced by the verifier and answered MALFORMED,
/// whatever the proof says. Each case would otherwise reach (or fool) the AIR.
#[test]
fn statement_rules_are_enforced_before_the_proof_is_considered() {
    let (st, w) = transfer();
    let proof = prove_transfer(&st, &w, &ENTROPY).unwrap();
    let vk = vk_id();
    let good = st.to_values();
    let mut cases: Vec<(&str, Vec<u32>)> = vec![];

    // the same note spent twice in one transaction: equal nullifiers (the AIR cannot see this)
    let mut v = good.clone();
    let nf0: Vec<u32> = v[PV_NF..PV_NF + 8].to_vec();
    v[PV_NF + 8..PV_NF + 16].copy_from_slice(&nf0);
    cases.push(("duplicate nullifier", v));

    let mut v = good.clone();
    let cm0: Vec<u32> = v[PV_CM_OUT..PV_CM_OUT + 8].to_vec();
    v[PV_CM_OUT + 8..PV_CM_OUT + 16].copy_from_slice(&cm0);
    cases.push(("duplicate output commitment", v));

    let mut v = good.clone();
    v[PV_V_IN] = 1;
    v[PV_V_OUT] = 1;
    cases.push(("both public flows nonzero", v));

    let mut v = good.clone();
    v[PV_FEE + 3] = 1 << 16;
    cases.push(("fee limb >= 2^16", v));

    let mut v = good.clone();
    v[PV_V_IN + 1] = 1 << 16;
    cases.push(("v_pub_in limb >= 2^16", v));

    let mut v = good.clone();
    v[0] = 1 << 16;
    cases.push(("binding limb >= 2^16", v));

    let mut v = good.clone();
    v[PV_ASSET] = MODULUS;
    cases.push(("non-canonical element", v));

    cases.push(("one value short", good[..NUM_PUBLIC_VALUES - 1].to_vec()));

    for (name, vals) in cases {
        let s = serve_frame(&frame(2, &vk, &encode_pub(&vals), &proof));
        assert_eq!(s, 2, "{name}: status {s}, want MALFORMED");
    }

    // One value too many makes the public-input block longer than the wire cap (4 + 4 * NUM_PUBLIC_VALUES
    // bytes). That is a FRAMING violation, so FAULT (the host must reject it first), not a verdict.
    // decode_public_inputs' own unit test covers the MALFORMED answer for the same input.
    let mut long = good.clone();
    long.push(0);
    assert_eq!(serve_frame(&frame(2, &vk, &encode_pub(&long), &proof)), FAULT, "one value too many");
}

/// Flip the low bit of every public value in turn. Everything must be INVALID, except where the flip
/// itself makes the statement ill-formed (both transparent flows nonzero), which is MALFORMED.
#[test]
fn every_public_value_is_bound_for_every_scenario() {
    let vk = vk_id();
    let scenarios = [
        ("transfer", transfer(), None),
        // v_in = 100: flipping ANY of the four v_out limbs (0 -> 1) makes v_out nonzero too: both flows set
        ("shield", shield(), Some(PV_V_OUT..PV_FEE)),
        // v_out = 95: likewise for any of the four v_in limbs
        ("unshield", unshield(), Some(PV_V_IN..PV_V_OUT)),
        ("mixed", one_real_one_dummy(), None),
    ];
    for (name, (st, w), malformed_at) in scenarios {
        let proof = prove_transfer(&st, &w, &ENTROPY).unwrap();
        let pubs = encode_pub(&st.to_values());
        assert_eq!(serve_frame(&frame(2, &vk, &pubs, &proof)), 0, "{name}: the honest proof must be VALID");

        let mut row = String::new();
        for i in 0..NUM_PUBLIC_VALUES {
            let mut bad = pubs.clone();
            bad[4 + 4 * i] ^= 1; // low bit of public value i
            row.push_str(&serve_frame(&frame(2, &vk, &bad, &proof)).to_string());
        }
        let mut expected = "1".repeat(NUM_PUBLIC_VALUES);
        if let Some(range) = malformed_at {
            for i in range {
                expected.replace_range(i..i + 1, "2");
            }
        }
        assert_eq!(row, expected, "{name}: verdict per mutated public value changed");
    }
}
