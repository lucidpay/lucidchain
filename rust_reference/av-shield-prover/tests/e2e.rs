//! End to end: a real proof bound to a chain, submitter and ciphertexts, checked against the verifier.
//! Fixtures come from av-shield's testkit (TEST keys: never real funds).
use av_shield::hash::{Digest, MODULUS};
use av_shield::model::{build_statement, Witness};
use av_shield::proof::{verify_bytes, Verdict};
use av_shield::statement::*;
use av_shield::testkit::{shield, transfer};
use av_shield_prover::binding::{compute_binding, limbs_from_binding, BindingFields};
use av_shield_prover::request::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bech32::{Bech32, Hrp};

const CHAIN: &str = "lucidchain-local-1";
const ENTROPY: [u8; 64] = [0x6b; 64]; // test only: the binary uses OS entropy

fn addr(b: u8) -> String {
    bech32::encode::<Bech32>(Hrp::parse("cosmos").unwrap(), &[b; 20]).unwrap()
}
fn ct(fill: u8) -> Vec<u8> {
    vec![fill; CIPHERTEXT_BYTES]
}

fn request(st: &Statement, w: &Witness, cts: &[Vec<u8>], recipient: &str) -> Request {
    Request {
        chain_id: CHAIN.into(),
        address_prefix: "cosmos".into(),
        denom: "uxlcd".into(),
        asset_id: st.asset,
        submitter: addr(1),
        recipient: recipient.into(),
        anchor: st.anchor,
        v_pub_in: st.v_pub_in,
        v_pub_out: st.v_pub_out,
        fee: st.fee,
        inputs: w
            .inputs
            .iter()
            .map(|n| InputReq {
                real: n.real,
                sk: n.sk,
                rho: n.rho,
                value: n.value,
                rand: n.rand,
                index: n.index,
                path: if n.real { n.path.to_vec() } else { vec![] },
            })
            .collect(),
        outputs: w.outputs.iter().map(|o| OutputReq { pk: o.pk, value: o.value, rand: o.rand }).collect(),
        ciphertexts: cts.iter().map(|c| B64.encode(c)).collect(),
    }
}

fn digest_from_b64(s: &str) -> Digest {
    let b = B64.decode(s).unwrap();
    assert_eq!(b.len(), 32);
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

/// Rebuilds the public values the CHAIN would derive from a message, with its own binding computation.
fn chain_values(m: &Message, cts: &[Vec<u8>], recipient: &[u8]) -> Vec<u32> {
    let vk = av_shield::config::vk_id();
    let sub = bech32::decode(&m.submitter).unwrap().1;
    let b = compute_binding(&BindingFields {
        chain_id: CHAIN, vk_id: &vk, denom: &m.denom, submitter: &sub, recipient, ciphertexts: cts,
    });
    let mut st = Statement {
        binding: limbs_from_binding(&b),
        asset: 1,
        anchor: digest_from_b64(&m.anchor),
        nullifiers: [digest_from_b64(&m.nullifiers[0]), digest_from_b64(&m.nullifiers[1])],
        cm_out: [digest_from_b64(&m.cm_out[0]), digest_from_b64(&m.cm_out[1])],
        v_pub_in: m.v_pub_in.parse().unwrap(),
        v_pub_out: m.v_pub_out.parse().unwrap(),
        fee: m.fee.parse().unwrap(),
    };
    st.asset = 1;
    st.to_values()
}

#[test]
fn shield_deposit_verifies_and_is_bound_to_its_context() {
    let (st, w) = shield(); // 100 in = 97 to Alice + 0 dummy + 3 fee, both inputs dummies
    let cts = vec![ct(1), ct(2)];
    let out = prove_request(&request(&st, &w, &cts, ""), &ENTROPY).unwrap();
    let proof = B64.decode(&out.message.proof).unwrap();
    println!("proof = {} bytes", proof.len());

    // what the chain derives from the message, independently, must verify
    let good = chain_values(&out.message, &cts, &[]);
    assert_eq!(verify_bytes(&good, &proof), Verdict::Valid);

    // the same proof under any other context must NOT verify
    let mut other = cts.clone();
    other[1][0] ^= 1; // one ciphertext bit
    assert_eq!(verify_bytes(&chain_values(&out.message, &other, &[]), &proof), Verdict::Invalid);
    assert_eq!(verify_bytes(&chain_values(&out.message, &cts, &[9; 20]), &proof), Verdict::Invalid, "redirected recipient");
    let mut m2 = out.message;
    m2.denom = "uother".into();
    assert_eq!(verify_bytes(&chain_values(&m2, &cts, &[]), &proof), Verdict::Invalid, "other denom");
    assert_eq!(out.vk_id, "a6f6fb50787503c3412663026ceca4df3e979d64846fc80523ab371fd84a9d81");
}

#[test]
fn private_transfer_with_real_inputs_verifies() {
    let (st, w) = transfer();
    let cts = vec![ct(3), ct(4)];
    let out = prove_request(&request(&st, &w, &cts, ""), &ENTROPY).unwrap();
    let proof = B64.decode(&out.message.proof).unwrap();
    assert_eq!(verify_bytes(&chain_values(&out.message, &cts, &[]), &proof), Verdict::Valid);
}

#[test]
fn refuses_requests_the_chain_would_reject() {
    let (st, w) = shield();
    let ok = || request(&st, &w, &[ct(1), ct(2)], "");
    let err = |r: Request| prove_request(&r, &ENTROPY).err().expect("must be refused");

    let mut r = ok();
    r.ciphertexts[0] = B64.encode(vec![0u8; CIPHERTEXT_BYTES - 1]);
    assert!(err(r).contains("exactly"));

    let mut r = ok();
    r.ciphertexts.pop();
    assert!(err(r).contains("ciphertexts"));

    let mut r = ok();
    r.recipient = addr(2); // v_pub_out == 0 but a recipient is given
    assert!(err(r).contains("recipient"));

    let mut r = ok();
    r.submitter = bech32::encode::<Bech32>(Hrp::parse("other").unwrap(), &[1; 20]).unwrap();
    assert!(err(r).contains("prefix"));

    let mut r = ok();
    r.fee += 1; // statement no longer balances
    assert!(err(r).contains("Unbalanced"));

    let mut r = ok();
    r.inputs[0].sk[0] = MODULUS; // non-canonical witness
    assert!(err(r).contains("NonCanonical"));

    let (st2, w2) = transfer();
    let mut r = request(&st2, &w2, &[ct(1), ct(2)], "");
    r.inputs[0].path.pop(); // a real input with a short path
    assert!(err(r).contains("path"));
    let mut r = request(&st2, &w2, &[ct(1), ct(2)], "");
    r.anchor[0] ^= 1; // wrong anchor: the note is not in that tree
    assert!(err(r).contains("NotInTree"));
}

#[test]
fn unknown_json_fields_are_rejected() {
    let bad = r#"{"chain_id":"x","oops":1}"#;
    assert!(serde_json::from_str::<Request>(bad).is_err());
    let _ = build_statement; // keep the import honest across feature changes
}