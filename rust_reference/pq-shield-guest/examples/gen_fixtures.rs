//! Writes shield test fixtures for the Go side and the flips harness: gen_fixtures <out_dir>
//! One proof per testkit scenario, fixed TEST entropy and TEST keys: NEVER use these for real funds.
//! Files: proof_<tag>.bin, pub_<tag>.bin (u32 LE count, then values: what Go's PQPublicInputs makes), vkid.bin.
use av_shield::config::vk_id;
use av_shield::proof::prove_transfer;
use av_shield::statement::NUM_PUBLIC_VALUES;
use av_shield::testkit::{one_real_one_dummy, shield, transfer, unshield};
use std::fs;

fn main() {
    let dir = std::env::args().nth(1).expect("out dir");
    fs::create_dir_all(&dir).unwrap();
    let cases = [("transfer", transfer()), ("shield", shield()), ("unshield", unshield()), ("mixed", one_real_one_dummy())];
    for (tag, (st, w)) in cases {
        let proof = prove_transfer(&st, &w, &[0x11; 64]).unwrap();
        let mut pubs = (NUM_PUBLIC_VALUES as u32).to_le_bytes().to_vec();
        for x in st.to_values() {
            pubs.extend_from_slice(&x.to_le_bytes());
        }
        fs::write(format!("{dir}/proof_{tag}.bin"), &proof).unwrap();
        fs::write(format!("{dir}/pub_{tag}.bin"), &pubs).unwrap();
        eprintln!("{tag}: proof={} bytes, {NUM_PUBLIC_VALUES} public values", proof.len());
    }
    fs::write(format!("{dir}/vkid.bin"), vk_id()).unwrap();
}
