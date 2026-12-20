//! The proof binding, bit for bit the same as x/shield/zk/binding.go (`ComputeBinding`,
//! `BindingToLimbs`). The chain recomputes it from the transaction and never accepts one from the
//! submitter, so any drift between the two implementations makes every honest proof fail.
use sha2::{Digest, Sha256};

pub const DOMAIN: &str = "lucidchain/shield/v1/binding";

pub struct BindingFields<'a> {
    pub chain_id: &'a str,
    pub vk_id: &'a [u8; 32],
    pub denom: &'a str,
    pub submitter: &'a [u8],
    /// Empty when v_pub_out == 0.
    pub recipient: &'a [u8],
    pub ciphertexts: &'a [Vec<u8>],
}

fn lp(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_be_bytes());
    h.update(b);
}

pub fn compute_binding(f: &BindingFields) -> [u8; 32] {
    let mut h = Sha256::new();
    lp(&mut h, DOMAIN.as_bytes());
    lp(&mut h, f.chain_id.as_bytes());
    lp(&mut h, f.vk_id);
    lp(&mut h, f.denom.as_bytes());
    lp(&mut h, f.submitter);
    lp(&mut h, f.recipient);
    h.update((f.ciphertexts.len() as u32).to_be_bytes()); // a count, not length-prefixed bytes
    for c in f.ciphertexts {
        lp(&mut h, c);
    }
    h.finalize().into()
}

/// The 32 bytes are one big-endian 256-bit integer; limb i is bits [16i, 16i+16), least significant first.
pub fn limbs_from_binding(d: &[u8; 32]) -> [u32; 16] {
    core::array::from_fn(|i| (d[30 - 2 * i] as u32) << 8 | d[31 - 2 * i] as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed by Go's ComputeBinding on the same input (see zk/binding.go). If this fails, the Rust
    /// prover and the chain disagree and no proof it makes will be accepted.
    #[test]
    fn matches_the_go_vector() {
        let vk: [u8; 32] = core::array::from_fn(|i| i as u8);
        let submitter: Vec<u8> = (1..=20).collect();
        let cts = vec![vec![0xaa, 0xbb], vec![0xcc]];
        let b = compute_binding(&BindingFields {
            chain_id: "lucidchain-local-1",
            vk_id: &vk,
            denom: "uxlcd",
            submitter: &submitter,
            recipient: &[],
            ciphertexts: &cts,
        });
        assert_eq!(hex::encode(b), "44dd742e695225cf371d20976bfa95bf07095418ef291fd0d35b0469a492a477");
        assert_eq!(
            limbs_from_binding(&b),
            [42103, 42130, 1129, 54107, 8144, 61225, 21528, 1801, 38335, 27642, 8343, 14109, 9679, 26962, 29742, 17629]
        );
    }

    #[test]
    fn every_field_matters() {
        let vk = [9u8; 32];
        let cts = vec![vec![1u8], vec![2u8]];
        let base = |chain: &str, denom: &str, sub: &[u8], rcp: &[u8], c: &[Vec<u8>]| {
            compute_binding(&BindingFields { chain_id: chain, vk_id: &vk, denom, submitter: sub, recipient: rcp, ciphertexts: c })
        };
        let b0 = base("c", "d", &[1, 2], &[3], &cts);
        assert_ne!(b0, base("c2", "d", &[1, 2], &[3], &cts));
        assert_ne!(b0, base("c", "d2", &[1, 2], &[3], &cts));
        assert_ne!(b0, base("c", "d", &[1, 3], &[3], &cts));
        assert_ne!(b0, base("c", "d", &[1, 2], &[], &cts));
        assert_ne!(b0, base("c", "d", &[1, 2], &[3], &[vec![1u8], vec![3u8]]));
        assert_ne!(b0, base("c", "d", &[1, 2], &[3], &[vec![1u8]]));
        // moving a byte between adjacent fields must change the hash (length prefixes)
        assert_ne!(base("c", "d", &[1], &[2, 3], &cts), base("c", "d", &[1, 2], &[3], &cts));
    }
}