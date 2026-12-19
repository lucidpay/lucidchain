//! Pins the shield verifier identity. Fails until pinned, on purpose: an unpinned vk_id would let
//! an unnoticed constant or constraint-version change through.
//! First run:  cargo test -p av-shield --test vk_id -- --nocapture   then paste the printed value.
use av_shield::config::{vk_descriptor, vk_id};

const GOLDEN_VK_ID: &str = "a6f6fb50787503c3412663026ceca4df3e979d64846fc80523ab371fd84a9d81";

#[test]
fn vk_id_is_stable() {
    let hex: String = vk_id().iter().map(|b| format!("{b:02x}")).collect();
    println!("vk_id = {hex}");
    println!("descriptor = {}", vk_descriptor());
    assert!(!GOLDEN_VK_ID.is_empty(), "GOLDEN_VK_ID is not pinned: paste {hex}");
    assert_eq!(hex, GOLDEN_VK_ID, "vk_id changed: a constant, the AIR version or the row program changed");
}
