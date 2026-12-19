# Reference implementations (development only)

Not part of the node build. They exist to cross-check the Go port in ../ against Plonky3.

    cargo fetch                          # in rust_reference/, so the p3-baby-bear 0.8.0 source is in ~/.cargo
    python3 poseidon2_bb16.py            # must print MATCH for pk, cm, nf, node (the Rust known answers in av-shield/src/hash.rs)
    python3 tree_vectors.py              # prints the zero-hash and root vectors pinned in ../zk_test.go

If the source is elsewhere: P3_BABY_BEAR_SRC=/path/to/p3-baby-bear-0.8.0/src/poseidon2.rs python3 poseidon2_bb16.py
If Plonky3 or its constants are ever upgraded, rerun both and update ../zk_test.go together with the Rust vk_id.
