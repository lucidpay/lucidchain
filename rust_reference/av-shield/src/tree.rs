//! Reference note-commitment tree: append-only, fixed depth, Poseidon2 compression.
//! Sparse (a map of non-empty nodes plus precomputed empty-subtree hashes), so depth 32 is cheap.
//! The chain keeps the same structure incrementally; Go must reproduce `root` bit for bit.

use std::collections::HashMap;

use crate::hash::{compress, Digest, ZERO_DIGEST};

/// Empty-subtree hashes: z[0] is an empty leaf, z[h+1] = compress(z[h], z[h]).
pub fn zero_hashes(depth: usize) -> Vec<Digest> {
    let mut z = vec![ZERO_DIGEST];
    for h in 0..depth {
        z.push(compress(&z[h], &z[h]));
    }
    z
}

/// Root implied by a leaf, its position and its sibling path (level 0 first).
pub fn root_from_path(leaf: &Digest, index: u64, path: &[Digest]) -> Digest {
    let mut cur = *leaf;
    for (h, sib) in path.iter().enumerate() {
        cur = if (index >> h) & 1 == 0 { compress(&cur, sib) } else { compress(sib, &cur) };
    }
    cur
}

pub struct Tree {
    depth: usize,
    zeros: Vec<Digest>,
    nodes: HashMap<(usize, u64), Digest>,
    len: u64,
}

impl Tree {
    pub fn new(depth: usize) -> Self {
        Self { depth, zeros: zero_hashes(depth), nodes: HashMap::new(), len: 0 }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn node(&self, level: usize, idx: u64) -> Digest {
        self.nodes.get(&(level, idx)).copied().unwrap_or(self.zeros[level])
    }

    pub fn root(&self) -> Digest {
        self.node(self.depth, 0)
    }

    /// Appends a leaf and returns its index. Panics if the tree is full.
    pub fn append(&mut self, leaf: Digest) -> u64 {
        assert!(self.len < 1u64 << self.depth, "tree is full");
        let index = self.len;
        self.len += 1;
        self.nodes.insert((0, index), leaf);
        let mut cur = leaf;
        for h in 0..self.depth {
            let i = index >> h;
            let sib = self.node(h, i ^ 1);
            cur = if i & 1 == 0 { compress(&cur, &sib) } else { compress(&sib, &cur) };
            self.nodes.insert((h + 1, i >> 1), cur);
        }
        index
    }

    pub fn auth_path(&self, index: u64) -> Vec<Digest> {
        assert!(index < self.len);
        (0..self.depth).map(|h| self.node(h, (index >> h) ^ 1)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: u32) -> Digest {
        core::array::from_fn(|k| 1000 * i + k as u32 + 1)
    }

    #[test]
    fn empty_root_is_the_top_zero_hash() {
        let t = Tree::new(8);
        assert_eq!(t.root(), zero_hashes(8)[8]);
    }

    #[test]
    fn every_path_verifies_and_the_root_moves() {
        let mut t = Tree::new(6);
        let mut roots = vec![t.root()];
        for i in 0..20 {
            t.append(leaf(i));
            roots.push(t.root());
        }
        for w in roots.windows(2) {
            assert_ne!(w[0], w[1], "appending must change the root");
        }
        for i in 0..20u64 {
            let p = t.auth_path(i);
            assert_eq!(root_from_path(&leaf(i as u32), i, &p), t.root());
            // wrong position or wrong leaf must not verify
            assert_ne!(root_from_path(&leaf(i as u32), i ^ 1, &p), t.root());
            assert_ne!(root_from_path(&leaf(i as u32 + 1), i, &p), t.root());
        }
    }

    #[test]
    fn depth_32_works() {
        let mut t = Tree::new(32);
        let i = t.append(leaf(1));
        assert_eq!(root_from_path(&leaf(1), i, &t.auth_path(i)), t.root());
    }
}
