use sha2::{Digest, Sha256};

use rayon::prelude::*;

/// Fixed-size 32-byte hash
pub type Hash = [u8; 32];

#[derive(Clone, Debug)]
pub struct ProofNode {
    /// sibling hashes (up to 3 siblings in a 4-ary group)
    pub siblings: Vec<Hash>,
    /// position of the target inside its group {0,1,2,3}
    pub position: usize,
}

#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// levels[0] = leaves, levels[last] = root (single element)
    pub levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Build a quad Merkle tree from leaf hashes.
    /// If leaves length isn't a multiple of 4, the last element is duplicated as padding.
    pub fn build_from_leaves(leaves: Vec<Hash>) -> Self {
        let mut levels = Vec::new();
        let mut current = leaves;
        levels.push(current.clone());

        while current.len() > 1 {
            let mut parents = Vec::new();
            let mut i = 0usize;
            while i < current.len() {
                // gather up to 4 children (duplicate last if needed)
                let mut group: Vec<Hash> = Vec::with_capacity(4);
                for j in 0..4 {
                    let idx = if i + j < current.len() { i + j } else { current.len() - 1 };
                    group.push(current[idx]);
                }
                // hash concatenated 4 children
                let mut hasher = Sha256::new();
                for g in &group {
                    hasher.update(g);
                }
                let p = hasher.finalize();
                let mut p_arr = [0u8; 32];
                p_arr.copy_from_slice(&p);
                parents.push(p_arr);
                i += 4;
            }
            current = parents;
            levels.push(current.clone());
        }

        MerkleTree { levels }
    }

    pub fn root(&self) -> Hash {
        self.levels.last().unwrap()[0]
    }

    /// Return a proof (ProofNode per level) for a leaf index.
    pub fn get_proof(&self, leaf_index: usize) -> Vec<ProofNode> {
        let mut proof = Vec::new();
        let mut idx = leaf_index;

        for lvl in 0..(self.levels.len() - 1) {
            let level_nodes = &self.levels[lvl];
            let group_start = (idx / 4) * 4;
            let pos_in_group = idx % 4;

            let mut siblings = Vec::new();
            for j in 0..4 {
                let sibling_idx = group_start + j;
                if j != pos_in_group {
                    if sibling_idx < level_nodes.len() {
                        siblings.push(level_nodes[sibling_idx]);
                    } else {
                        siblings.push(level_nodes[level_nodes.len() - 1]);
                    }
                }
            }

            proof.push(ProofNode { siblings, position: pos_in_group });
            idx = group_start / 4; // parent index at next level
        }

        proof
    }

    /// Verify proof: reconstruct root from leaf_hash and proof, compare with expected root
    pub fn verify_proof(leaf_hash: Hash, proof: &[ProofNode], expected_root: Hash) -> bool {
        let mut cur_hash = leaf_hash;

        for node in proof {
            let mut group: Vec<Hash> = Vec::with_capacity(4);
            let mut sib_iter = node.siblings.iter();
            for pos in 0..4 {
                if pos == node.position {
                    group.push(cur_hash);
                } else {
                    if let Some(s) = sib_iter.next() {
                        group.push(*s);
                    } else {
                        group.push(cur_hash); // fallback
                    }
                }
            }
            let mut hasher = Sha256::new();
            for g in &group {
                hasher.update(g);
            }
            let p = hasher.finalize();
            let mut p_arr = [0u8; 32];
            p_arr.copy_from_slice(&p);
            cur_hash = p_arr;
        }

        cur_hash == expected_root
    }
}

/// helper: hash raw bytes into Hash (SHA-256)
pub fn hash_bytes(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}
