use std::collections::HashMap;
use crate::quad_merkle_tree::{MerkleTree, hash_bytes};
use crate::crypto::{self, PublicKey, Signature}; // CHANGED
use crate::utils::hash_hex;
use crate::quad_merkle_tree::ProofNode; // Add this to your imports at the top!

/// Simulated "blockchain" storage for roots and public keys
pub struct Blockchain {
    stored_roots: HashMap<String, [u8; 32]>,
    pubkeys: HashMap<String, PublicKey>,
}

impl Blockchain {
    pub fn new() -> Self {
        Blockchain {
            stored_roots: HashMap::new(),
            pubkeys: HashMap::new(),
        }
    }

    /// Store root and associated public key (client registers)
    pub fn store_root(&mut self, filename: &str, root: [u8; 32], pk: PublicKey) {
        self.stored_roots.insert(filename.to_string(), root);
        self.pubkeys.insert(filename.to_string(), pk);
        println!(); // prints one blank line
        println!(); // another blank line

        println!("Blockchain: stored root for '{}': {}", filename, hash_hex(&root));
    }

    /// Compute root from raw signatures provided by cloud (we hash signature bytes into leaves)
    pub fn compute_root_from_signatures(&self, signatures: &[Signature]) -> [u8; 32] {
        let leaves: Vec<_> = signatures.iter().map(|s| hash_bytes(&s.to_bytes())).collect();
        let tree = MerkleTree::build_from_leaves(leaves);
        tree.root()
    }

    /// Verify signatures (all) using registered public key
    pub fn verify_signatures(&self, filename: &str, signatures: &[Signature], blocks: Option<&[Vec<u8>]>) -> bool {
        if let Some(pk) = self.pubkeys.get(filename) {
            // For each signature, verify signature over the corresponding block bytes
            if let Some(blocks) = blocks {
                if blocks.len() != signatures.len() { return false; }
                for (b, s) in blocks.iter().zip(signatures.iter()) {
                    if !crypto::verify_bytes(pk, b, s) {
                        return false;
                    }
                }
                true
            } else {
                // If blocks are not provided, we cannot verify signatures -> return false conservatively
                false
            }
        } else {
            false
        }
    }

    /// Full verification: 1) verify signatures, 2) compute root' and compare to stored root
    pub fn verify_root(&self, filename: &str, signatures: &[Signature], blocks: Option<&[Vec<u8>]>) -> bool {
        // 1) verify signatures
        let sig_ok = self.verify_signatures(filename, signatures, blocks);
        if !sig_ok {
            println!("Blockchain: signature verification failed for '{}'", filename);
            return false;
        }

        // 2) compute root' and compare
        let computed = self.compute_root_from_signatures(signatures);
        if let Some(stored) = self.stored_roots.get(filename) {
            let equal = stored == &computed;
            println!("Blockchain: stored root = {}, computed root = {}, match = {}",
                hash_hex(stored), hash_hex(&computed), equal);
            equal
        } else {
            println!("Blockchain: no stored root for '{}'", filename);
            false
        }
    }
    /// Full verification for an audit challenge
    pub fn verify_audit(&self, filename: &str, indices: &[usize], signatures: &[Signature], blocks: &[Vec<u8>], proofs: &[Vec<ProofNode>]) -> bool {
        let pk = match self.pubkeys.get(filename) {
            Some(key) => key,
            None => return false,
        };
        let stored_root = match self.stored_roots.get(filename) {
            Some(root) => root,
            None => return false,
        };

        for i in 0..signatures.len() {
            // 1) Verify the ZSS Bilinear Pairing
            if !crypto::verify_bytes(pk, &blocks[i], &signatures[i]) {
                println!("Blockchain: Pairing verification failed for block index {}", indices[i]);
                return false;
            }

            // 2) Verify the Merkle Proof (Auxiliary Information) against the stored Root
            let leaf_hash = hash_bytes(&signatures[i].to_bytes());
            if !MerkleTree::verify_proof(leaf_hash, &proofs[i], *stored_root) {
                println!("Blockchain: Merkle proof verification failed for block index {}", indices[i]);
                return false;
            }
        }
        true
    }
}
