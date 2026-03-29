
use crate::quad_merkle_tree::ProofNode; // Add this to your imports at the top!
use crate::quad_merkle_tree::{MerkleTree, hash_bytes};
use crate::crypto::{self, Signature}; // CHANGED: import Signature from our crypto module
use std::collections::HashMap;

#[derive(Clone)]
pub struct StoredFile {
    pub blocks: Vec<Vec<u8>>,
    pub signatures: Vec<Signature>,
    pub merkle: MerkleTree,
}

#[derive(Clone)]
pub struct Cloud {
    files: HashMap<String, StoredFile>,
}

impl Cloud {
    pub fn new() -> Self {
        Cloud { files: HashMap::new() }
    }

    /// Store the file: blocks, signatures, merkle tree built from signature bytes hashed.
    pub fn store(&mut self, filename: &str, blocks: Vec<Vec<u8>>, signatures: Vec<Signature>) {
        // derive leaves as hash(signature_bytes)
        let leaves: Vec<_> = signatures.iter()
            .map(|s| hash_bytes(&s.to_bytes()))
            .collect();

        let merkle = MerkleTree::build_from_leaves(leaves);
        let file = StoredFile { blocks, signatures, merkle };
        self.files.insert(filename.to_string(), file);
    }

    /// Return number of blocks stored for file
    pub fn num_blocks(&self, filename: &str) -> usize {
        self.files.get(filename).map(|f| f.blocks.len()).unwrap_or(0)
    }

    // 🔹🔹 MODIFIED SECTION STARTS HERE 🔹🔹
    /// Respond to audit: return signatures and blocks for *requested* indices only
    /// Previously, this returned *all* signatures/blocks regardless of indices.
    /// Respond to audit: return signatures, blocks, AND Merkle Proofs for requested indices
    pub fn respond_to_audit(&self, filename: &str, indices: &[usize]) -> Option<(Vec<Signature>, Vec<Vec<u8>>, Vec<Vec<ProofNode>>)> {
        self.files.get(filename).map(|f| {
            let mut sigs = Vec::new();
            let mut blocks = Vec::new();
            let mut proofs = Vec::new(); // Store the auxiliary info

            for &i in indices {
                if i < f.signatures.len() {
                    sigs.push(f.signatures[i]);      
                    blocks.push(f.blocks[i].clone()); 
                    
                    // Fetch the Merkle Proof (Auxiliary Info) for this specific signature
                    proofs.push(f.merkle.get_proof(i)); 
                }
            }
            (sigs, blocks, proofs)
        })
    }
    // 🔹🔹 MODIFIED SECTION ENDS HERE 🔹🔹

    /// For testing: corrupt a block (simulates forgery)
    pub fn corrupt_block(&mut self, filename: &str, block_index: usize) {
        if let Some(f) = self.files.get_mut(filename) {
            if block_index < f.blocks.len() {
                f.blocks[block_index].push(0xFFu8); // minor corruption

                // CHANGED: Use the G1 identity point to simulate a forged ZSS signature
                let bad_sig = crypto::Signature { point: bls12_381::G1Affine::identity() };
                f.signatures[block_index] = bad_sig;

                // recompute merkle leaves from modified signatures
                let leaves: Vec<_> = f.signatures.iter().map(|s| hash_bytes(&s.to_bytes())).collect();
                f.merkle = MerkleTree::build_from_leaves(leaves);
            }
        }
    }
    
}

