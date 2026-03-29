use crate::crypto::{self, Signature}; // CHANGED
use crate::utils::random_indices; // Make sure this is imported at the top!
use crate::blockchain::Blockchain;
use crate::cloud::Cloud;
use crate::quad_merkle_tree::{MerkleTree, hash_bytes};
use crate::utils::hash_hex;
use crate::utils::split_into_blocks;

pub struct Client {
    pub keypair: crypto::Keypair,
}

impl Client {
    pub fn new() -> Self {
        let kp = crypto::generate_keypair();
        Client { keypair: kp }
    }

    /// Upload flow: split, sign, build merkle tree on tags, send to cloud and blockchain
    pub fn upload_file(&self, filename: &str, data: Vec<u8>, cloud: &mut Cloud, bc: &mut Blockchain) {
        let blocks = split_into_blocks(&data, 2048);

        let mut signatures: Vec<Signature> = Vec::new();
        for b in &blocks {
            let sig = crypto::sign_bytes(&self.keypair, b);
            signatures.push(sig);
        }

        let leaves: Vec<_> = signatures.iter().map(|s| hash_bytes(&s.to_bytes())).collect();
        let merkle = MerkleTree::build_from_leaves(leaves);
        let root = merkle.root();

        bc.store_root(filename, root, self.keypair.public.clone());
        cloud.store(filename, blocks, signatures);

        println!("Client: uploaded '{}' and stored root {}", filename, hash_hex(&root));
    }

    /// Audit: pick b random indices, ask cloud, forward to blockchain for verification
    pub fn audit_request(&self, filename: &str, b: usize, cloud: &Cloud, bc: &mut Blockchain) {
        let total_blocks = cloud.num_blocks(filename);
        if total_blocks == 0 {
            println!("Client: Cloud had no file '{}'", filename);
            return;
        }

        // Pick 'b' random blocks (or all of them if the file has fewer than 'b' blocks)
        let challenge_indices = random_indices(total_blocks, b);
        
        println!("Client: issuing audit for '{}', challenging {} blocks (out of {})", filename, challenge_indices.len(), total_blocks);

        let resp = cloud.respond_to_audit(filename, &challenge_indices);
        if resp.is_none() {
            println!("Client: Cloud failed to respond.");
            return;
        }
        let (signatures, blocks, proofs) = resp.unwrap();

        // Pass the challenged data to the blockchain for verification
        let verified = bc.verify_audit(filename, &challenge_indices, &signatures, &blocks, &proofs);
        println!("Client: final verification = {}", verified);
    }
}
