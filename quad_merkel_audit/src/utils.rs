use rand::thread_rng;
use rand::seq::SliceRandom; // This is required for the .shuffle() method
use crate::quad_merkle_tree::Hash;

/// Split bytes into fixed-size blocks (last block may be smaller)
pub fn split_into_blocks(data: &[u8], block_size: usize) -> Vec<Vec<u8>> {
    if block_size == 0 { return vec![]; }
    data.chunks(block_size).map(|s| s.to_vec()).collect()
}

/// Pick `b` random distinct indices from 0..n
pub fn random_indices(n: usize, b: usize) -> Vec<usize> {
    let mut rng = thread_rng();
    let mut indices: Vec<usize> = (0..n).collect();
    indices.shuffle(&mut rng);
    indices.truncate(b.min(n));
    indices
}

/// detection probability Pz = 1 - ((n - x) / n)^m
pub fn calc_detect_prob(n: usize, x: usize, m: usize) -> f64 {
    if n == 0 { return 0.0; }
    if x == 0 { return 0.0; }
    let ratio = ((n - x) as f64) / (n as f64);
    1.0 - ratio.powi(m as i32)
}

/// convenience: convert hash to hex string
pub fn hash_hex(h: &Hash) -> String {
    hex::encode(h)
}
