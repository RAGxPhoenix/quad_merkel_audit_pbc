mod client;
mod cloud;
mod blockchain;
mod crypto;
mod quad_merkle_tree;
mod utils;

use crate::client::Client;
use crate::cloud::Cloud;
use crate::blockchain::Blockchain;
use std::env;
use std::fs;
use std::process;
use std::time::Instant;



fn main() {
    let start = Instant::now();

    // parse command-line args:
    // Usage:
    //   cargo run -- path/to/file.txt [challenge_size]
    // if no args provided, fall back to built-in demo data.
    let args: Vec<String> = env::args().collect();

    // --- Setup ---
    let mut cloud = Cloud::new();
    let mut bc = Blockchain::new();

    // Client (generates keypair)
    let client = Client::new();

    // Determine data source and filename label
    let (filename_label, data_vec) = if args.len() >= 2 {
        // user provided a file path
        let path = &args[1];
        match fs::read(path) {
            Ok(bytes) => {
                // derive a simple filename label from the path (last path segment)
                let label = match std::path::Path::new(path).file_name() {
                    Some(name) => name.to_string_lossy().to_string(),
                    None => path.clone(),
                };
                (label, bytes)
            }
            Err(e) => {
                eprintln!("Failed to read '{}': {}", path, e);
                process::exit(1);
            }
        }
    } else {
        // no args: use demo data
        let label = "demo-file".to_string();
        let demo = b"The quick brown fox jumps over the lazy dog. \
            This is an example file to demonstrate quad Merkle tree-based auditing. \
            We'll split it into multiple 2KB-ish blocks to build the tree.".to_vec();
        (label, demo)
    };

    // Upload file (client -> cloud, store root on blockchain)
    client.upload_file(&filename_label, data_vec.clone(), &mut cloud, &mut bc);

    // Determine challenge size (optional second arg). Default = 2.
    let challenge_size: usize = if args.len() >= 3 {
        match args[2].parse() {
            Ok(n) if n > 0 => n,
            _ => {
                eprintln!("Invalid challenge size '{}'. It must be a positive integer.", args[2]);
                process::exit(1);
            }
        }
    } else {
        460usize
    };

    // Issue an audit (challenge size b)
    client.audit_request(&filename_label, challenge_size, &cloud, &mut bc);
    let duration = start.elapsed();
    println!();
    println!("Total execution time: {:?}", duration);

    // Show that tampering fails verification:
    println!("\n-- Simulating forgery (tampering) --");
    let mut cloud_tampered = cloud.clone();
    // corrupt a random block index if possible; otherwise corrupt index 0
    let num = cloud_tampered.num_blocks(&filename_label);
    let corrupt_idx = if num == 0 { 0 } else { 0 }; // keep deterministic for demo; change if you want randomness
    cloud_tampered.corrupt_block(&filename_label, corrupt_idx);
    client.audit_request(&filename_label, challenge_size, &cloud_tampered, &mut bc);

    let duration = start.elapsed();
    println!();
    println!("Total execution time: {:?}", duration);
}


// running command -> "cargo run -- /filepath no_of_challenged_blocks"