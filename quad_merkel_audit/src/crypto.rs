use bls12_381::{pairing, G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use ff::Field;
use group::Curve;
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};

/// ZSS Signature is a single point on the G1 curve (compressed to 48 bytes)
#[derive(Clone, Copy, Debug)]
pub struct ZssSignature {
    pub point: G1Affine,
}

impl ZssSignature {
    /// Compress the G1 point to raw bytes for hashing into the Merkle Tree
    pub fn to_bytes(&self) -> [u8; 48] {
        self.point.to_compressed()
    }
}

/// ZSS Public Key is a point on the G2 curve
#[derive(Clone, Debug, PartialEq)]
pub struct ZssPublicKey {
    pub point: G2Affine,
}

/// Keypair holds the scalar secret and the G2 public point
#[derive(Clone)]
pub struct Keypair {
    pub secret: Scalar,
    pub public: ZssPublicKey,
}

/// Helper: Map an arbitrary message to a Scalar field element H(m)
fn hash_to_scalar(data: &[u8]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let hash = hasher.finalize();
    
    // Convert hash to a 32-byte array. 
    // To ensure it fits within the BLS12-381 scalar field size without overflowing,
    // we mask off the top bits of the last byte (little-endian).
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&hash);
    buf[31] &= 0x3F; 
    
    // Safely convert bytes to a Scalar
    Scalar::from_bytes(&buf).unwrap()
}

impl Keypair {
    pub fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        // x: Random secret scalar
        let secret = Scalar::random(rng);
        
        // Y = x * Q (where Q is the generator of G2)
        let q = G2Projective::generator();
        let public_projective = q * secret;
        
        Self {
            secret,
            public: ZssPublicKey { point: public_projective.to_affine() },
        }
    }

    /// ZSS Sign: S = (1 / (x + H(m))) * P
    pub fn sign(&self, data: &[u8]) -> ZssSignature {
        let h = hash_to_scalar(data);
        
        // denominator = x + H(m)
        let denominator = self.secret + h;
        
        // invert the denominator
        let inv = denominator.invert().unwrap();
        
        // S = P * inv (where P is the generator of G1)
        let p = G1Projective::generator();
        let s = p * inv;
        
        ZssSignature { point: s.to_affine() }
    }
}

pub type PublicKey = ZssPublicKey;
pub type Signature = ZssSignature;

pub fn generate_keypair() -> Keypair {
    let mut csprng = OsRng;
    Keypair::generate(&mut csprng)
}

pub fn sign_bytes(keypair: &Keypair, data: &[u8]) -> Signature {
    keypair.sign(data)
}

/// ZSS Verify: e(S, Y + H(m)*Q) == e(P, Q)
pub fn verify_bytes(pk: &PublicKey, data: &[u8], sig: &Signature) -> bool {
    let h = hash_to_scalar(data);
    let q = G2Projective::generator();
    
    // R = Y + H(m)*Q
    let r_projective = G2Projective::from(pk.point) + (q * h);
    let r_affine = r_projective.to_affine();
    
    let p_affine = G1Affine::generator();
    let q_affine = G2Affine::generator();
    
    // Calculate the bilinear pairings
    let pairing1 = pairing(&sig.point, &r_affine);
    let pairing2 = pairing(&p_affine, &q_affine);
    
    // If the pairings match, the signature is valid!
    pairing1 == pairing2
}