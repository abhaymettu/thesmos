#![forbid(unsafe_code)]

use thesmos_contracts::bytes_to_hex;

/// RFC 9162 domain-separated BLAKE3 leaf hash (`0x00 || payload`).
pub fn merkle_leaf_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// RFC 9162 domain-separated BLAKE3 interior node hash (`0x01 || left || right`).
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes the exact RFC 9162 Merkle tree root over `leaves` using the largest power-of-two split.
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(b"").as_bytes(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_merkle_root(&leaves[..k]);
            let right = compute_merkle_root(&leaves[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

pub fn compute_merkle_root_hex(leaves: &[[u8; 32]]) -> String {
    bytes_to_hex(&compute_merkle_root(leaves))
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut p = 1usize;
    while (p << 1) < n {
        p <<= 1;
    }
    p
}
