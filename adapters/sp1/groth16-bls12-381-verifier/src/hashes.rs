//! Digests of the public values, as committed to by SP1's Groth16 circuit.

use sha2::{Digest, Sha256};

/// SHA-256 of `public_values`, reduced to the 253 bits the circuit commits to.
pub(crate) fn sha256_digest(public_values: &[u8]) -> [u8; 32] {
    mask(Sha256::digest(public_values).into())
}

/// BLAKE3 of `public_values`, reduced to the 253 bits the circuit commits to.
pub(crate) fn blake3_digest(public_values: &[u8]) -> [u8; 32] {
    mask(blake3::hash(public_values).into())
}

fn mask(mut digest: [u8; 32]) -> [u8; 32] {
    digest[0] &= 0x1F;
    digest
}
