//! Hashes messages of every length and alignment with [`zkaleido_sha256`] inside a guest.
//!
//! The unit tests of that crate cannot call a real SHA-256 precompile. This program does, and the
//! runner compares what it commits with [`expected_hashes`].

use sha2::{Digest, Sha256};
use zkaleido::ZkVmEnvBorsh;
use zkaleido_sha256::Hasher;

pub mod program;

/// Guests read messages in words of up to this many bytes.
const WORD_SIZE: usize = 8;

/// Commits the hashes of [`expected_hashes`], for the maximum length it reads as input.
pub fn process_sha256_check(zkvm: &impl ZkVmEnvBorsh) {
    let max_len: u32 = zkvm.read_borsh();
    let mut hasher = Hasher::new();
    let mut hashes = Vec::new();
    for_each_message(max_len, |message| {
        let single = hasher.hash(message);
        let double = hasher.double_hash(message);
        let single_pair = hasher.hash_pair(&single, &double);
        let double_pair = hasher.double_hash_pair(&single, &double);
        hashes.extend([single, double, single_pair, double_pair].map(|hash| hash.to_bytes()));
    });
    zkvm.commit_borsh(&hashes);
}

/// Computes the hashes with [`sha2`], for every message of up to `max_len` bytes at every
/// alignment.
///
/// Each message gives four: its single and double hash, then the single and double hash of those
/// two together.
pub fn expected_hashes(max_len: u32) -> Vec<[u8; 32]> {
    let sha256 = |message: &[u8]| <[u8; 32]>::from(Sha256::digest(message));
    let mut hashes = Vec::new();
    for_each_message(max_len, |message| {
        let single = sha256(message);
        let double = sha256(&single);
        let single_pair = sha256(&[single, double].concat());
        hashes.extend([single, double, single_pair, sha256(&single_pair)]);
    });
    hashes
}

/// Calls `f` with one message for each length up to `max_len` and each offset in a word.
fn for_each_message(max_len: u32, mut f: impl FnMut(&[u8])) {
    let max_len = max_len as usize;
    let content: Vec<u8> = (0..max_len)
        .map(|i| (i as u8).wrapping_mul(151) ^ 0x5a)
        .collect();
    let mut buffer = vec![0; max_len + 2 * WORD_SIZE];
    let first_word = buffer.as_ptr().addr().wrapping_neg() % WORD_SIZE;
    for offset in 0..WORD_SIZE {
        // Bytes next to a message must not change its hash, so make them nonzero.
        buffer.fill(0xff);
        let message = &mut buffer[first_word + offset..][..max_len];
        message.copy_from_slice(&content);
        for len in 0..=max_len {
            f(&message[..len]);
        }
    }
}
