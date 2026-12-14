//! Verification of SP1 compressed (STARK) proofs, on the host and inside an SP1 guest.
//!
//! The program is identified by its verifying-key digest (`HashableKey::hash_u32`), and the claim
//! is the proof's public values.
//!
//! - **Inside the SP1 zkVM** the guest cannot afford to check a STARK itself. [`verify`] records
//!   the vk digest and `sha256(public_values)` through SP1's deferred-proof syscall, and SP1's
//!   recursion checks the matching proof the host supplied with `SP1Stdin::write_proof` while it
//!   proves the guest. A missing or invalid inner proof means no outer proof. The `proof` bytes are
//!   unused. This crate turns on the `verify` feature of `sp1-zkvm`, so the guest needs no extra
//!   feature.
//! - **Outside the zkVM**, with the `host` feature, [`verify`] checks the bincode-encoded
//!   `SP1Proof::Compressed` with `sp1_verifier::compressed`. Without the feature it returns
//!   [`Sp1CompressedError::HostVerifierDisabled`].
//!
//! This crate is for SP1 guests only. Every `target_os = "zkvm"` build takes the SP1 syscall path,
//! so do not link it into a guest of another zkVM.

#[cfg(all(not(target_os = "zkvm"), feature = "host"))]
use sp1_verifier::compressed::{CompressedError, SP1CompressedVerifierRaw};
use thiserror::Error;
// Only the `host`-gated tests load the proof fixture.
#[cfg(all(test, not(feature = "host")))]
use zkaleido as _;

/// Length of an SP1 program verifying-key digest in bytes: eight `u32` words.
pub const VK_DIGEST_LEN: usize = 32;

/// Errors from SP1 compressed proof verification.
#[derive(Debug, Error)]
pub enum Sp1CompressedError {
    /// The vk digest bytes are not exactly [`VK_DIGEST_LEN`] long.
    #[error("expected a {VK_DIGEST_LEN}-byte vk digest, got {0} bytes")]
    InvalidVkDigestLength(usize),

    /// Native verification was requested but the `host` feature is off.
    #[error("enable the `host` feature to verify SP1 compressed proofs outside the zkVM")]
    HostVerifierDisabled,

    /// The proof was rejected by SP1's compressed verifier.
    #[cfg(all(not(target_os = "zkvm"), feature = "host"))]
    #[error("SP1 compressed proof rejected: {0}")]
    Rejected(#[from] CompressedError),
}

/// Parses a vk digest encoded as eight little-endian `u32` words.
pub fn parse_vk_digest(bytes: &[u8]) -> Result<[u32; 8], Sp1CompressedError> {
    if bytes.len() != VK_DIGEST_LEN {
        return Err(Sp1CompressedError::InvalidVkDigestLength(bytes.len()));
    }
    let mut digest = [0u32; 8];
    for (word, chunk) in digest.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    Ok(digest)
}

/// Encodes a vk digest as eight little-endian `u32` words, the inverse of [`parse_vk_digest`].
pub fn encode_vk_digest(digest: &[u32; 8]) -> [u8; VK_DIGEST_LEN] {
    let mut bytes = [0u8; VK_DIGEST_LEN];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(digest) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Verifies that `proof` is an SP1 compressed proof of the program `vk_digest` with
/// `public_values`. Inside the zkVM this defers the check to SP1's recursion; see the crate docs.
#[cfg(target_os = "zkvm")]
pub fn verify(
    vk_digest: &[u32; 8],
    public_values: &[u8],
    _proof: &[u8],
) -> Result<(), Sp1CompressedError> {
    use sha2::{Digest, Sha256};
    use sp1_zkvm::lib::verify::verify_sp1_proof;

    let mut pv_digest = [0u8; 32];
    pv_digest.copy_from_slice(&Sha256::digest(public_values));
    verify_sp1_proof(vk_digest, &pv_digest);
    Ok(())
}

/// Verifies that `proof` is an SP1 compressed proof of the program `vk_digest` with
/// `public_values`. Inside the zkVM this defers the check to SP1's recursion; see the crate docs.
#[cfg(all(not(target_os = "zkvm"), feature = "host"))]
pub fn verify(
    vk_digest: &[u32; 8],
    public_values: &[u8],
    proof: &[u8],
) -> Result<(), Sp1CompressedError> {
    // The raw verifier takes the vk hash as bincode `[SP1Field; 8]`; a field element is a
    // canonical `u32`, so this is the same eight little-endian words.
    SP1CompressedVerifierRaw::verify_with_public_values(
        proof,
        public_values,
        &encode_vk_digest(vk_digest),
    )?;
    Ok(())
}

/// Verifies that `proof` is an SP1 compressed proof of the program `vk_digest` with
/// `public_values`. Inside the zkVM this defers the check to SP1's recursion; see the crate docs.
#[cfg(all(not(target_os = "zkvm"), not(feature = "host")))]
pub fn verify(
    _vk_digest: &[u32; 8],
    _public_values: &[u8],
    _proof: &[u8],
) -> Result<(), Sp1CompressedError> {
    Err(Sp1CompressedError::HostVerifierDisabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vk_digest_roundtrip() {
        let digest = [1, 2, 3, 4, 5, 6, 7, 0x7f00_0000];
        assert_eq!(parse_vk_digest(&encode_vk_digest(&digest)).unwrap(), digest);
    }

    #[test]
    fn vk_digest_must_be_32_bytes() {
        assert!(matches!(
            parse_vk_digest(&[0u8; 31]),
            Err(Sp1CompressedError::InvalidVkDigestLength(31))
        ));
    }

    #[cfg(feature = "host")]
    mod host {
        use zkaleido::ProofReceiptWithMetadata;

        use super::*;

        /// Vk digest of the `fibonacci` example the fixture proof was made with.
        const VK_DIGEST: [u8; VK_DIGEST_LEN] =
            *include_bytes!("../proofs/fibonacci_SP1_v6.1.0.vk_digest.bin");

        /// Returns the fixture's public values and bincode `SP1Proof`.
        fn load_public_values_and_proof() -> (Vec<u8>, Vec<u8>) {
            let receipt =
                ProofReceiptWithMetadata::load("proofs/fibonacci_SP1_v6.1.0.compressed.proof.bin")
                    .unwrap();
            let receipt = receipt.receipt();
            (
                receipt.public_values().as_bytes().to_vec(),
                receipt.proof().as_bytes().to_vec(),
            )
        }

        #[test]
        fn real_proof_is_accepted() {
            let vk_digest = parse_vk_digest(&VK_DIGEST).unwrap();
            let (public_values, proof) = load_public_values_and_proof();
            verify(&vk_digest, &public_values, &proof).unwrap();
        }

        #[test]
        fn wrong_public_values_are_rejected() {
            let vk_digest = parse_vk_digest(&VK_DIGEST).unwrap();
            let (mut public_values, proof) = load_public_values_and_proof();
            public_values[0] ^= 1;
            assert!(matches!(
                verify(&vk_digest, &public_values, &proof),
                Err(Sp1CompressedError::Rejected(_))
            ));
        }

        #[test]
        fn wrong_vk_digest_is_rejected() {
            let mut vk_digest = parse_vk_digest(&VK_DIGEST).unwrap();
            vk_digest[0] ^= 1;
            let (public_values, proof) = load_public_values_and_proof();
            assert!(matches!(
                verify(&vk_digest, &public_values, &proof),
                Err(Sp1CompressedError::Rejected(_))
            ));
        }

        #[test]
        fn garbage_proof_is_rejected() {
            assert!(matches!(
                verify(&[0; 8], b"claim", b"not a proof"),
                Err(Sp1CompressedError::Rejected(_))
            ));
        }
    }

    #[test]
    #[cfg(not(feature = "host"))]
    fn host_verification_needs_feature() {
        assert!(matches!(
            verify(&[0; 8], b"claim", b"proof"),
            Err(Sp1CompressedError::HostVerifierDisabled)
        ));
    }
}
