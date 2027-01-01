//! Parsing of SP1 Groth16 proofs.
//!
//! The full SP1 encoding is
//!
//! ```text
//! vk_hash_tag (4) || exit_code (32) || vk_root (32) || proof_nonce (32) || proof
//! ```
//!
//! Leading fields may be left out to save space, outermost first, down to the bare `proof`. The
//! proof itself is either gnark-compressed (192 bytes) or uncompressed (384 bytes). All ten
//! combinations have different lengths, which is how they are told apart.

use crate::{
    error::{InvalidProofFormatError, SerializationError, Sp1Groth16Bls12381Error},
    types::{
        constant::{
            GROTH16_PROOF_COMPRESSED_SIZE, GROTH16_PROOF_UNCOMPRESSED_SIZE, VK_HASH_PREFIX_LENGTH,
        },
        encoding::{Encoding, Reader},
        proof::Groth16Bls12381Proof,
    },
};

/// A Groth16 proof with the SP1 prefix fields that were present in its encoding.
///
/// Parsing does not interpret the fields; see
/// [`SP1Groth16Bls12381Verifier::verify_parsed`](crate::SP1Groth16Bls12381Verifier::verify_parsed)
/// for how present and missing ones are treated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sp1Groth16Bls12381Proof {
    /// First bytes of `sha256(groth16_vk)`.
    pub vk_hash_tag: Option<[u8; VK_HASH_PREFIX_LENGTH]>,
    /// Exit code of the program.
    pub exit_code: Option<[u8; 32]>,
    /// Root of the SP1 recursion verifying keys.
    pub vk_root: Option<[u8; 32]>,
    /// Nonce of the proof.
    pub proof_nonce: Option<[u8; 32]>,
    /// The Groth16 proof.
    pub proof: Groth16Bls12381Proof,
}

impl Sp1Groth16Bls12381Proof {
    /// Parses a proof from any of the encodings in the module docs.
    pub fn parse(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        let invalid_length = || {
            SerializationError::from(InvalidProofFormatError {
                actual: bytes.len(),
            })
        };

        // The prefix is at most 100 bytes, so a compressed proof with a prefix is always shorter
        // than an uncompressed one without.
        let (encoding, proof_size) = if bytes.len() < GROTH16_PROOF_UNCOMPRESSED_SIZE {
            (Encoding::Compressed, GROTH16_PROOF_COMPRESSED_SIZE)
        } else {
            (Encoding::Uncompressed, GROTH16_PROOF_UNCOMPRESSED_SIZE)
        };
        let prefix_size = bytes
            .len()
            .checked_sub(proof_size)
            .ok_or_else(invalid_length)?;
        if !matches!(prefix_size, 0 | 32 | 64 | 96 | 100) {
            return Err(invalid_length().into());
        }

        let mut reader = Reader::new("SP1 Groth16 proof", bytes);
        Ok(Self {
            vk_hash_tag: (prefix_size >= 100).then(|| reader.array()).transpose()?,
            exit_code: (prefix_size >= 96).then(|| reader.array()).transpose()?,
            vk_root: (prefix_size >= 64).then(|| reader.array()).transpose()?,
            proof_nonce: (prefix_size >= 32).then(|| reader.array()).transpose()?,
            proof: Groth16Bls12381Proof::from_bytes(reader.rest(), encoding)?,
        })
    }
}

impl From<Groth16Bls12381Proof> for Sp1Groth16Bls12381Proof {
    fn from(proof: Groth16Bls12381Proof) -> Self {
        Self {
            vk_hash_tag: None,
            exit_code: None,
            vk_root: None,
            proof_nonce: None,
            proof,
        }
    }
}

#[cfg(test)]
mod tests {
    use bls12_381::{G1Affine, G2Affine};

    use super::*;
    use crate::{
        error::InvalidPointError,
        test_utils::{PROOF, VK_ROOT, full_proof},
    };

    #[test]
    fn test_parse_proof() {
        let proof = Groth16Bls12381Proof::from_uncompressed_bytes(PROOF).unwrap();
        let prefix = &full_proof()[..100];

        for raw in [
            proof.to_gnark_compressed_bytes().to_vec(),
            proof.to_uncompressed_bytes().to_vec(),
        ] {
            for (skip, fields) in [(0, 4), (4, 3), (36, 2), (68, 1), (100, 0)] {
                let bytes = [&prefix[skip..], &raw].concat();
                let parsed = Sp1Groth16Bls12381Proof::parse(&bytes).unwrap();

                assert_eq!(parsed.proof, proof);
                assert_eq!(parsed.vk_hash_tag.is_some(), fields >= 4);
                assert_eq!(parsed.exit_code, (fields >= 3).then_some([0; 32]));
                assert_eq!(parsed.vk_root, (fields >= 2).then_some(VK_ROOT));
                assert_eq!(parsed.proof_nonce, (fields >= 1).then_some([0; 32]));
            }
        }
    }

    #[test]
    fn test_parse_proof_invalid_length() {
        let valid: Vec<usize> = [
            GROTH16_PROOF_COMPRESSED_SIZE,
            GROTH16_PROOF_UNCOMPRESSED_SIZE,
        ]
        .iter()
        .flat_map(|size| [0, 32, 64, 96, 100].map(|prefix| prefix + size))
        .collect();

        for len in (0..600).filter(|len| !valid.contains(len)) {
            assert_eq!(
                Sp1Groth16Bls12381Proof::parse(&vec![0; len]),
                Err(SerializationError::from(InvalidProofFormatError { actual: len }).into())
            );
        }
    }

    /// Overwrites `bytes` at `offset`.
    fn splice(bytes: &[u8], offset: usize, patch: &[u8]) -> Vec<u8> {
        let mut bytes = bytes.to_vec();
        bytes[offset..offset + patch.len()].copy_from_slice(patch);
        bytes
    }

    #[test]
    fn test_points_outside_subgroup() {
        let compressed = Groth16Bls12381Proof::from_uncompressed_bytes(PROOF)
            .unwrap()
            .to_gnark_compressed_bytes();

        // Small x-coordinates whose points are on the curve but not in the subgroup.
        let g1 = (0u8..)
            .find_map(|x| {
                let mut bytes = [0; 48];
                (bytes[0], bytes[47]) = (0x80, x);
                Option::<G1Affine>::from(G1Affine::from_compressed_unchecked(&bytes))
                    .filter(|p| !bool::from(p.is_torsion_free()))
            })
            .unwrap();
        let g2 = (0u8..)
            .find_map(|x| {
                let mut bytes = [0; 96];
                (bytes[0], bytes[95]) = (0x80, x);
                Option::<G2Affine>::from(G2Affine::from_compressed_unchecked(&bytes))
                    .filter(|p| !bool::from(p.is_torsion_free()))
            })
            .unwrap();
        assert!(bool::from(g1.is_on_curve()) && bool::from(g2.is_on_curve()));

        for bytes in [
            splice(PROOF, 0, &g1.to_uncompressed()),
            splice(PROOF, 96, &g2.to_uncompressed()),
            splice(PROOF, 288, &g1.to_uncompressed()),
            splice(&compressed, 0, &g1.to_compressed()),
            splice(&compressed, 48, &g2.to_compressed()),
            splice(&compressed, 144, &g1.to_compressed()),
        ] {
            assert_eq!(
                Sp1Groth16Bls12381Proof::parse(&bytes),
                Err(SerializationError::from(InvalidPointError).into())
            );
        }
    }

    #[test]
    fn test_identity_and_off_curve_points() {
        for bytes in [
            splice(PROOF, 0, &G1Affine::identity().to_uncompressed()),
            splice(PROOF, 96, &G2Affine::identity().to_uncompressed()),
            splice(PROOF, 95, &[PROOF[95] ^ 1]),
        ] {
            assert_eq!(
                Sp1Groth16Bls12381Proof::parse(&bytes),
                Err(SerializationError::from(InvalidPointError).into())
            );
        }
    }
}
