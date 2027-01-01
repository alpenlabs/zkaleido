use sha2::{Digest, Sha256};
use zkaleido::{ProofReceipt, ZkVmError, ZkVmResult, ZkVmVerifier};

use crate::{
    error::{
        InvalidDataFormatError, InvalidVerifierFormatError, SerializationError,
        Sp1Groth16Bls12381Error,
    },
    hashes::{blake3_digest, sha256_digest},
    proof::Sp1Groth16Bls12381Proof,
    types::{
        constant::{SUCCESS_EXIT_CODE, VK_HASH_PREFIX_LENGTH},
        encoding::{Encoding, Reader, check_len, scalar_from_be_bytes},
        vk::Groth16VerifyingKey,
    },
    verification::verify_sp1_groth16_algebraic,
};

/// Size of `vk_hash_tag || vk_root || require_success`, which precede the key in an encoding.
const HEADER_SIZE: usize = VK_HASH_PREFIX_LENGTH + 32 + 1;

const COMPRESSED_SIZE: usize = HEADER_SIZE + Groth16VerifyingKey::size(Encoding::Compressed);
const UNCOMPRESSED_SIZE: usize = HEADER_SIZE + Groth16VerifyingKey::size(Encoding::Uncompressed);

/// Verifies SP1 Groth16 proofs over BLS12-381 of one program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SP1Groth16Bls12381Verifier {
    /// First bytes of `sha256(groth16_vk)`. Checked against proofs that carry the tag.
    pub vk_hash_tag: [u8; VK_HASH_PREFIX_LENGTH],
    /// Root of the SP1 recursion verifying keys, a public input of the circuit.
    pub vk_root: [u8; 32],
    /// Whether to only accept proofs of a successful execution. If not set, any exit code is
    /// accepted, but the proof has to carry it.
    pub require_success: bool,
    pub(crate) vk: Groth16VerifyingKey,
}

impl SP1Groth16Bls12381Verifier {
    /// Builds a verifier from SP1's gnark-compressed Groth16 verifying key and the program's
    /// verifying key hash.
    ///
    /// The circuit's public inputs are `program_vk_hash`, `hash(public_values)`, `exit_code`,
    /// `vk_root` and `proof_nonce`. The first is fixed per verifier, so it is folded into the
    /// key here and costs nothing at verification.
    pub fn load(
        vk_bytes: &[u8],
        program_vk_hash: [u8; 32],
        vk_root: [u8; 32],
        require_success: bool,
    ) -> Result<Self, Sp1Groth16Bls12381Error> {
        let vk_hash: [u8; 32] = Sha256::digest(vk_bytes).into();
        let mut vk_hash_tag = [0; VK_HASH_PREFIX_LENGTH];
        vk_hash_tag.copy_from_slice(&vk_hash[..VK_HASH_PREFIX_LENGTH]);

        Ok(Self {
            vk_hash_tag,
            vk_root,
            require_success,
            vk: Groth16VerifyingKey::from_gnark_bytes(
                vk_bytes,
                scalar_from_be_bytes(program_vk_hash)?,
            )?,
        })
    }

    /// Verifies a proof in any of the encodings [`Sp1Groth16Bls12381Proof::parse`] accepts.
    pub fn verify(
        &self,
        proof: &[u8],
        public_values: &[u8],
    ) -> Result<(), Sp1Groth16Bls12381Error> {
        self.verify_parsed(&Sp1Groth16Bls12381Proof::parse(proof)?, public_values)
    }

    /// Verifies a parsed proof.
    ///
    /// The key hash tag and root are compared with the verifier's if the proof carries them; the
    /// pairing check binds the proof to the verifier's own either way. A missing nonce is taken
    /// to be zero, and a missing exit code to be success if [`Self::require_success`] is set.
    ///
    /// The circuit commits to either the SHA-256 or the BLAKE3 digest of the public values, and
    /// a proof does not say which, so BLAKE3 is tried if SHA-256 fails.
    pub fn verify_parsed(
        &self,
        proof: &Sp1Groth16Bls12381Proof,
        public_values: &[u8],
    ) -> Result<(), Sp1Groth16Bls12381Error> {
        if let Some(actual) = proof.vk_hash_tag
            && actual != self.vk_hash_tag
        {
            return Err(Sp1Groth16Bls12381Error::VkeyHashMismatch {
                expected: self.vk_hash_tag,
                actual,
            });
        }
        if let Some(actual) = proof.vk_root
            && actual != self.vk_root
        {
            return Err(Sp1Groth16Bls12381Error::VkeyRootMismatch {
                expected: self.vk_root,
                actual,
            });
        }
        let exit_code = match proof.exit_code {
            Some(code) if self.require_success && code != SUCCESS_EXIT_CODE => {
                return Err(Sp1Groth16Bls12381Error::ExitCodeMismatch {
                    expected: SUCCESS_EXIT_CODE,
                    actual: code,
                });
            }
            Some(code) => code,
            None if self.require_success => SUCCESS_EXIT_CODE,
            None => return Err(Sp1Groth16Bls12381Error::MissingExitCode),
        };

        let exit_code = scalar_from_be_bytes(exit_code)?;
        let vk_root = scalar_from_be_bytes(self.vk_root)?;
        let proof_nonce = scalar_from_be_bytes(proof.proof_nonce.unwrap_or_default())?;
        let verify_with = |digest: [u8; 32]| {
            let inputs = [
                scalar_from_be_bytes(digest)?,
                exit_code,
                vk_root,
                proof_nonce,
            ];
            verify_sp1_groth16_algebraic(&self.vk, &proof.proof, &inputs)
        };

        verify_with(sha256_digest(public_values))
            .or_else(|_| verify_with(blake3_digest(public_values)))
    }

    /// Serializes the verifier with uncompressed points (1193 bytes), which are larger but
    /// cheaper to parse.
    ///
    /// The layout is `vk_hash_tag (4) || vk_root (32) || require_success (1) || key`, where the
    /// key is `alpha || beta || gamma || delta || num_k (4) || K0 || .. || K4`. The inverse is
    /// [`Self::from_uncompressed_bytes`].
    pub fn to_uncompressed_bytes(&self) -> Vec<u8> {
        self.to_bytes(Encoding::Uncompressed)
    }

    /// Parses the encoding produced by [`Self::to_uncompressed_bytes`].
    pub fn from_uncompressed_bytes(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        check_len(
            bytes,
            UNCOMPRESSED_SIZE,
            "SP1 Groth16 verifier (uncompressed)",
        )?;
        Self::from_bytes(bytes, Encoding::Uncompressed)
    }

    /// Serializes the verifier with the key in gnark's compressed encoding (713 bytes).
    ///
    /// The layout is that of [`Self::to_uncompressed_bytes`], plus gnark's zeroed G1 padding
    /// before `beta` and `delta`. The inverse is [`Self::from_compressed_bytes`].
    pub fn to_compressed_bytes(&self) -> Vec<u8> {
        self.to_bytes(Encoding::Compressed)
    }

    /// Parses the encoding produced by [`Self::to_compressed_bytes`].
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        check_len(bytes, COMPRESSED_SIZE, "SP1 Groth16 verifier (compressed)")?;
        Self::from_bytes(bytes, Encoding::Compressed)
    }

    fn to_bytes(&self, encoding: Encoding) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE + Groth16VerifyingKey::size(encoding));
        bytes.extend_from_slice(&self.vk_hash_tag);
        bytes.extend_from_slice(&self.vk_root);
        bytes.push(self.require_success.into());
        self.vk.write(&mut bytes, encoding);
        bytes
    }

    /// Parses either of the two encodings, told apart by their length.
    pub fn parse(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        match bytes.len() {
            COMPRESSED_SIZE => Self::from_compressed_bytes(bytes),
            UNCOMPRESSED_SIZE => Self::from_uncompressed_bytes(bytes),
            actual => Err(SerializationError::from(InvalidVerifierFormatError { actual }).into()),
        }
    }

    fn from_bytes(bytes: &[u8], encoding: Encoding) -> Result<Self, Sp1Groth16Bls12381Error> {
        let mut reader = Reader::new("SP1 Groth16 verifier", bytes);
        Ok(Self {
            vk_hash_tag: reader.array()?,
            vk_root: reader.array()?,
            require_success: match reader.array()? {
                [0] => false,
                [1] => true,
                _ => return Err(SerializationError::from(InvalidDataFormatError).into()),
            },
            vk: Groth16VerifyingKey::read(&mut reader, encoding)?,
        })
    }
}

impl ZkVmVerifier for SP1Groth16Bls12381Verifier {
    fn verify(&self, receipt: &ProofReceipt) -> ZkVmResult<()> {
        SP1Groth16Bls12381Verifier::verify(
            self,
            receipt.proof().as_bytes(),
            receipt.public_values().as_bytes(),
        )
        .map_err(|e| ZkVmError::ProofVerificationError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        error::{InvalidPointError, InvalidScalarError, PublicInputCountError},
        test_utils::{
            GNARK_VK, PROGRAM_VK_HASH, PROOF, PUBLIC_VALUES, SyntheticCircuit, VK_ROOT, full_proof,
            verifier,
        },
    };

    type Error = Sp1Groth16Bls12381Error;

    fn serialization<T>(error: impl Into<SerializationError>) -> Result<T, Error> {
        Err(Error::Serialization(error.into()))
    }

    #[test]
    fn test_valid_proof() {
        let verifier = verifier();
        let full = full_proof();
        let compressed = Sp1Groth16Bls12381Proof::parse(PROOF)
            .unwrap()
            .proof
            .to_gnark_compressed_bytes();

        for proof in [&full, PROOF, compressed.as_slice()] {
            assert_eq!(verifier.verify(proof, PUBLIC_VALUES), Ok(()));
        }
    }

    #[test]
    fn test_invalid_public_values() {
        assert_eq!(
            verifier().verify(PROOF, &[56, 0, 0, 0, 89, 0, 0, 0]),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn test_invalid_program_vk_hash() {
        let mut program = PROGRAM_VK_HASH;
        program[31] ^= 1;
        let other = SP1Groth16Bls12381Verifier::load(GNARK_VK, program, VK_ROOT, true).unwrap();
        assert_eq!(
            other.verify(PROOF, PUBLIC_VALUES),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn test_invalid_nonce() {
        let mut nonce = full_proof();
        nonce[99] ^= 1;
        assert_eq!(
            verifier().verify(&nonce, PUBLIC_VALUES),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn test_invalid_vk_hash_tag() {
        let mut tagged = full_proof();
        tagged[0] ^= 1;
        assert!(matches!(
            verifier().verify(&tagged, PUBLIC_VALUES),
            Err(Error::VkeyHashMismatch { .. })
        ));
    }

    #[test]
    fn test_invalid_vk_root() {
        let mut verifier = verifier();
        verifier.vk_root[31] ^= 1;
        assert!(matches!(
            verifier.verify(&full_proof(), PUBLIC_VALUES),
            Err(Error::VkeyRootMismatch { .. })
        ));
        // Without the field in the proof, the root is still bound by the pairing check.
        assert_eq!(
            verifier.verify(PROOF, PUBLIC_VALUES),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn test_sha256_and_blake3_public_values() {
        let circuit = SyntheticCircuit::new();
        let verifier = circuit.verifier(true);

        for digest in [sha256_digest(b"values"), blake3_digest(b"values")] {
            let proof = circuit.prove(digest, SUCCESS_EXIT_CODE, [0; 32]);
            assert_eq!(verifier.verify_parsed(&proof, b"values"), Ok(()));
            assert_eq!(
                verifier.verify_parsed(&proof, b"other"),
                Err(Error::VerificationFailed)
            );
        }
    }

    #[test]
    fn test_invalid_exit_code() {
        let circuit = SyntheticCircuit::new();
        let (strict, permissive) = (circuit.verifier(true), circuit.verifier(false));
        let mut code = [0; 32];
        code[31] = 1;
        let mut proof = circuit.prove(sha256_digest(b"values"), code, [0; 32]);

        assert_eq!(permissive.verify_parsed(&proof, b"values"), Ok(()));
        assert_eq!(
            strict.verify_parsed(&proof, b"values"),
            Err(Error::ExitCodeMismatch {
                expected: SUCCESS_EXIT_CODE,
                actual: code,
            })
        );

        // Hiding the exit code must not turn a failed execution into a successful one.
        proof.exit_code = None;
        assert_eq!(
            strict.verify_parsed(&proof, b"values"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            permissive.verify_parsed(&proof, b"values"),
            Err(Error::MissingExitCode)
        );
    }

    #[test]
    fn test_non_zero_nonce() {
        let circuit = SyntheticCircuit::new();
        let verifier = circuit.verifier(true);
        let mut proof = circuit.prove(sha256_digest(b"values"), SUCCESS_EXIT_CODE, [7; 32]);
        assert_eq!(verifier.verify_parsed(&proof, b"values"), Ok(()));

        proof.proof_nonce = None;
        assert_eq!(
            verifier.verify_parsed(&proof, b"values"),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn test_non_canonical_scalars() {
        assert_eq!(
            SP1Groth16Bls12381Verifier::load(GNARK_VK, [0xff; 32], VK_ROOT, true),
            serialization(InvalidScalarError)
        );

        let mut nonce = full_proof();
        nonce[68..100].fill(0xff);
        assert_eq!(
            verifier().verify(&nonce, PUBLIC_VALUES),
            serialization(InvalidScalarError)
        );
    }

    #[test]
    fn test_verifier_compressed_and_uncompressed_roundtrip() {
        for require_success in [true, false] {
            let verifier = SP1Groth16Bls12381Verifier {
                require_success,
                ..verifier()
            };
            let (compressed, uncompressed) = (
                verifier.to_compressed_bytes(),
                verifier.to_uncompressed_bytes(),
            );
            assert_eq!((compressed.len(), uncompressed.len()), (713, 1193));

            for bytes in [compressed, uncompressed] {
                let parsed = SP1Groth16Bls12381Verifier::parse(&bytes).unwrap();
                assert_eq!(parsed, verifier);
                assert_eq!(parsed.verify(&full_proof(), PUBLIC_VALUES), Ok(()));
            }
        }
    }

    #[test]
    fn test_verifier_parse_invalid() {
        for bytes in [
            verifier().to_compressed_bytes(),
            verifier().to_uncompressed_bytes(),
        ] {
            let parse = SP1Groth16Bls12381Verifier::parse;
            for wrong in [bytes[1..].to_vec(), [&bytes[..], &[0]].concat()] {
                let actual = wrong.len();
                assert_eq!(
                    parse(&wrong),
                    serialization(InvalidVerifierFormatError { actual })
                );
            }

            let mut flag = bytes.clone();
            flag[HEADER_SIZE - 1] = 2;
            assert_eq!(parse(&flag), serialization(InvalidDataFormatError));

            // Clears or sets the compression flag of `alpha`.
            let mut point = bytes;
            point[HEADER_SIZE] ^= 0x80;
            assert_eq!(parse(&point), serialization(InvalidPointError));
        }

        for (mut bytes, num_k_offset) in [
            (verifier().to_compressed_bytes(), HEADER_SIZE + 432),
            (verifier().to_uncompressed_bytes(), HEADER_SIZE + 672),
        ] {
            assert_eq!(bytes[num_k_offset..num_k_offset + 4], [0, 0, 0, 5]);
            bytes[num_k_offset + 3] = 4;
            assert_eq!(
                SP1Groth16Bls12381Verifier::parse(&bytes),
                Err(Error::PublicInputCount(PublicInputCountError {
                    expected: 4,
                    actual: 3,
                }))
            );
        }
    }

    #[test]
    fn test_verifier_rejects_non_zero_padding() {
        let bytes = verifier().to_compressed_bytes();
        for start in [HEADER_SIZE + 48, HEADER_SIZE + 288] {
            for offset in [start, start + 47] {
                let mut padded = bytes.clone();
                assert_eq!(padded[offset], 0);
                padded[offset] = 1;
                assert_eq!(
                    SP1Groth16Bls12381Verifier::parse(&padded),
                    serialization(InvalidDataFormatError)
                );
            }
        }
    }

    #[test]
    fn test_verifier_parsers_reject_other_form() {
        let verifier = verifier();
        let compressed = verifier.to_compressed_bytes();
        let uncompressed = verifier.to_uncompressed_bytes();

        assert_eq!(
            SP1Groth16Bls12381Verifier::from_compressed_bytes(&compressed),
            Ok(verifier.clone())
        );
        assert_eq!(
            SP1Groth16Bls12381Verifier::from_uncompressed_bytes(&uncompressed),
            Ok(verifier)
        );
        assert!(SP1Groth16Bls12381Verifier::from_compressed_bytes(&uncompressed).is_err());
        assert!(SP1Groth16Bls12381Verifier::from_uncompressed_bytes(&compressed).is_err());
    }
}
