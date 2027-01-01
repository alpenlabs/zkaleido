use thiserror::Error;

use crate::types::constant::VK_HASH_PREFIX_LENGTH;

/// Error for buffer length mismatches during deserialization.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid buffer length for {context}: expected {expected} bytes, got {actual} bytes")]
pub struct BufferLengthError {
    pub context: &'static str,
    pub expected: usize,
    pub actual: usize,
}

/// Error for invalid data format during deserialization, such as malformed hex, an unknown flag
/// byte or an unsupported verifying key tail.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid data format")]
pub struct InvalidDataFormatError;

/// Error for a proof whose length matches none of the supported encodings.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid SP1 Groth16 proof length: got {actual} bytes")]
pub struct InvalidProofFormatError {
    pub actual: usize,
}

/// Error for a serialized verifier whose length matches neither canonical encoding.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid SP1 Groth16 verifier length: got {actual} bytes")]
pub struct InvalidVerifierFormatError {
    pub actual: usize,
}

/// Error for a verifying key with a different number of public inputs than SP1's circuit.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid public input count: expected {expected}, got {actual}")]
pub struct PublicInputCountError {
    pub expected: usize,
    pub actual: usize,
}

/// Error for a point that is malformed, off the curve, outside the prime-order subgroup, or the
/// identity.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Invalid elliptic curve point")]
pub struct InvalidPointError;

/// Error for a 32-byte big-endian value that is not below the scalar field modulus.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("Value is not a canonical BLS12-381 scalar")]
pub struct InvalidScalarError;

/// Unified serialization and deserialization error type.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum SerializationError {
    /// Buffer length does not match expected size.
    #[error(transparent)]
    BufferLength(#[from] BufferLengthError),

    /// Data format is invalid or malformed.
    #[error(transparent)]
    InvalidFormat(#[from] InvalidDataFormatError),

    /// Proof format is invalid or unsupported.
    #[error(transparent)]
    InvalidProofFormat(#[from] InvalidProofFormatError),

    /// Verifier (verifying key) format is invalid or unsupported.
    #[error(transparent)]
    InvalidVerifierFormat(#[from] InvalidVerifierFormatError),

    /// Elliptic curve point is invalid.
    #[error(transparent)]
    InvalidPoint(#[from] InvalidPointError),

    /// Scalar is not canonical.
    #[error(transparent)]
    InvalidScalar(#[from] InvalidScalarError),
}

/// Errors from parsing or verifying an SP1 Groth16 proof over BLS12-381.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Sp1Groth16Bls12381Error {
    /// The pairing check failed.
    #[error("Proof verification failed")]
    VerificationFailed,

    /// The proof was tagged with a different Groth16 verifying key.
    #[error("Verifying key hash mismatch: expected {expected:02x?}, got {actual:02x?}")]
    VkeyHashMismatch {
        expected: [u8; VK_HASH_PREFIX_LENGTH],
        actual: [u8; VK_HASH_PREFIX_LENGTH],
    },

    /// The proof carries a different SP1 recursion verifying key root.
    #[error("SP1 verifying key root mismatch: expected {expected:02x?}, got {actual:02x?}")]
    VkeyRootMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// Success is required, but the proof carries a non-zero exit code.
    #[error("SP1 exit code mismatch: expected {expected:02x?}, got {actual:02x?}")]
    ExitCodeMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// Success is not required, so the proof has to carry its exit code, and it does not.
    #[error("SP1 exit code missing from proof")]
    MissingExitCode,

    /// Public input count mismatch.
    #[error(transparent)]
    PublicInputCount(#[from] PublicInputCountError),

    /// Serialization or deserialization error.
    #[error(transparent)]
    Serialization(#[from] SerializationError),
}
