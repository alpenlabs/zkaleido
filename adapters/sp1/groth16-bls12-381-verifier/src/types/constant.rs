/// Number of leading bytes of `sha256(groth16_vk)` that SP1 prepends to a proof.
pub(crate) const VK_HASH_PREFIX_LENGTH: usize = 4;

/// Exit code of a successful execution.
pub(crate) const SUCCESS_EXIT_CODE: [u8; 32] = [0; 32];

/// Size of an element of the base field.
pub(crate) const FP_SIZE: usize = 48;

/// Size of a gnark-compressed G1 point, which is its x-coordinate.
pub(crate) const G1_COMPRESSED_SIZE: usize = FP_SIZE;

/// Size of an uncompressed G1 point.
pub(crate) const G1_UNCOMPRESSED_SIZE: usize = 2 * G1_COMPRESSED_SIZE;

/// Size of a gnark-compressed G2 point, whose x-coordinate has two field elements.
pub(crate) const G2_COMPRESSED_SIZE: usize = 2 * FP_SIZE;

/// Size of an uncompressed G2 point.
pub(crate) const G2_UNCOMPRESSED_SIZE: usize = 2 * G2_COMPRESSED_SIZE;

/// Size of a gnark-compressed Groth16 proof.
pub(crate) const GROTH16_PROOF_COMPRESSED_SIZE: usize = 2 * G1_COMPRESSED_SIZE + G2_COMPRESSED_SIZE;

/// Size of an uncompressed Groth16 proof.
pub(crate) const GROTH16_PROOF_UNCOMPRESSED_SIZE: usize =
    2 * G1_UNCOMPRESSED_SIZE + G2_UNCOMPRESSED_SIZE;

/// Number of public inputs left once the program's verifying key hash is folded in:
/// `hash(public_values)`, `exit_code`, `vk_root` and `proof_nonce`.
pub(crate) const NUM_INPUTS: usize = 4;

/// Number of K points left after folding: the constant one and one per remaining input.
pub(crate) const NUM_K: usize = NUM_INPUTS + 1;
