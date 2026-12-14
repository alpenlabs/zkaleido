use std::path::PathBuf;

use zkaleido::{AggregationInput, ProofReceiptWithMetadata, VerifyingKey};
use zkaleido_sp1_compressed_verifier::VK_DIGEST_LEN;

/// A compressed proof of the `fibonacci` example and the key it verifies against.
#[derive(Debug, Clone)]
pub struct SP1CompressedVerifyInput {
    /// The inner program's vk digest, as `encode_vk_digest` writes it.
    pub vk_digest: [u8; VK_DIGEST_LEN],
    pub proof_with_vk: AggregationInput,
}

impl SP1CompressedVerifyInput {
    pub fn load() -> Self {
        let vk = include_bytes!(
            "../../../adapters/sp1/compressed-verifier/proofs/fibonacci_SP1_v6.1.0.vk.bin"
        );
        let vk_digest = *include_bytes!(
            "../../../adapters/sp1/compressed-verifier/proofs/fibonacci_SP1_v6.1.0.vk_digest.bin"
        );

        let proof_file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../../adapters/sp1/compressed-verifier/proofs/fibonacci_SP1_v6.1.0.compressed.proof.bin",
        );
        let receipt = ProofReceiptWithMetadata::load(proof_file).unwrap();

        SP1CompressedVerifyInput {
            vk_digest,
            proof_with_vk: AggregationInput::new(receipt, VerifyingKey::new(vk.to_vec())),
        }
    }
}
