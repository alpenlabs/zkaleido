use zkaleido::{
    ProofType, PublicValues, ZkVmHost, ZkVmInputBuilder, ZkVmInputResult, ZkVmProgram, ZkVmResult,
};

use crate::input::SP1CompressedVerifyInput;

pub struct SP1CompressedVerifyProgram;

impl ZkVmProgram for SP1CompressedVerifyProgram {
    type Input = SP1CompressedVerifyInput;
    type Output = Vec<u8>;

    fn name() -> String {
        "compressed_verify_sp1".to_string()
    }

    fn proof_type() -> ProofType {
        ProofType::Compressed
    }

    fn prepare_input<'a, B>(input: &'a Self::Input) -> ZkVmInputResult<B::Input>
    where
        B: ZkVmInputBuilder<'a>,
    {
        // `write_proof` also writes the inner proof's public values, which the guest reads next.
        B::new()
            .write_buf(&input.vk_digest)?
            .write_proof(&input.proof_with_vk)?
            .build()
    }

    fn process_output<H>(public_values: &PublicValues) -> ZkVmResult<Self::Output>
    where
        H: ZkVmHost,
    {
        Ok(public_values.as_bytes().to_vec())
    }
}
