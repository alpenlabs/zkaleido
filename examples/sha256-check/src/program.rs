use zkaleido::{
    ProofType, PublicValues, ZkVmHost, ZkVmInputBuilder, ZkVmInputResult, ZkVmProgram, ZkVmResult,
};

/// The input is the maximum message length.
pub struct Sha256CheckProgram;

impl ZkVmProgram for Sha256CheckProgram {
    type Input = u32;
    type Output = Vec<[u8; 32]>;

    fn name() -> String {
        "sha256_check".to_string()
    }

    fn proof_type() -> ProofType {
        ProofType::Core
    }

    fn prepare_input<'a, B>(input: &'a Self::Input) -> ZkVmInputResult<B::Input>
    where
        B: ZkVmInputBuilder<'a>,
    {
        B::new().write_borsh(input)?.build()
    }

    fn process_output<H>(public_values: &PublicValues) -> ZkVmResult<Self::Output>
    where
        H: ZkVmHost,
    {
        H::extract_borsh_public_output(public_values)
    }
}

#[cfg(test)]
mod tests {
    use zkaleido::ZkVmProgram;
    use zkaleido_native_adapter::NativeHost;

    use super::Sha256CheckProgram;
    use crate::{expected_hashes, process_sha256_check};

    #[test]
    fn test_native() {
        let max_len = 130;
        let host = NativeHost::new_with_random_key(process_sha256_check);
        let summary = Sha256CheckProgram::execute(&max_len, &host).unwrap();
        let hashes =
            Sha256CheckProgram::process_output::<NativeHost>(summary.public_values()).unwrap();
        assert_eq!(hashes, expected_hashes(max_len));
    }
}
