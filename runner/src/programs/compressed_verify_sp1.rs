use compressed_verify_sp1::{input::SP1CompressedVerifyInput, program::SP1CompressedVerifyProgram};
use zkaleido::{ExecutionSummary, ZkVmProgram};

#[cfg(feature = "sp1")]
pub async fn sp1_compressed_verify() -> (String, ExecutionSummary) {
    use zkaleido_sp1_artifacts::COMPRESSED_VERIFY_SP1_ELF;
    use zkaleido_sp1_host::SP1Host;
    let host = SP1Host::init(&COMPRESSED_VERIFY_SP1_ELF).await;
    let input = SP1CompressedVerifyInput::load();
    let summary = SP1CompressedVerifyProgram::execute(&input, &host).unwrap();
    (SP1CompressedVerifyProgram::name(), summary)
}
