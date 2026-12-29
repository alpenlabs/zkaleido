use sha256_check::{expected_hashes, program::Sha256CheckProgram};
use zkaleido::{ExecutionSummary, ZkVmHost, ZkVmProgram};

/// Covers every padding case for messages of up to two full blocks.
const MAX_LEN: u32 = 130;

/// Panics if the guest gets any hash wrong, so that CI fails.
fn sha256_check_report<H: ZkVmHost>(host: &H) -> (String, ExecutionSummary) {
    let summary = Sha256CheckProgram::execute(&MAX_LEN, host).unwrap();
    let hashes = Sha256CheckProgram::process_output::<H>(summary.public_values()).unwrap();
    // `assert_eq!` would print thousands of hashes.
    assert!(
        hashes == expected_hashes(MAX_LEN),
        "{} guest computed a wrong SHA-256 hash",
        host.zkvm()
    );
    (Sha256CheckProgram::name(), summary)
}

#[cfg(feature = "sp1")]
pub async fn sp1_sha256_check_report() -> (String, ExecutionSummary) {
    use zkaleido_sp1_artifacts::SHA256_CHECK_ELF;
    use zkaleido_sp1_host::SP1Host;
    let host = SP1Host::init(&SHA256_CHECK_ELF).await;
    sha256_check_report(&host)
}

#[cfg(feature = "risc0")]
pub async fn risc0_sha256_check_report() -> (String, ExecutionSummary) {
    use zkaleido_risc0_artifacts::GUEST_RISC0_SHA256_CHECK_ELF;
    use zkaleido_risc0_host::Risc0Host;
    let host = Risc0Host::init(GUEST_RISC0_SHA256_CHECK_ELF);
    sha256_check_report(&host)
}
