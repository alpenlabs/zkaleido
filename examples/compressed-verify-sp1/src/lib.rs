use zkaleido::ZkVmEnv;
use zkaleido_sp1_compressed_verifier::{parse_vk_digest, verify};

pub mod input;
pub mod program;

/// Verifies an SP1 compressed proof inside an SP1 guest and commits its public values.
///
/// The proof itself never enters the guest: the host supplies it with `write_proof` and SP1's
/// recursion checks it. This program only runs on SP1.
pub fn process_compressed_verify_sp1(zkvm: &impl ZkVmEnv) {
    let vk_digest = parse_vk_digest(&zkvm.read_buf()).expect("invalid vk digest");
    let public_values = zkvm.read_buf();

    verify(&vk_digest, &public_values, &[]).expect("compressed proof verification failed");

    zkvm.commit_buf(&public_values);
}
