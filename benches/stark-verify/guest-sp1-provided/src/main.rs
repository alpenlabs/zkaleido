//! Defers SP1 compressed proofs to SP1's recursion. Same check as `examples/compressed-verify-sp1`,
//! for any number of proofs.
#![no_main]
sp1_zkvm::entrypoint!(main);

use sp1_zkvm::io;
use zkaleido_sp1_compressed_verifier::{parse_vk_digest, verify};

pub fn main() {
    let num_proofs = io::read::<u32>();
    for _ in 0..num_proofs {
        let vk_digest = parse_vk_digest(&io::read_vec()).expect("invalid vk digest");
        let public_values = io::read_vec();
        verify(&vk_digest, &public_values, &[]).expect("compressed proof verification failed");
    }
    io::commit(&num_proofs);
}
