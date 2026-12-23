//! Verifies SP1 compressed proofs entirely inside the guest, with SP1's own verifier.
#![no_main]
sp1_zkvm::entrypoint!(main);

use sp1_verifier::compressed::SP1CompressedVerifierRaw;
use sp1_zkvm::io;

pub fn main() {
    let num_proofs = io::read::<u32>();
    for _ in 0..num_proofs {
        let vk_digest = io::read_vec();
        let public_values = io::read_vec();
        let proof = io::read_vec();
        SP1CompressedVerifierRaw::verify_with_public_values(&proof, &public_values, &vk_digest)
            .expect("compressed proof verification failed");
    }
    io::commit(&num_proofs);
}
