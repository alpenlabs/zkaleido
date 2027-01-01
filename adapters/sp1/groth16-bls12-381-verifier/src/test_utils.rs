//! SP1's own proof of a BLS12-381 circuit (see `proofs/README.md`).

pub(crate) const PROOF: &[u8] = include_bytes!("../proofs/fibonacci_SP1_v6.1.0-dev.proof.bin");
pub(crate) const VK_ROOT: [u8; 32] = [
    0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d, 0x6c, 0xc0, 0x0e, 0x50, 0xcd, 0x08, 0x14, 0xb0,
    0x98, 0xc0, 0x5b, 0xfa, 0xde, 0x46, 0x6d, 0x28, 0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52,
];

/// [`PROOF`] with all prefix fields, as SP1 emits it.
pub(crate) fn full_proof() -> Vec<u8> {
    [
        &[0; 4][..], // verifying key hash tag
        &[0; 32],    // exit code
        &VK_ROOT,
        &[0; 32], // nonce
        PROOF,
    ]
    .concat()
}
