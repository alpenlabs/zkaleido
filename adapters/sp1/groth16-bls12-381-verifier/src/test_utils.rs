//! SP1's own proof of a BLS12-381 circuit (see `proofs/README.md`), and a stand-in circuit
//! with a known trapdoor for statements the fixture does not cover.

use bls12_381::{G1Affine, G2Affine, Scalar};

use crate::{
    Groth16Bls12381Proof, SP1Groth16Bls12381Verifier, Sp1Groth16Bls12381Proof,
    types::{
        encoding::{Encoding, scalar_from_be_bytes},
        g1::SAffineG1,
        g2::SAffineG2,
    },
};

pub(crate) const PROOF: &[u8] = include_bytes!("../proofs/fibonacci_SP1_v6.1.0-dev.proof.bin");
pub(crate) const GNARK_VK: &[u8] = include_bytes!("../proofs/sp1_groth16_vk_v6.1.0-dev.bin");
pub(crate) const PUBLIC_VALUES: &[u8] = &[55, 0, 0, 0, 89, 0, 0, 0];
pub(crate) const PROGRAM_VK_HASH: [u8; 32] = [
    0x00, 0x70, 0x60, 0xdb, 0xfe, 0xbf, 0x63, 0xb4, 0x02, 0x13, 0x07, 0xce, 0xc5, 0xfc, 0x29, 0x35,
    0xd3, 0xc6, 0xc9, 0x3d, 0x4c, 0x33, 0x28, 0xb7, 0xee, 0x9b, 0x2c, 0xd2, 0x56, 0x2b, 0x68, 0xeb,
];
pub(crate) const VK_ROOT: [u8; 32] = [
    0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d, 0x6c, 0xc0, 0x0e, 0x50, 0xcd, 0x08, 0x14, 0xb0,
    0x98, 0xc0, 0x5b, 0xfa, 0xde, 0x46, 0x6d, 0x28, 0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52,
];

pub(crate) fn verifier() -> SP1Groth16Bls12381Verifier {
    SP1Groth16Bls12381Verifier::load(GNARK_VK, PROGRAM_VK_HASH, VK_ROOT, true).unwrap()
}

/// [`PROOF`] with all prefix fields, as SP1 emits it.
pub(crate) fn full_proof() -> Vec<u8> {
    [
        &verifier().vk_hash_tag[..],
        &[0; 32], // exit code
        &VK_ROOT,
        &[0; 32], // nonce
        PROOF,
    ]
    .concat()
}

/// A verifying key whose discrete logarithms are known, which allows forging a proof of any
/// public inputs.
pub(crate) struct SyntheticCircuit {
    alpha: Scalar,
    beta: Scalar,
    gamma: Scalar,
    delta: Scalar,
    k: [Scalar; 6],
}

impl SyntheticCircuit {
    pub(crate) fn new() -> Self {
        Self {
            alpha: 2.into(),
            beta: 3.into(),
            gamma: 5.into(),
            delta: 7.into(),
            k: [11, 13, 17, 19, 23, 29].map(Scalar::from),
        }
    }

    pub(crate) fn verifier(&self, require_success: bool) -> SP1Groth16Bls12381Verifier {
        let g1 = |vk: &mut Vec<u8>, s: Scalar| {
            SAffineG1((G1Affine::generator() * s).into()).write(vk, Encoding::Compressed);
        };
        let g2 = |vk: &mut Vec<u8>, s: Scalar| {
            SAffineG2((G2Affine::generator() * s).into()).write(vk, Encoding::Compressed);
        };

        let mut vk = Vec::new();
        g1(&mut vk, self.alpha);
        g1(&mut vk, self.beta);
        g2(&mut vk, self.beta);
        g2(&mut vk, self.gamma);
        g1(&mut vk, self.delta);
        g2(&mut vk, self.delta);
        vk.extend_from_slice(&6u32.to_be_bytes());
        for k in self.k {
            g1(&mut vk, k);
        }
        vk.extend_from_slice(&[0; 8]);

        SP1Groth16Bls12381Verifier::load(&vk, PROGRAM_VK_HASH, VK_ROOT, require_success).unwrap()
    }

    /// Picks `A` and `B` and solves the verification equation for `C`.
    pub(crate) fn prove(
        &self,
        digest: [u8; 32],
        exit_code: [u8; 32],
        proof_nonce: [u8; 32],
    ) -> Sp1Groth16Bls12381Proof {
        let inputs = [PROGRAM_VK_HASH, digest, exit_code, VK_ROOT, proof_nonce]
            .map(|input| scalar_from_be_bytes(input).unwrap());
        let k = self.k[1..]
            .iter()
            .zip(inputs)
            .fold(self.k[0], |acc, (k, input)| acc + k * input);

        let (a, b) = (Scalar::from(31), Scalar::from(37));
        let c = (a * b - self.alpha * self.beta - k * self.gamma) * self.delta.invert().unwrap();

        Sp1Groth16Bls12381Proof {
            vk_hash_tag: None,
            exit_code: Some(exit_code),
            vk_root: Some(VK_ROOT),
            proof_nonce: Some(proof_nonce),
            proof: Groth16Bls12381Proof {
                ar: SAffineG1((G1Affine::generator() * a).into()),
                bs: SAffineG2((G2Affine::generator() * b).into()),
                krs: SAffineG1((G1Affine::generator() * c).into()),
            },
        }
    }
}
