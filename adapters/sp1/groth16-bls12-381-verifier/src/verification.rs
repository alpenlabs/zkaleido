use bls12_381::{G1Projective, G2Prepared, Gt, Scalar, multi_miller_loop};

use crate::{
    error::Sp1Groth16Bls12381Error,
    types::{constant::NUM_INPUTS, proof::Groth16Bls12381Proof, vk::Groth16VerifyingKey},
};

/// Checks `e(A, B) = e(alpha, beta) * e(K, gamma) * e(C, delta)`, where `K` combines the K
/// points with `public_inputs`.
pub(crate) fn verify_sp1_groth16_algebraic(
    vk: &Groth16VerifyingKey,
    proof: &Groth16Bls12381Proof,
    public_inputs: &[Scalar; NUM_INPUTS],
) -> Result<(), Sp1Groth16Bls12381Error> {
    let [constant, k @ ..] = &vk.g1.k;
    let prepared_input = k
        .iter()
        .zip(public_inputs)
        // The exit code and the nonce are usually zero.
        .filter(|(_, input)| **input != Scalar::zero())
        .fold(G1Projective::from(constant.0), |acc, (k, input)| {
            acc + k.0 * input
        });

    if multi_miller_loop(&[
        (&-proof.ar.0, &G2Prepared::from(proof.bs.0)),
        (&vk.g1.alpha.0, &G2Prepared::from(vk.g2.beta.0)),
        (&prepared_input.into(), &G2Prepared::from(vk.g2.gamma.0)),
        (&proof.krs.0, &G2Prepared::from(vk.g2.delta.0)),
    ])
    .final_exponentiation()
        == Gt::identity()
    {
        Ok(())
    } else {
        Err(Sp1Groth16Bls12381Error::VerificationFailed)
    }
}
