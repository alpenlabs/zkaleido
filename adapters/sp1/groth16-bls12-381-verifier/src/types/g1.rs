use bls12_381::G1Affine;

use crate::{
    error::{InvalidPointError, SerializationError},
    types::encoding::{Encoding, to_array},
};

/// A point that is on the curve, in the prime-order subgroup and not the identity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SAffineG1(pub(crate) G1Affine);

impl SAffineG1 {
    pub(crate) fn from_bytes(bytes: &[u8], encoding: Encoding) -> Result<Self, SerializationError> {
        const CONTEXT: &str = "G1 point";
        let point = match encoding {
            Encoding::Compressed => G1Affine::from_compressed(&to_array(bytes, CONTEXT)?),
            Encoding::Uncompressed => G1Affine::from_uncompressed(&to_array(bytes, CONTEXT)?),
        };
        Option::from(point)
            .filter(|p: &G1Affine| !bool::from(p.is_identity()))
            .map(Self)
            .ok_or(InvalidPointError.into())
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>, encoding: Encoding) {
        match encoding {
            Encoding::Compressed => out.extend_from_slice(&self.0.to_compressed()),
            Encoding::Uncompressed => out.extend_from_slice(&self.0.to_uncompressed()),
        }
    }
}
