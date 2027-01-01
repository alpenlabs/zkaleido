use bls12_381::G2Affine;

use crate::{
    error::{InvalidPointError, SerializationError},
    types::encoding::{Encoding, to_array},
};

/// A point that is on the curve, in the prime-order subgroup and not the identity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SAffineG2(pub(crate) G2Affine);

impl SAffineG2 {
    pub(crate) fn from_bytes(bytes: &[u8], encoding: Encoding) -> Result<Self, SerializationError> {
        const CONTEXT: &str = "G2 point";
        let point = match encoding {
            Encoding::Compressed => G2Affine::from_compressed(&to_array(bytes, CONTEXT)?),
            Encoding::Uncompressed => G2Affine::from_uncompressed(&to_array(bytes, CONTEXT)?),
        };
        Option::from(point)
            .filter(|p: &G2Affine| !bool::from(p.is_identity()))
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
