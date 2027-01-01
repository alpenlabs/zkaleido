//! The Groth16 verifying key of SP1's wrapper circuit.

use bls12_381::{G1Affine, G1Projective, Scalar};

use crate::{
    error::{
        InvalidDataFormatError, PublicInputCountError, SerializationError, Sp1Groth16Bls12381Error,
    },
    types::{
        constant::NUM_K,
        encoding::{Encoding, Reader},
        g1::SAffineG1,
        g2::SAffineG2,
    },
};

/// `alpha` and `[beta, gamma, delta]`.
type Header = (SAffineG1, [SAffineG2; 3]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Groth16G1 {
    pub(crate) alpha: SAffineG1,
    pub(crate) k: [SAffineG1; NUM_K],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Groth16G2 {
    pub(crate) beta: SAffineG2,
    pub(crate) delta: SAffineG2,
    pub(crate) gamma: SAffineG2,
}

/// A verifying key with the program's verifying key hash folded into its constant K point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Groth16VerifyingKey {
    pub(crate) g1: Groth16G1,
    pub(crate) g2: Groth16G2,
}

impl Groth16VerifyingKey {
    /// Parses SP1's key in gnark's compressed encoding and folds `program_vk_hash` into it.
    ///
    /// gnark ends the key with two counts for Pedersen commitments. SP1's circuit has none, so
    /// they have to be zero or left out.
    pub(crate) fn from_gnark_bytes(
        bytes: &[u8],
        program_vk_hash: Scalar,
    ) -> Result<Self, Sp1Groth16Bls12381Error> {
        let mut reader = Reader::new("Compressed Gnark Groth16 VK", bytes);
        let (header, [constant, program, k @ ..]) =
            read_key::<{ NUM_K + 1 }>(&mut reader, Encoding::Compressed, false)?;
        if !matches!(reader.rest(), [] | [0, 0, 0, 0, 0, 0, 0, 0]) {
            return Err(SerializationError::from(InvalidDataFormatError).into());
        }

        let constant =
            SAffineG1((G1Projective::from(constant.0) + program.0 * program_vk_hash).into());
        let [k1, k2, k3, k4] = k;
        Ok(Self::new(header, [constant, k1, k2, k3, k4]))
    }

    fn new((alpha, [beta, gamma, delta]): Header, k: [SAffineG1; NUM_K]) -> Self {
        Self {
            g1: Groth16G1 { alpha, k },
            g2: Groth16G2 { beta, delta, gamma },
        }
    }

    /// Size of [`Self::write`]'s output.
    pub(crate) const fn size(encoding: Encoding) -> usize {
        let padding = match encoding {
            Encoding::Compressed => 2 * encoding.g1_size(),
            Encoding::Uncompressed => 0,
        };
        (1 + NUM_K) * encoding.g1_size() + 3 * encoding.g2_size() + padding + size_of::<u32>()
    }

    /// Writes `alpha || beta || gamma || delta || num_k || k`.
    ///
    /// The compressed form is gnark's, in which zeros stand in for the unused G1 `beta` and
    /// `delta` before their G2 counterparts.
    pub(crate) fn write(&self, out: &mut Vec<u8>, encoding: Encoding) {
        let pad = |out: &mut Vec<u8>| {
            if encoding == Encoding::Compressed {
                out.resize(out.len() + encoding.g1_size(), 0);
            }
        };

        self.g1.alpha.write(out, encoding);
        pad(out);
        self.g2.beta.write(out, encoding);
        self.g2.gamma.write(out, encoding);
        pad(out);
        self.g2.delta.write(out, encoding);
        out.extend_from_slice(&(NUM_K as u32).to_be_bytes());
        for point in &self.g1.k {
            point.write(out, encoding);
        }
    }

    /// Reads back what [`Self::write`] wrote, and nothing else: the padding has to be zero.
    pub(crate) fn read(
        reader: &mut Reader<'_>,
        encoding: Encoding,
    ) -> Result<Self, Sp1Groth16Bls12381Error> {
        let (header, k) = read_key(reader, encoding, true)?;
        Ok(Self::new(header, k))
    }
}

/// Reads a key with exactly `N` K points, in the layout of [`Groth16VerifyingKey::write`].
///
/// gnark's own keys hold G1 points where `write` puts zeros, so `zero_padding` is optional.
fn read_key<const N: usize>(
    reader: &mut Reader<'_>,
    encoding: Encoding,
    zero_padding: bool,
) -> Result<(Header, [SAffineG1; N]), Sp1Groth16Bls12381Error> {
    let skip_padding = |reader: &mut Reader<'_>| match encoding {
        Encoding::Compressed => {
            let padding = reader.bytes(encoding.g1_size())?;
            if zero_padding && padding.iter().any(|byte| *byte != 0) {
                return Err(SerializationError::from(InvalidDataFormatError));
            }
            Ok(())
        }
        Encoding::Uncompressed => Ok(()),
    };

    let alpha = reader.g1(encoding)?;
    skip_padding(reader)?;
    let beta = reader.g2(encoding)?;
    let gamma = reader.g2(encoding)?;
    skip_padding(reader)?;
    let delta = reader.g2(encoding)?;

    check_num_k::<N>(u32::from_be_bytes(reader.array()?) as usize)?;
    let mut k = [SAffineG1(G1Affine::identity()); N];
    for point in &mut k {
        *point = reader.g1(encoding)?;
    }
    Ok(((alpha, [beta, gamma, delta]), k))
}

fn check_num_k<const N: usize>(num_k: usize) -> Result<(), PublicInputCountError> {
    if num_k == N {
        Ok(())
    } else {
        Err(PublicInputCountError {
            expected: N - 1,
            actual: num_k.saturating_sub(1),
        })
    }
}

#[cfg(any(feature = "serde", feature = "borsh"))]
pub(crate) fn k_from_slice(k: &[SAffineG1]) -> Result<[SAffineG1; NUM_K], PublicInputCountError> {
    check_num_k::<NUM_K>(k.len())?;
    let mut points = [SAffineG1(G1Affine::identity()); NUM_K];
    points.copy_from_slice(k);
    Ok(points)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SP1Groth16Bls12381Verifier,
        error::BufferLengthError,
        test_utils::{GNARK_VK, PROGRAM_VK_HASH, VK_ROOT, verifier},
    };

    #[test]
    fn test_vk_from_gnark_bytes_invalid() {
        let load = |vk: &[u8]| {
            SP1Groth16Bls12381Verifier::load(vk, PROGRAM_VK_HASH, VK_ROOT, true).unwrap_err()
        };
        let len = GNARK_VK.len();

        let mut num_k = GNARK_VK.to_vec();
        num_k[435] += 1;
        let mut commitment = GNARK_VK.to_vec();
        commitment[len - 1] = 1;
        assert_eq!(
            load(&num_k),
            Sp1Groth16Bls12381Error::PublicInputCount(PublicInputCountError {
                expected: 5,
                actual: 6,
            })
        );
        for vk in [commitment, [GNARK_VK, &[0]].concat()] {
            assert_eq!(
                load(&vk),
                Sp1Groth16Bls12381Error::Serialization(InvalidDataFormatError.into())
            );
        }
        assert!(matches!(
            load(&GNARK_VK[..400]),
            Sp1Groth16Bls12381Error::Serialization(SerializationError::BufferLength(
                BufferLengthError { .. }
            ))
        ));
    }

    #[test]
    fn test_vk_from_gnark_bytes_without_commitment_counts() {
        let vk = &GNARK_VK[..GNARK_VK.len() - 8];
        let loaded = SP1Groth16Bls12381Verifier::load(vk, PROGRAM_VK_HASH, VK_ROOT, true).unwrap();
        assert_eq!(loaded.vk, verifier().vk);
    }
}
