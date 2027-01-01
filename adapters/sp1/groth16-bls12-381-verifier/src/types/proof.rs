use crate::{
    error::Sp1Groth16Bls12381Error,
    types::{
        constant::{GROTH16_PROOF_COMPRESSED_SIZE, GROTH16_PROOF_UNCOMPRESSED_SIZE},
        encoding::{Encoding, Reader, check_len},
        g1::SAffineG1,
        g2::SAffineG2,
    },
};

/// A Groth16 proof over BLS12-381.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groth16Bls12381Proof {
    pub(crate) ar: SAffineG1,
    pub(crate) krs: SAffineG1,
    pub(crate) bs: SAffineG2,
}

impl Groth16Bls12381Proof {
    /// Parses a proof in gnark's uncompressed encoding (384 bytes).
    pub fn from_uncompressed_bytes(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        check_len(
            bytes,
            GROTH16_PROOF_UNCOMPRESSED_SIZE,
            "Uncompressed Groth16 proof",
        )?;
        Self::from_bytes(bytes, Encoding::Uncompressed)
    }

    /// Parses a proof in gnark's compressed encoding (192 bytes).
    pub fn from_gnark_compressed_bytes(bytes: &[u8]) -> Result<Self, Sp1Groth16Bls12381Error> {
        check_len(
            bytes,
            GROTH16_PROOF_COMPRESSED_SIZE,
            "Gnark-compressed Groth16 proof",
        )?;
        Self::from_bytes(bytes, Encoding::Compressed)
    }

    pub(crate) fn from_bytes(
        bytes: &[u8],
        encoding: Encoding,
    ) -> Result<Self, Sp1Groth16Bls12381Error> {
        let mut reader = Reader::new("Groth16 proof", bytes);
        let ar = reader.g1(encoding)?;
        let bs = reader.g2(encoding)?;
        let krs = reader.g1(encoding)?;
        Ok(Self { ar, krs, bs })
    }

    /// Serializes to gnark's compressed encoding.
    pub fn to_gnark_compressed_bytes(&self) -> [u8; GROTH16_PROOF_COMPRESSED_SIZE] {
        self.to_bytes(Encoding::Compressed)
    }

    /// Serializes to gnark's uncompressed encoding.
    pub fn to_uncompressed_bytes(&self) -> [u8; GROTH16_PROOF_UNCOMPRESSED_SIZE] {
        self.to_bytes(Encoding::Uncompressed)
    }

    fn to_bytes<const N: usize>(&self, encoding: Encoding) -> [u8; N] {
        let mut bytes = Vec::with_capacity(N);
        self.ar.write(&mut bytes, encoding);
        self.bs.write(&mut bytes, encoding);
        self.krs.write(&mut bytes, encoding);
        bytes.try_into().expect("N is the size of the encoding")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::PROOF;

    #[test]
    fn test_proof_compressed_and_uncompressed_roundtrip() {
        let proof = Groth16Bls12381Proof::from_uncompressed_bytes(PROOF).unwrap();
        assert_eq!(proof.to_uncompressed_bytes().as_slice(), PROOF);

        let compressed = proof.to_gnark_compressed_bytes();
        assert_eq!(
            Groth16Bls12381Proof::from_gnark_compressed_bytes(&compressed).unwrap(),
            proof
        );
    }
}
